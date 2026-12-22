// Command wgpanel manages a WireGuard interface in the kernel.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/Den4enko/wgpanel/internal/panel"
	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/web"
	"github.com/Den4enko/wgpanel/internal/wg"
)

const (
	ifaceName     = "wg0"
	defaultListen = "127.0.0.1:51821"

	usage = `Usage: wgpanel <command>

  serve        bring wg0 to the state file and run until SIGTERM
  passwd       set the password for the panel
  healthcheck  check a running panel, exit code 0 if it is healthy
  teardown     remove wg0 with its peers and routes (the state file is kept)

Environment variables:
  DATA_DIR     data directory (/data)
  LISTEN       address of the web panel (127.0.0.1:51821)
  LISTEN_VPN   true: also serve the panel to devices in the VPN (false)

First run only, afterwards the values come from state.json:
  WG_ADDRESS   server address and VPN mask (10.8.0.1/24)
  WG_PORT      UDP port (51820)
  WG_MTU       interface MTU (1420)
  WG_ENDPOINT  public address of the server, can also be set in the panel
`
)

func main() {
	// All the work is in run: os.Exit skips defers, so it is only called here,
	// when everything else has finished.
	if err := run(os.Args[1:]); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("exactly one command is required\n%s", usage)
	}
	dataDir := env("DATA_DIR", "/data")
	statePath := filepath.Join(dataDir, "state.json")
	passwordPath := filepath.Join(dataDir, "password")
	kernel := wg.Linux{Name: ifaceName}

	switch args[0] {
	case "serve":
		return serve(statePath, passwordPath, kernel)
	case "passwd":
		return passwd(passwordPath)
	case "healthcheck":
		return healthcheck(env("LISTEN", defaultListen))
	case "teardown":
		return teardown(statePath, kernel)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func serve(statePath, passwordPath string, kernel wg.Kernel) error {
	// The process is PID 1 in the container, and the kernel applies no default
	// signal action to PID 1: without a handler SIGTERM would simply be lost.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	state, err := loadOrCreate(statePath, kernel)
	if err != nil {
		return err
	}
	p, res, err := panel.Open(statePath, kernel, state)
	for _, a := range res.Applied {
		slog.Info(a.String())
	}
	for _, e := range res.Warnings {
		slog.Error("not everything was set up, the rest of the VPN works", "err", e)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", ifaceName, err)
	}

	// The port is taken before reporting readiness. The tunnel is already up by
	// now, so an error in the web part does not affect it.
	listener, err := net.Listen("tcp", env("LISTEN", defaultListen))
	if err != nil {
		return fmt.Errorf("web panel: %w", err)
	}
	ui := web.New(p, passwordPath, slog.Default())
	servers := []*http.Server{newServer(ui.Handler())}
	failed := make(chan error, 2)
	go func() { failed <- servers[0].Serve(listener) }()
	if env("LISTEN_VPN", "false") == "true" {
		// Not fatal: the panel can still be reached at the main address.
		if l, err := listenVPN(ctx, state.Server.Address.Addr(), listener); err != nil {
			slog.Error("the panel is not available inside the VPN", "err", err)
		} else {
			servers = append(servers, newServer(ui.VPNHandler()))
			go func() { failed <- servers[1].Serve(l) }()
			slog.Info("panel available inside the VPN", "url", "http://"+l.Addr().String())
		}
	}
	slog.Info("ready", "iface", ifaceName, "changes", len(res.Applied), "peers", len(state.Peers), "listen", listener.Addr())

	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		// select waits for whichever event comes first.
		select {
		case now := <-tick.C:
			ui.Tick(now)
		case err := <-failed:
			return fmt.Errorf("web panel: %w", err)
		case <-ctx.Done():
			// wg0 is left alone on purpose: the VPN works without the panel. The
			// state is written on every change, so it is enough to wait for the
			// requests already in progress.
			slog.Info("shutting down, wg0 keeps working")
			timeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for _, srv := range servers {
				err = errors.Join(err, srv.Shutdown(timeout))
			}
			return err
		}
	}
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
}

// listenVPN opens the port of the main listener on the server's VPN address. The
// socket is bound to the interface as well: by address alone, Linux would also
// accept packets for it that arrive from the internet side.
func listenVPN(ctx context.Context, addr netip.Addr, main net.Listener) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if ctlErr := c.Control(func(fd uintptr) {
			err = unix.BindToDevice(int(fd), ifaceName)
		}); ctlErr != nil {
			return ctlErr
		}
		return err
	}}
	port := uint16(main.Addr().(*net.TCPAddr).Port) //nolint:gosec // a port always fits
	return lc.Listen(ctx, "tcp4", netip.AddrPortFrom(addr, port).String())
}

// healthcheck asks the running panel. The image has no shell or curl, so the
// binary has to do it itself. Dialing 0.0.0.0 or [::] reaches the local host.
func healthcheck(listen string) error {
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + listen + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %s", resp.Status)
	}
	return nil
}

func passwd(path string) error {
	var password []byte
	var err error
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "New password: ")
		if password, err = term.ReadPassword(fd); err != nil {
			return err
		}
		fmt.Fprint(os.Stderr, "\nRepeat: ")
		again, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		if !bytes.Equal(password, again) {
			return errors.New("the passwords do not match")
		}
	} else { // echo ... | wgpanel passwd
		line, err := bufio.NewReader(os.Stdin).ReadBytes('\n')
		if err != nil && err != io.EOF {
			return err
		}
		password = bytes.TrimRight(line, "\r\n")
	}
	if err := store.SetPassword(path, password); err != nil {
		return err
	}
	slog.Info("password saved, open sessions ended")
	return nil
}

// loadOrCreate reads the state, or creates it on the first run.
func loadOrCreate(path string, kernel wg.Kernel) (*store.State, error) {
	state, err := store.Load(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return state, err // either success or a real error
	}

	// The interface exists without a file: most likely /data is not mounted. A new
	// key would not match anyway, so no file is created either.
	have, err := kernel.Snapshot()
	if err != nil {
		return nil, err
	}
	if have.Exists {
		return nil, fmt.Errorf("%s already exists but the file %s does not: check that the data directory is mounted", ifaceName, path)
	}

	address, err := netip.ParsePrefix(env("WG_ADDRESS", "10.8.0.1/24"))
	if err != nil {
		return nil, fmt.Errorf("WG_ADDRESS: %w", err)
	}
	port, err := strconv.Atoi(env("WG_PORT", "51820"))
	if err != nil {
		return nil, fmt.Errorf("WG_PORT: %w", err)
	}
	mtu, err := strconv.Atoi(env("WG_MTU", "1420"))
	if err != nil {
		return nil, fmt.Errorf("WG_MTU: %w", err)
	}
	if state, err = store.New(address, port, mtu); err != nil {
		return nil, err
	}
	state.Server.Endpoint = os.Getenv("WG_ENDPOINT")
	if err := store.Save(path, state); err != nil {
		return nil, err
	}
	slog.Info("first run: server key created", "file", path,
		"public_key", state.Server.PrivateKey.Reveal().PublicKey().String())
	return state, nil
}

func teardown(statePath string, kernel wg.Kernel) error {
	state, err := store.Load(statePath)
	if err != nil {
		return err
	}
	removed, err := wg.Teardown(kernel, state.Server.PrivateKey)
	if err != nil {
		return fmt.Errorf("%s: %w", ifaceName, err)
	}
	if removed {
		slog.Info("interface removed", "iface", ifaceName)
	} else {
		slog.Info("no interface, nothing to remove", "iface", ifaceName)
	}
	return nil
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
