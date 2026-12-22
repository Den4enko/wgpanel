//go:build integration

// Integration tests: the built binary against a real kernel.
// Run with ./dev.sh integration
package main

import (
	"bufio"
	"bytes"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/wg"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "wgpanel")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "wgpanel")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", binary, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// host is a separate network with the panel installed.
type host struct {
	t  *testing.T
	ns netns.NsHandle
	k  wg.Linux
}

// newHost moves the test into a new network namespace. The namespace belongs to an
// OS thread, and Go moves goroutines between threads, so the thread is locked.
// It is never unlocked: Go ends such a thread together with the goroutine.
func newHost(t *testing.T) *host {
	runtime.LockOSThread()
	ns, err := netns.New()
	must(t, err)
	t.Setenv("DATA_DIR", t.TempDir())
	setUp(t, "lo")

	// Child processes only get NET_ADMIN, as in the Quadlet.
	for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
		if c != unix.CAP_NET_ADMIN {
			must(t, unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0))
		}
	}
	return &host{t: t, ns: ns, k: wg.Linux{Name: ifaceName}}
}

func setUp(t *testing.T, name string) {
	t.Helper()
	l, err := netlink.LinkByName(name)
	must(t, err)
	must(t, netlink.LinkSetUp(l))
}

func statePath() string { return filepath.Join(os.Getenv("DATA_DIR"), "state.json") }

// logBuf is needed because an exec goroutine writes to it while the test reads.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type process struct {
	cmd *exec.Cmd
	log *logBuf
}

// start runs serve and waits for the "ready" line.
func (h *host) start() *process {
	h.t.Helper()
	p := &process{exec.Command(binary, "serve"), &logBuf{}}
	p.cmd.Stderr = p.log
	must(h.t, p.cmd.Start())
	h.t.Cleanup(func() { p.cmd.Process.Kill() })
	for range 500 {
		if strings.Contains(p.log.String(), "ready iface=") {
			return p
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("serve did not start:\n%s", p.log)
	return nil
}

func (p *process) stop(t *testing.T, sig syscall.Signal) {
	t.Helper()
	must(t, p.cmd.Process.Signal(sig))
	err := p.cmd.Wait()
	if sig == syscall.SIGTERM && err != nil {
		t.Fatalf("want exit code 0 after SIGTERM: %v\n%s", err, p.log)
	}
}

// runFail runs a command that has to end with an error.
func (h *host) runFail(command string) string {
	h.t.Helper()
	out, err := exec.Command(binary, command).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		h.t.Fatalf("%s: want an error code, got %v\n%s", command, err, out)
	}
	return string(out)
}

func (h *host) snapshot() wg.Snapshot {
	h.t.Helper()
	s, err := h.k.Snapshot()
	must(h.t, err)
	return s
}

// edit changes state.json while the panel is stopped.
func (h *host) edit(f func(*store.State)) *store.State {
	h.t.Helper()
	s, err := store.Load(statePath())
	must(h.t, err)
	f(s)
	must(h.t, store.Save(statePath(), s))
	return s
}

func newPeer(t *testing.T, name, ip string, subnets ...string) (store.Peer, wgtypes.Key) {
	t.Helper()
	priv, err := wgtypes.GeneratePrivateKey()
	must(t, err)
	psk, err := wgtypes.GenerateKey()
	must(t, err)
	p := store.Peer{
		ID: name, Name: name, Enabled: true, CreatedAt: time.Now(),
		PublicKey: store.PublicKey{Key: priv.PublicKey()}, PresharedKey: store.NewSecret(psk),
		Address: netip.MustParseAddr(ip),
	}
	for _, s := range subnets {
		p.Subnets = append(p.Subnets, netip.MustParsePrefix(s))
	}
	return p, priv
}

// connectClient creates the other end of the tunnel in its own namespace.
// The interface is created next to the server and then moved: the WireGuard UDP
// socket stays where it was created, so the endpoint 127.0.0.1 is reachable.
func (h *host) connectClient(s *store.State, p store.Peer, priv wgtypes.Key) netns.NsHandle {
	h.t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "client"
	must(h.t, netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}))
	c, err := wgctrl.New()
	must(h.t, err)
	defer c.Close()
	psk := p.PresharedKey.Reveal()
	_, v4, _ := net.ParseCIDR("10.8.0.0/24")
	allowed := []net.IPNet{*v4}
	if s.Server.Address6.IsValid() {
		_, v6, _ := net.ParseCIDR(s.Server.Address6.String())
		allowed = append(allowed, *v6)
	}
	must(h.t, c.ConfigureDevice("client", wgtypes.Config{PrivateKey: &priv, Peers: []wgtypes.PeerConfig{{
		PublicKey: s.Server.PrivateKey.Reveal().PublicKey(), PresharedKey: &psk,
		Endpoint:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.Server.ListenPort},
		AllowedIPs: allowed,
	}}}))
	link, err := netlink.LinkByName("client")
	must(h.t, err)

	ns, err := netns.New() // also switches the thread to the new namespace
	must(h.t, err)
	must(h.t, netns.Set(h.ns))
	must(h.t, netlink.LinkSetNsFd(link, int(ns)))
	h.inside(ns, func() {
		link, err := netlink.LinkByName("client")
		must(h.t, err)
		a, err := netlink.ParseAddr(p.Address.String() + "/24")
		must(h.t, err)
		must(h.t, netlink.AddrAdd(link, a))
		if p.Address6.IsValid() {
			a, err := netlink.ParseAddr(p.Address6.String() + "/64")
			must(h.t, err)
			must(h.t, netlink.AddrAdd(link, a))
		}
		must(h.t, netlink.LinkSetUp(link))
		setUp(h.t, "lo")
	})
	return ns
}

func (h *host) inside(ns netns.NsHandle, f func()) {
	h.t.Helper()
	must(h.t, netns.Set(ns))
	f()
	must(h.t, netns.Set(h.ns))
}

func (h *host) echo(addr string) {
	h.t.Helper()
	conn, err := net.ListenPacket("udp", addr)
	must(h.t, err)
	h.t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			conn.WriteTo(buf[:n], from)
		}
	}()
}

// ping sends a packet and waits for a reply with the same content.
func ping(conn net.Conn, seq byte) bool {
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{seq}); err != nil {
		return false
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	return err == nil && n == 1 && buf[0] == seq
}

func TestLifecycle(t *testing.T) {
	h := newHost(t)

	h.runFail("healthcheck") // nothing is running yet
	p := h.start()
	if out, err := exec.Command(binary, "healthcheck").CombinedOutput(); err != nil {
		t.Errorf("a running panel is unhealthy: %v\n%s", err, out)
	}
	must(t, h.k.DeleteLink())
	h.runFail("healthcheck") // the panel responds, but wg0 is gone
	p.stop(t, syscall.SIGTERM)

	p = h.start()
	p.stop(t, syscall.SIGTERM)
	first := h.snapshot()
	if !first.Exists || !first.Up || first.ListenPort != 51820 || first.MTU != 1420 {
		t.Fatalf("after the first run: %+v", first)
	}

	phone, phoneKey := newPeer(t, "phone", "10.8.0.2", "192.168.2.0/24")
	laptop, _ := newPeer(t, "laptop", "10.8.0.3", "192.168.3.0/24")
	state := h.edit(func(s *store.State) { s.Peers = []store.Peer{phone, laptop} })
	h.start().stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Peers) != 2 || len(s.Routes) != 2 {
		t.Fatalf("want 2 peers and 2 routes: %+v", s)
	}

	client := h.connectClient(state, phone, phoneKey)
	h.echo(":7")
	var conn net.Conn
	h.inside(client, func() {
		lo, _ := netlink.LinkByName("lo")
		a, _ := netlink.ParseAddr("192.168.2.10/32")
		must(t, netlink.AddrAdd(lo, a))
		h.echo("192.168.2.10:7") // a service in the home network
		var err error
		conn, err = net.Dial("udp4", "10.8.0.1:7")
		must(t, err)
	})
	defer conn.Close()
	if !ping(conn, 0) {
		t.Fatal("the tunnel does not work")
	}

	t.Log("route to a subnet behind a peer")
	behind, err := net.Dial("udp4", "192.168.2.10:7")
	must(t, err)
	defer behind.Close()
	if !ping(behind, 1) {
		t.Fatal("the network behind the peer is unreachable")
	}

	t.Log("kill -9 and restarts under constant traffic")
	before := handshake(t, phone)
	stop, done := make(chan struct{}), make(chan [2]int)
	go func() {
		sent, lost := 0, 0
		for {
			select {
			case <-stop:
				done <- [2]int{sent, lost}
				return
			default:
			}
			sent++
			if !ping(conn, byte(sent)) {
				lost++
			}
			time.Sleep(time.Millisecond)
		}
	}()
	for i := range 10 {
		p := h.start()
		if !strings.Contains(p.log.String(), "changes=0") {
			t.Errorf("a second run changed something:\n%s", p.log)
		}
		time.Sleep(20 * time.Millisecond)
		p.stop(t, []syscall.Signal{syscall.SIGKILL, syscall.SIGTERM}[i%2])
		time.Sleep(20 * time.Millisecond)
	}

	t.Log("removing another peer does not affect the phone's session")
	h.edit(func(s *store.State) { s.Peers[1].Enabled = false })
	h.start().stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Peers) != 1 || len(s.Routes) != 1 {
		t.Errorf("a disabled peer stayed in the kernel: %+v", s)
	}
	close(stop)
	r := <-done
	t.Logf("packets sent %d, lost %d", r[0], r[1])
	if r[0] < 100 || r[1] != 0 {
		t.Error("the tunnel was interrupted")
	}
	if after := handshake(t, phone); !after.Equal(before) {
		t.Error("the WireGuard session was recreated")
	}

	t.Log("changing the server address keeps the routes")
	h.edit(func(s *store.State) { s.Server.Address = netip.MustParsePrefix("10.8.0.9/24") })
	h.start().stop(t, syscall.SIGTERM)
	s := h.snapshot()
	if len(s.Addresses) != 1 || s.Addresses[0].String() != "10.8.0.9/24" || len(s.Routes) != 1 {
		t.Errorf("addresses %v, routes %v", s.Addresses, s.Routes)
	}

	t.Log("teardown")
	if out, err := exec.Command(binary, "teardown").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if h.snapshot().Exists {
		t.Error("the interface is still there")
	}
	if _, err := store.Load(statePath()); err != nil {
		t.Errorf("teardown damaged the state: %v", err)
	}
}

func handshake(t *testing.T, p store.Peer) time.Time {
	t.Helper()
	c, err := wgctrl.New()
	must(t, err)
	defer c.Close()
	d, err := c.Device(ifaceName)
	must(t, err)
	for _, q := range d.Peers {
		if q.PublicKey == p.PublicKey.Key {
			return q.LastHandshakeTime
		}
	}
	t.Fatal("the peer is not in the kernel")
	return time.Time{}
}

// TestPanelToTunnel follows the user's path: password, login, creating a peer in
// the panel and connecting with exactly the config it returned.
func TestPanelToTunnel(t *testing.T) {
	h := newHost(t)
	t.Setenv("WG_ENDPOINT", "127.0.0.1")
	cmd := exec.Command(binary, "passwd")
	cmd.Stdin = strings.NewReader("correct horse\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("passwd: %v\n%s", err, out)
	}
	p := h.start()
	h.echo(":7")

	// http.Client opens sockets in other goroutines, and so in other threads with
	// a different network. That is why the connection is made here by hand.
	jar := ""
	post := func(path string, form url.Values) string {
		t.Helper()
		conn, err := net.Dial("tcp", "127.0.0.1:51821")
		must(t, err)
		defer conn.Close()
		r, _ := http.NewRequest("POST", "http://127.0.0.1:51821"+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Cookie", jar)
		must(t, r.Write(conn))
		res, err := http.ReadResponse(bufio.NewReader(conn), r)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode >= 400 {
			t.Fatalf("%s: %s", path, res.Status)
		}
		for _, c := range res.Cookies() {
			jar = c.Name + "=" + c.Value
		}
		body, err := io.ReadAll(res.Body)
		must(t, err)
		return html.UnescapeString(string(body))
	}
	value := func(page, key string) string {
		t.Helper()
		m := regexp.MustCompile(key + ` = (\S+)`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no %s in the config", key)
		}
		return m[1]
	}
	connect := func(page string) (net.Conn, string) {
		t.Helper()
		state, err := store.Load(statePath())
		must(t, err)
		priv, err := wgtypes.ParseKey(value(page, "PrivateKey"))
		must(t, err)
		psk, err := wgtypes.ParseKey(value(page, "PresharedKey"))
		must(t, err)
		if value(page, "Endpoint") != "127.0.0.1:51820" ||
			value(page, "\nPublicKey") != state.Server.PrivateKey.Reveal().PublicKey().String() {
			t.Fatal("wrong server in the config")
		}
		addr := netip.MustParsePrefix(value(page, "Address")).Addr()
		ns := h.connectClient(state, store.Peer{Address: addr, PresharedKey: store.NewSecret(psk)}, priv)
		var conn net.Conn
		h.inside(ns, func() {
			conn, err = net.Dial("udp4", "10.8.0.1:7")
			must(t, err)
		})
		return conn, priv.String()
	}

	post("/login", url.Values{"password": {"correct horse"}})
	old, key1 := connect(post("/peers", url.Values{"name": {"Phone"}}))
	if !ping(old, 1) {
		t.Fatal("the issued config does not work")
	}

	state, err := store.Load(statePath())
	must(t, err)
	id := state.Peers[0].ID
	fresh, key2 := connect(post("/peers/"+id+"/reissue", nil))
	if !ping(fresh, 2) {
		t.Error("the reissued config does not work")
	}
	if ping(old, 3) {
		t.Error("the old config works after a reissue")
	}
	post("/peers/"+id+"/enabled", url.Values{"enabled": {"false"}})
	if ping(fresh, 4) {
		t.Error("a disabled peer works")
	}
	p.stop(t, syscall.SIGTERM)

	// Client private keys are neither in /data nor in the logs.
	files, err := filepath.Glob(filepath.Join(os.Getenv("DATA_DIR"), "*"))
	must(t, err)
	traces := p.log.String()
	for _, f := range files {
		b, err := os.ReadFile(f)
		must(t, err)
		traces += string(b)
	}
	if len(files) != 2 || strings.Contains(traces, key1) || strings.Contains(traces, key2) {
		t.Errorf("private key leaked or unexpected files: %v", files)
	}
}

func TestIPv6(t *testing.T) {
	h := newHost(t)
	h.start().stop(t, syscall.SIGTERM)

	phone, key := newPeer(t, "phone", "10.8.0.2")
	state := h.edit(func(s *store.State) {
		s.Server.Address6 = netip.MustParsePrefix("fd00:1:2::1/64")
		s.Peers = []store.Peer{phone}
	})
	h.start().stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Addresses) != 1 {
		t.Errorf("nobody has IPv6 enabled, but the addresses are %v", s.Addresses)
	}

	phone.Address6 = netip.MustParseAddr("fd00:1:2::2")
	h.edit(func(s *store.State) { s.Peers[0] = phone })
	h.start().stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Addresses) != 2 || len(s.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("addresses %v, peers %+v", s.Addresses, s.Peers)
	}
	h.echo(":7")
	var v4, v6 net.Conn
	h.inside(h.connectClient(state, phone, key), func() {
		var err error
		v4, err = net.Dial("udp", "10.8.0.1:7")
		must(t, err)
		v6, err = net.Dial("udp", "[fd00:1:2::1]:7")
		must(t, err)
	})
	if !ping(v6, 1) || !ping(v4, 2) {
		t.Error("the tunnel does not pass IPv6 or IPv4")
	}
	p := h.start()
	if !strings.Contains(p.log.String(), "changes=0") {
		t.Errorf("a second run changed something:\n%s", p.log)
	}
	p.stop(t, syscall.SIGTERM)

	t.Log("only IPv4 is left after disabling IPv6")
	h.edit(func(s *store.State) { s.Peers[0].Address6 = netip.Addr{} })
	h.start().stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Addresses) != 1 || !ping(v4, 3) {
		t.Errorf("IPv4 is broken or IPv6 is still there: %v", s.Addresses)
	}

	t.Log("IPv6 is disabled on the host")
	phone.Address6 = netip.MustParseAddr("fd00:1:2::2")
	h.edit(func(s *store.State) { s.Peers[0] = phone })
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/wg0/disable_ipv6", []byte("1"), 0); err != nil {
		t.Skipf("sysctl is not available: %v", err)
	}
	p = h.start()
	if !strings.Contains(p.log.String(), "IPv6 is disabled") || !ping(v4, 4) {
		t.Errorf("want a warning and working IPv4:\n%s", p.log)
	}
	p.stop(t, syscall.SIGTERM)
}

func TestForeignInterface(t *testing.T) {
	h := newHost(t)
	h.start().stop(t, syscall.SIGTERM)
	ours := h.snapshot()

	// The state file is lost: the panel must neither touch wg0 nor create a new
	// key.
	saved, err := os.ReadFile(statePath())
	must(t, err)
	must(t, os.Remove(statePath()))
	if out := h.runFail("serve"); !strings.Contains(out, "data directory") {
		t.Errorf("unclear error: %s", out)
	}
	if _, err := os.Stat(statePath()); !os.IsNotExist(err) {
		t.Error("a new state file was created")
	}

	// The file exists, but the key in the kernel is different.
	must(t, os.WriteFile(statePath(), saved, 0o600))
	h.edit(func(s *store.State) {
		k, _ := wgtypes.GeneratePrivateKey()
		s.Server.PrivateKey, s.Server.ListenPort = store.NewSecret(k), 4242
	})
	for _, cmd := range []string{"serve", "teardown"} {
		if out := h.runFail(cmd); !strings.Contains(out, "key does not match") {
			t.Errorf("%s: unclear error: %s", cmd, out)
		}
	}
	if now := h.snapshot(); now.PrivateKey != ours.PrivateKey || now.ListenPort != ours.ListenPort || !now.Up {
		t.Error("the foreign interface was changed")
	}
}

func TestForeignRoute(t *testing.T) {
	h := newHost(t)
	h.start().stop(t, syscall.SIGTERM)

	// The host's own route to the same network as behind the peer.
	lo, err := netlink.LinkByName("lo")
	must(t, err)
	_, dst, _ := net.ParseCIDR("192.168.2.0/24")
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: lo.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}))

	peer, _ := newPeer(t, "lxc", "10.8.0.2", "192.168.2.0/24", "192.168.3.0/24")
	h.edit(func(s *store.State) { s.Peers = []store.Peer{peer} })
	p := h.start() // a conflict does not prevent startup
	if !strings.Contains(p.log.String(), "foreign route") {
		t.Errorf("the conflict was not reported:\n%s", p.log)
	}
	p.stop(t, syscall.SIGTERM)

	if s := h.snapshot(); len(s.Peers) != 1 || len(s.Routes) != 1 || s.Routes[0].String() != "192.168.3.0/24" {
		t.Errorf("want a peer and one route: %+v", s)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Dst: dst}, netlink.RT_FILTER_DST)
	must(t, err)
	if len(routes) != 1 || routes[0].LinkIndex != lo.Attrs().Index {
		t.Errorf("the foreign route was changed: %v", routes)
	}
}

// TestForwardRules checks that port forwarding rules survive a restart unchanged
// and leave no trace after they are removed.
func TestForwardRules(t *testing.T) {
	h := newHost(t)
	p := h.start()
	p.stop(t, syscall.SIGTERM)
	phone, _ := newPeer(t, "phone", "10.8.0.2")
	h.edit(func(s *store.State) {
		s.Peers = []store.Peer{phone}
		s.Forwards = []store.Forward{
			{ID: "a", Name: "web", Proto: store.Both, Port: 80, Target: phone.Address, TargetPort: 8080, Enabled: true},
			{ID: "b", Name: "game", Proto: store.UDP, Port: 1000, PortEnd: 1010, Target: phone.Address, Enabled: true},
		}
	})
	p = h.start()
	p.stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Forwards) != 3 {
		t.Fatalf("want 3 rules: %v\n%s", s.Forwards, p.log)
	}
	p = h.start()
	p.stop(t, syscall.SIGTERM)
	if !strings.Contains(p.log.String(), "changes=0") {
		t.Errorf("a second run changed something:\n%s", p.log)
	}

	h.edit(func(s *store.State) { s.Peers[0].Enabled = false })
	p = h.start()
	p.stop(t, syscall.SIGTERM)
	if s := h.snapshot(); len(s.Forwards) != 0 {
		t.Errorf("rules to a disabled peer are still there: %v", s.Forwards)
	}

	h.edit(func(s *store.State) { s.Peers[0].Enabled = true })
	p = h.start()
	p.stop(t, syscall.SIGTERM)
	must(t, h.k.DeleteLink()) // teardown removes the rules even without wg0
	if out, err := exec.Command(binary, "teardown").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if s := h.snapshot(); len(s.Forwards) != 0 {
		t.Errorf("teardown left rules behind: %v", s.Forwards)
	}
}
