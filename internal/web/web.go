// Package web is the HTTP part of the panel: login, pages and peer actions.
//
// The full page is served once. After that htmx requests ready-made pieces of
// HTML and puts them in place, so there is no JSON API and no separate frontend.
package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Den4enko/wgpanel/internal/panel"
	"github.com/Den4enko/wgpanel/internal/store"
)

type Server struct {
	panel *panel.Panel
	auth  *auth
	tmpl  templates
	log   *slog.Logger
}

func New(p *panel.Panel, passwordFile string, log *slog.Logger) *Server {
	return &Server{panel: p, auth: newAuth(passwordFile), log: log}
}

// Tick is called once a minute: it drops what has expired and unloads the UI.
func (s *Server) Tick(now time.Time) {
	s.auth.purge(now)
	s.tmpl.releaseIdle(now)
}

func (s *Server) Handler() http.Handler {
	private := http.NewServeMux()
	private.HandleFunc("GET /{$}", s.index)
	private.HandleFunc("GET /status", s.status)
	private.HandleFunc("GET /settings", s.settingsForm)
	private.HandleFunc("POST /settings", s.settingsSave)
	private.HandleFunc("GET /peers/new", s.createForm)
	private.HandleFunc("POST /peers", s.create)
	private.HandleFunc("GET /peers/{id}/{dialog}", s.peerDialog)
	private.HandleFunc("POST /peers/{id}/edit", s.edit)
	private.HandleFunc("POST /peers/{id}/enabled", s.setEnabled)
	private.HandleFunc("POST /peers/{id}/updated", s.markUpdated)
	private.HandleFunc("POST /peers/{id}/reissue", s.reissue)
	private.HandleFunc("POST /peers/{id}/delete", s.delete)

	private.HandleFunc("GET /forwards/new", s.forwardNew)
	private.HandleFunc("POST /forwards", s.forwardAdd)
	private.HandleFunc("GET /forwards/{id}/{dialog}", s.forwardDialog)
	private.HandleFunc("POST /forwards/{id}/edit", s.forwardEdit)
	private.HandleFunc("POST /forwards/{id}/enabled", s.forwardEnabled)
	private.HandleFunc("POST /forwards/{id}/delete", s.forwardDelete)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/{name}", s.static)
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.Handle("/", s.requireLogin(private))

	// CrossOriginProtection from the standard library guards against CSRF: the
	// browser reports the site a request came from in Sec-Fetch-Site and Origin.
	return secureHeaders(http.NewCrossOriginProtection().Handler(mux))
}

// VPNHandler is Handler for a listener that only accepts connections from inside
// the VPN. It must not be used for any other: the cookie is not marked Secure.
func (s *Server) VPNHandler() http.Handler {
	next := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), vpnKey{}, true)))
	})
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "+
			"img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		// Not no-referrer: with it browsers send "Origin: null" with forms, and over
		// plain HTTP, inside the VPN, Origin is all the CSRF check has to go by.
		h.Set("Referrer-Policy", "same-origin")
		// For everything except static: a response may contain a private key.
		h.Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.auth.valid(r):
			next.ServeHTTP(w, r)
		case r.Header.Get("HX-Request") != "":
			// htmx must not put the login page inside the current one.
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
	})
}

// healthz is polled by the container's health check. It does not touch the
// templates, otherwise the UI would never be unloaded. It needs no login, so the
// reason for a failure only goes to the log.
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	if err := s.panel.Healthy(); err != nil {
		s.log.Error("unhealthy", "err", err)
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok\n")
}

// --- login ---

type loginData struct {
	Error      string
	NoPassword bool
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth.valid(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_, err := store.PasswordHash(s.auth.passwordFile)
	s.render(w, http.StatusOK, "login.html", loginData{NoPassword: errors.Is(err, fs.ErrNotExist)})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	hash, err := store.PasswordHash(s.auth.passwordFile)
	if errors.Is(err, fs.ErrNotExist) {
		s.render(w, http.StatusForbidden, "login.html", loginData{NoPassword: true})
		return
	}
	if err != nil {
		s.log.Error("reading the password", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	switch s.auth.login(w, r, hash, r.PostFormValue("password")) {
	case loginOK:
		s.log.Info("logged in", "client", clientNet(r))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case loginWrong:
		s.log.Warn("wrong password", "client", clientNet(r))
		s.render(w, http.StatusUnauthorized, "login.html", loginData{Error: "Wrong password"})
	case loginBlocked:
		w.Header().Set("Retry-After", strconv.Itoa(int(failWindow.Seconds())))
		s.render(w, http.StatusTooManyRequests, "login.html",
			loginData{Error: "Too many attempts. Try again in 15 minutes"})
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.auth.logout(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- main page ---

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "index.html", s.panel.View(time.Now()))
}

// status only serves the parts that change. Each is marked with hx-swap-oob, and
// htmx places them by id without touching expanded cards or the focus.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "status", s.panel.View(time.Now()))
}

// done closes the dialog and redraws the list.
func (s *Server) done(w http.ResponseWriter) {
	h := w.Header()
	h.Set("HX-Retarget", "#main")
	h.Set("HX-Reswap", "innerHTML")
	// It has to be after settle: before that htmx has not attached handlers to
	// the new buttons, and a quick click after closing the dialog would be lost.
	h.Set("HX-Trigger-After-Settle", "close-dialog")
	s.render(w, http.StatusOK, "main", s.panel.View(time.Now()))
}

// --- dialogs ---

// form is the data of any form. Values are kept as strings, so that after an
// error users get back exactly what they typed.
type form struct {
	Error string
	Peer  panel.PeerView
	View  panel.View

	Name, Address, Subnets string
	Route, Custom          string // Route: auto, all or custom
	IPv6                   bool
	Endpoint, Port, DNS    string
}

func readForm(r *http.Request) form {
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	return form{Name: get("name"), Address: get("address"), Subnets: get("subnets"),
		IPv6: get("ipv6") == "on", Route: get("route"), Custom: get("custom"),
		Endpoint: get("endpoint"), Port: get("port"), DNS: get("dns")}
}

func (f form) peerInput() (in panel.PeerInput, err error) {
	in.Name, in.IPv6 = f.Name, f.IPv6
	if f.Address != "" {
		if in.Address, err = netip.ParseAddr(f.Address); err != nil {
			return in, fmt.Errorf("IP address: %q is not a valid address", f.Address)
		}
	}
	if in.Subnets, err = parsePrefixes(f.Subnets); err != nil {
		return in, fmt.Errorf("networks: %w", err)
	}
	switch f.Route {
	case "", "auto":
	case "all":
		in.ClientAllowedIPs = []netip.Prefix{panel.All4}
	case "custom":
		if in.ClientAllowedIPs, err = parsePrefixes(f.Custom); err != nil {
			return in, fmt.Errorf("custom routes: %w", err)
		}
		if len(in.ClientAllowedIPs) == 0 {
			return in, errors.New("custom routes: enter at least one network")
		}
	default:
		return in, errors.New("unknown routing option")
	}
	return in, nil
}

// parsePrefixes accepts a list separated by commas, spaces or newlines.
// A single address becomes a /32, host bits are dropped.
func parsePrefixes(s string) (out []netip.Prefix, err error) {
	for _, f := range split(s) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, addrErr := netip.ParseAddr(f)
			if addrErr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q is not a valid subnet, example: 192.168.2.0/24", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(", ;\r\n\t", r) })
}

func (s *Server) fail(w http.ResponseWriter, name string, f form, err error) {
	s.log.Warn("action failed", "form", name, "err", err)
	f.Error = err.Error()
	s.render(w, errorCode(err, http.StatusUnprocessableEntity), name, f)
}

func (s *Server) createForm(w http.ResponseWriter, r *http.Request) {
	v := s.panel.View(time.Now())
	if v.Server.Endpoint == "" { // no config can be built without the server address
		s.settingsForm(w, r)
		return
	}
	s.render(w, http.StatusOK, "create", form{View: v, Route: "auto"})
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	f := readForm(r)
	in, err := f.peerInput()
	var cfg panel.Config
	if err == nil {
		cfg, err = s.panel.Create(in)
	}
	if err != nil {
		f.View = s.panel.View(time.Now())
		s.fail(w, "create", f, err)
		return
	}
	s.log.Info("peer created", "name", cfg.PeerName)
	s.showConfig(w, cfg)
}

// showConfig is the only response that contains a client's private key.
func (s *Server) showConfig(w http.ResponseWriter, cfg panel.Config) {
	qr, err := qrSVG(cfg.Text)
	if err != nil { // too long for a QR code, but the file is still served
		s.log.Warn("QR code not built", "err", err)
	}
	s.render(w, http.StatusOK, "config", map[string]any{
		"Config": cfg, "QR": qr, "Download": dataURL(cfg.Text), "View": s.panel.View(time.Now()),
	})
}

func (s *Server) peerDialog(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("dialog")
	if name != "edit" && name != "reissue" && name != "delete" {
		http.NotFound(w, r)
		return
	}
	v := s.panel.View(time.Now())
	p, err := v.Peer(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	f := form{Peer: p, View: v, Name: p.Name, Subnets: panel.Join(p.Subnets), Route: "auto", IPv6: p.Address6.IsValid()}
	if len(p.ClientAllowedIPs) == 1 && p.ClientAllowedIPs[0] == panel.All4 {
		f.Route = "all"
	} else if len(p.ClientAllowedIPs) > 0 {
		f.Route, f.Custom = "custom", panel.Join(p.ClientAllowedIPs)
	}
	s.render(w, http.StatusOK, name, f)
}

func (s *Server) edit(w http.ResponseWriter, r *http.Request) {
	f := readForm(r)
	in, err := f.peerInput()
	if err == nil {
		err = s.panel.Edit(r.PathValue("id"), in)
	}
	if err != nil {
		f.View = s.panel.View(time.Now())
		f.Peer, _ = f.View.Peer(r.PathValue("id"))
		s.fail(w, "edit", f, err)
		return
	}
	s.done(w)
}

func (s *Server) reissue(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.panel.Reissue(r.PathValue("id"))
	if err != nil {
		f := form{View: s.panel.View(time.Now())}
		f.Peer, _ = f.View.Peer(r.PathValue("id"))
		s.fail(w, "reissue", f, err)
		return
	}
	s.log.Info("key reissued", "name", cfg.PeerName)
	s.showConfig(w, cfg)
}

// Actions without a form: errors are shown in a toast.

func (s *Server) setEnabled(w http.ResponseWriter, r *http.Request) {
	s.simple(w, s.panel.SetEnabled(r.PathValue("id"), r.PostFormValue("enabled") == "true"))
}

func (s *Server) markUpdated(w http.ResponseWriter, r *http.Request) {
	s.simple(w, s.panel.MarkUpdated(r.PathValue("id")))
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) {
	s.simple(w, s.panel.Delete(r.PathValue("id")))
}

func (s *Server) simple(w http.ResponseWriter, err error) {
	if err != nil {
		s.log.Warn("action failed", "err", err)
		http.Error(w, err.Error(), errorCode(err, http.StatusInternalServerError))
		return
	}
	s.done(w)
}

func (s *Server) settingsForm(w http.ResponseWriter, r *http.Request) {
	srv := s.panel.View(time.Now()).Server
	f := form{Endpoint: srv.Endpoint, Port: strconv.Itoa(srv.Port), DNS: panel.Join(srv.DNS)}
	if f.Endpoint == "" { // a hint: the address the panel was opened at
		f.Endpoint = r.Host
		if host, _, err := net.SplitHostPort(r.Host); err == nil {
			f.Endpoint = host
		}
	}
	s.render(w, http.StatusOK, "settings", f)
}

func (s *Server) settingsSave(w http.ResponseWriter, r *http.Request) {
	f := readForm(r)
	port, err := strconv.Atoi(f.Port)
	if err != nil {
		err = errors.New("the port must be a number")
	}
	var dns []netip.Addr
	for _, d := range split(f.DNS) {
		a, addrErr := netip.ParseAddr(d)
		if addrErr != nil || a.Zone() != "" {
			err = fmt.Errorf("DNS: %q is not a valid IP address", d)
			break
		}
		dns = append(dns, a)
	}
	if err == nil {
		err = s.panel.SetServer(f.Endpoint, port, dns)
	}
	if err != nil {
		s.fail(w, "settings", f, err)
		return
	}
	s.done(w)
}
