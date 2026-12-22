package web

import (
	"bytes"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/Den4enko/wgpanel/internal/panel"
	"github.com/Den4enko/wgpanel/internal/store"
	"github.com/Den4enko/wgpanel/internal/wg"
)

type fakeKernel struct{ err error }

func (*fakeKernel) Snapshot() (wg.Snapshot, error)             { return wg.Snapshot{}, nil }
func (*fakeKernel) Apply(wg.Action) error                      { return nil }
func (*fakeKernel) Forwarding() bool                           { return true }
func (*fakeKernel) Listening(store.Proto) ([]uint16, error)    { return []uint16{22}, nil }
func (*fakeKernel) DeleteLink() error                          { return nil }
func (k *fakeKernel) Stats() (map[wgtypes.Key]wg.Stats, error) { return nil, k.err }

const password = "correct horse"

type site struct {
	t   *testing.T
	s   *Server
	h   http.Handler
	dir string
	log bytes.Buffer
	c   *http.Cookie
	k   *fakeKernel
}

func newSite(t *testing.T) *site {
	t.Helper()
	x := &site{t: t, dir: t.TempDir(), k: &fakeKernel{}}
	state, err := store.New(netip.MustParsePrefix("10.8.0.1/24"), 51820, 1420)
	if err != nil {
		t.Fatal(err)
	}
	state.Server.Endpoint = "vpn.example.com"
	statePath := filepath.Join(x.dir, "state.json")
	if err := store.Save(statePath, state); err != nil {
		t.Fatal(err)
	}
	p, _, err := panel.Open(statePath, x.k, state)
	if err != nil {
		t.Fatal(err)
	}
	x.s = New(p, filepath.Join(x.dir, "password"), slog.New(slog.NewTextHandler(&x.log, nil)))
	x.h = x.s.Handler()
	return x
}

func (x *site) setPassword(p string) {
	x.t.Helper()
	if err := store.SetPassword(filepath.Join(x.dir, "password"), []byte(p)); err != nil {
		x.t.Fatal(err)
	}
}

func (x *site) do(method, path string, body url.Values, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body.Encode()))
	r.RemoteAddr = "127.0.0.1:1234"
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	if x.c != nil {
		r.AddCookie(x.c)
	}
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, r)
	return w
}

func (x *site) login() {
	x.t.Helper()
	x.setPassword(password)
	w := x.do("POST", "/login", url.Values{"password": {password}})
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		x.t.Fatalf("login: %d", w.Code)
	}
	x.c = w.Result().Cookies()[0]
}

func (x *site) peerID() string {
	x.t.Helper()
	return x.s.panel.View(time.Now()).Peers[0].ID
}

func TestLoginRequired(t *testing.T) {
	x := newSite(t)
	if w := x.do("GET", "/login", nil); !strings.Contains(w.Body.String(), "wgpanel passwd") {
		t.Error("no hint on how to set the password")
	}
	if w := x.do("POST", "/login", url.Values{"password": {""}}); w.Code != http.StatusForbidden {
		t.Errorf("login without a password set: %d", w.Code)
	}
	for _, path := range []string{"/", "/status", "/settings", "/peers/new", "/peers/x/edit", "/anything"} {
		if w := x.do("GET", path, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("GET %s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/peers", "/settings", "/peers/x/delete", "/peers/x/reissue"} {
		if w := x.do("POST", path, nil, "HX-Request", "true"); w.Code != 401 || w.Header().Get("HX-Redirect") != "/login" {
			t.Errorf("POST %s: %d", path, w.Code)
		}
	}
}

func TestSession(t *testing.T) {
	x := newSite(t)
	x.login()
	if !x.c.HttpOnly || !x.c.Secure || x.c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie flags: %+v", x.c)
	}
	if w := x.do("GET", "/", nil); w.Code != 200 {
		t.Fatalf("main page: %d", w.Code)
	}
	x.setPassword("another password")
	if w := x.do("GET", "/", nil); w.Code == 200 {
		t.Error("the session survived a password change")
	}
	x.login()
	x.do("POST", "/logout", nil)
	if w := x.do("GET", "/", nil); w.Code == 200 {
		t.Error("the session survived a logout")
	}
}

func TestLoginLimit(t *testing.T) {
	x := newSite(t)
	x.setPassword(password)
	try := func(pw, xff string) int {
		return x.do("POST", "/login", url.Values{"password": {pw}}, "X-Forwarded-For", xff).Code
	}
	for range maxFailures {
		// The first part of the header is forged by the client, the last one counts.
		if c := try("wrong-password", "1.1.1.1, 203.0.113.5"); c != 401 {
			t.Fatalf("want 401, got %d", c)
		}
	}
	if c := try(password, "9.9.9.9, 203.0.113.5"); c != 429 {
		t.Errorf("after %d failures want 429, got %d", maxFailures, c)
	}
	if c := try(password, "198.51.100.7"); c != http.StatusSeeOther {
		t.Errorf("another client is blocked: %d", c)
	}
	if strings.Contains(x.log.String(), "wrong-password\n") || strings.Contains(x.log.String(), password) {
		t.Error("the password got into the log")
	}
}

func TestCSRF(t *testing.T) {
	x := newSite(t)
	x.login()
	for _, h := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "https://evil.example"}} {
		if w := x.do("POST", "/peers", url.Values{"name": {"x"}}, h...); w.Code != http.StatusForbidden {
			t.Errorf("%v: %d", h, w.Code)
		}
	}
	if n := len(x.s.panel.View(time.Now()).Peers); n != 0 {
		t.Errorf("peers created: %d", n)
	}
}

var privateKey = regexp.MustCompile(`PrivateKey = (\S+)`)

func TestPrivateKeyIsShownOnce(t *testing.T) {
	x := newSite(t)
	x.login()
	w := x.do("POST", "/peers", url.Values{"name": {"phone"}}, "Sec-Fetch-Site", "same-origin")
	m := privateKey.FindStringSubmatch(html.UnescapeString(w.Body.String()))
	if w.Code != 200 || m == nil || !strings.Contains(w.Body.String(), `class="qr"`) {
		t.Fatalf("no config in the response: %d\n%s", w.Code, w.Body)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control: %q", cc)
	}
	key := m[1]
	for _, path := range []string{"/", "/status", "/peers/" + x.peerID() + "/edit"} {
		w := x.do("GET", path, nil)
		if w.Code != 200 || strings.Contains(html.UnescapeString(w.Body.String()), key) {
			t.Errorf("GET %s: code %d, or the key is shown again", path, w.Code)
		}
	}
	filepath.WalkDir(x.dir, func(path string, d os.DirEntry, _ error) error {
		if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), key) {
			t.Errorf("the private key was written to %s", path)
		}
		return nil
	})
	if strings.Contains(x.log.String(), key) {
		t.Error("the private key is in the log")
	}
}

func TestActions(t *testing.T) {
	x := newSite(t)
	x.login()
	evil := `<script>alert(1)</script>`
	if w := x.do("POST", "/peers", url.Values{"name": {evil}}); w.Code != 200 || strings.Contains(w.Body.String(), "<script>alert") {
		t.Fatalf("the name is not escaped: %d", w.Code)
	}
	id := x.peerID()
	steps := []struct {
		path string
		form url.Values
		code int
		want string
	}{
		{"/peers", url.Values{"name": {"x"}, "address": {"10.8.0.2"}}, 422, "already taken"},
		{"/peers", url.Values{"name": {"x"}, "address": {"abc"}}, 422, "is not a valid address"},
		{"/peers", url.Values{"name": {""}}, 422, "the name must be"},
		{"/peers", url.Values{"name": {"x"}, "route": {"custom"}}, 422, "at least one network"},
		{"/peers/" + id + "/edit", url.Values{"name": {"lxc"}, "subnets": {"192.168.2.7/24"}}, 200, "Set up a Linux gateway"},
		{"/peers/" + id + "/edit", url.Values{"name": {"lxc"}, "subnets": {"10.8.0.0/16"}}, 422, "overlaps"},
		{"/peers/" + id + "/edit", url.Values{"name": {"lxc"}, "ipv6": {"on"}}, 200, "<dt>IPv6</dt>"},
		{"/peers/" + id + "/enabled", url.Values{"enabled": {"false"}}, 200, "Disabled"},
		{"/peers/" + id + "/reissue", nil, 200, "PrivateKey"},
		{"/settings", url.Values{"endpoint": {"a b"}, "port": {"51820"}}, 422, "is not a valid domain"},
		{"/settings", url.Values{"endpoint": {"new.example.com"}, "port": {"51820"}}, 200, "config outdated"},
		{"/peers/" + id + "/updated", nil, 200, "lxc"},
		{"/peers/" + id + "/delete", nil, 200, "No devices yet"},
		{"/peers/" + id + "/delete", nil, 404, "no longer exists"},
	}
	for _, st := range steps {
		w := x.do("POST", st.path, st.form)
		if w.Code != st.code || !strings.Contains(w.Body.String(), st.want) {
			t.Errorf("%s %v: %d, want %d and %q\n%s", st.path, st.form, w.Code, st.code, st.want, w.Body)
		}
	}
}

func TestStatic(t *testing.T) {
	x := newSite(t)
	for name := range contentTypes {
		if w := x.do("GET", "/static/"+name, nil); w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := x.do("GET", "/static/index.html", nil); w.Code != 404 {
		t.Errorf("a template is served: %d", w.Code)
	}
}

func TestTemplatesAreReleased(t *testing.T) {
	x := newSite(t)
	x.do("GET", "/login", nil)
	x.s.Tick(time.Now().Add(idleTimeout / 2))
	if x.s.tmpl.t == nil {
		t.Error("unloaded too early")
	}
	x.s.Tick(time.Now().Add(idleTimeout * 2))
	if x.s.tmpl.t != nil {
		t.Error("not unloaded when idle")
	}
	if w := x.do("GET", "/login", nil); w.Code != 200 {
		t.Error("not loaded again")
	}
}

func TestFormat(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1500: "1.5 KB", 250_000_000: "250 MB", 1_234_000_000: "1.2 GB"} {
		if got := formatBytes(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

func TestHealthz(t *testing.T) {
	x := newSite(t) // no login and no password set
	if w := x.do("GET", "/healthz", nil); w.Code != 200 {
		t.Errorf("healthy: %d", w.Code)
	}
	if x.s.tmpl.t != nil {
		t.Error("the check loaded the templates")
	}
	x.k.err = errors.New("secret detail")
	w := x.do("GET", "/healthz", nil)
	if w.Code != 503 || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("unhealthy: %d %s", w.Code, w.Body)
	}
}

func TestForwardPages(t *testing.T) {
	x := newSite(t)
	if w := x.do("POST", "/forwards", nil); w.Code != 303 {
		t.Fatalf("without a login: %d", w.Code)
	}
	x.login()
	x.do("POST", "/peers", url.Values{"name": {"home"}, "subnets": {"192.168.2.0/24"}})
	rule := func(kv ...string) url.Values {
		v := url.Values{"name": {"<b>web"}, "proto": {"tcp"}, "port": {"80"}, "target": {"10.8.0.2"}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	var id string
	for _, st := range []struct {
		method, path string
		form         url.Values
		code         int
		want         string
	}{
		{"GET", "/forwards/new", nil, 200, "home (10.8.0.2)"},
		{"POST", "/forwards", rule("port", "abc"), 422, "is not a number"},
		{"POST", "/forwards", rule("port", "70000"), 422, "is not a number"},
		{"POST", "/forwards", rule("port", "90-80"), 422, "greater than the first"},
		{"POST", "/forwards", rule("port", "22"), 422, "already used by a program"},
		{"POST", "/forwards", rule("target", "custom", "address", "8.8.8.8"), 422, "neither a device"},
		{"POST", "/forwards", rule("target", "custom", "address", "x"), 422, "not a valid address"},
		{"POST", "/forwards", rule("target", ""), 422, "choose a device"},
		{"POST", "/forwards", rule("target", "custom", "address", "192.168.2.5", "target_port", "8080"), 200, "192.168.2.5:8080"},
		{"GET", "/forwards/ID/edit", nil, 200, `value="192.168.2.5"`},
		{"POST", "/forwards/ID/edit", rule("port", "8000-8010", "proto", "both"), 200, "TCP &#43; UDP 8000-8010"},
		{"POST", "/forwards/ID/enabled", url.Values{"enabled": {"false"}}, 200, "Disabled"},
		{"GET", "/forwards/ID/delete", nil, 200, "will be closed"},
		{"GET", "/forwards/ID/other", nil, 404, ""},
		{"POST", "/forwards/ID/delete", nil, 200, "Open a port of the server"},
		{"POST", "/forwards/ID/delete", nil, 404, "no longer exists"},
	} {
		if id == "" {
			if v := x.s.panel.View(time.Now()).Forwards; len(v) > 0 {
				id = v[0].ID
			}
		}
		w := x.do(st.method, strings.Replace(st.path, "ID", id, 1), st.form)
		if w.Code != st.code || !strings.Contains(w.Body.String(), st.want) || strings.Contains(w.Body.String(), "<b>web") {
			t.Errorf("%s %s %v: %d, want %d and %q\n%s", st.method, st.path, st.form, w.Code, st.code, st.want, w.Body)
		}
	}
}

func TestVPNHandler(t *testing.T) {
	x := newSite(t)
	main := x.h
	x.h = x.s.VPNHandler()
	x.login()
	if x.c.Secure || x.c.Name != "wgpanel" || !x.c.HttpOnly || x.c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie: %+v", x.c)
	}
	if w := x.do("GET", "/", nil); w.Code != 200 {
		t.Errorf("inside the VPN: %d", w.Code)
	}
	// Over plain HTTP browsers send no Sec-Fetch-Site: only Origin is left, and
	// with "no-referrer" even that would be "null" for the login form.
	for origin, code := range map[string]int{"http://example.com": 303, "http://evil.example": 403, "null": 403} {
		w := x.do("POST", "/login", url.Values{"password": {password}}, "Origin", origin)
		if w.Code != code || w.Header().Get("Referrer-Policy") != "same-origin" && code == 303 {
			t.Errorf("Origin %s: %d %v", origin, w.Code, w.Header())
		}
	}
	x.h = main
	if w := x.do("GET", "/", nil); w.Code != 303 {
		t.Errorf("the cookie without Secure must not work outside the VPN: %d", w.Code)
	}
}
