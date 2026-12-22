package web

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Den4enko/wgpanel/internal/store"
)

const (
	// The __Host- prefix makes the browser accept the cookie only with Secure,
	// Path=/ and no Domain, so a neighbouring subdomain cannot replace it.
	cookieName = "__Host-wgpanel"
	// Inside the VPN the panel is opened over plain HTTP, where browsers refuse
	// Secure cookies and that prefix. WireGuard already encrypts the traffic.
	vpnCookieName = "wgpanel"
	sessionTTL    = 7 * 24 * time.Hour

	maxFailures = 5
	failWindow  = 15 * time.Minute
)

// auth holds sessions and failed login attempts. Everything is in memory: after
// a restart of the panel users have to log in again.
type auth struct {
	passwordFile string

	mu       sync.Mutex
	sessions map[[32]byte]session // keyed by the SHA-256 of the token
	failures map[netip.Prefix]failure

	// bcrypt is slow by design. Passwords are checked one at a time, so that
	// guessing cannot take over the only CPU of a small server.
	bcrypt sync.Mutex
}

type session struct {
	expires time.Time
	hash    []byte // password hash at login: changing the password ends the sessions
}

type failure struct {
	count int
	until time.Time
}

func newAuth(passwordFile string) *auth {
	return &auth{passwordFile: passwordFile,
		sessions: map[[32]byte]session{}, failures: map[netip.Prefix]failure{}}
}

func (a *auth) valid(r *http.Request) bool {
	c, err := r.Cookie(cookieFor(r))
	if err != nil {
		return false
	}
	a.mu.Lock()
	s, ok := a.sessions[sha256.Sum256([]byte(c.Value))]
	a.mu.Unlock()
	if !ok || time.Now().After(s.expires) {
		return false
	}
	hash, err := store.PasswordHash(a.passwordFile)
	return err == nil && bytes.Equal(hash, s.hash)
}

type loginResult int

const (
	loginOK loginResult = iota
	loginWrong
	loginBlocked
)

// login checks the password and sets the cookie on success.
func (a *auth) login(w http.ResponseWriter, r *http.Request, hash []byte, password string) loginResult {
	client := clientNet(r)
	a.bcrypt.Lock()
	defer a.bcrypt.Unlock()

	now := time.Now()
	a.mu.Lock()
	f := a.failures[client]
	a.mu.Unlock()
	if now.After(f.until) {
		f = failure{}
	}
	if f.count >= maxFailures {
		return loginBlocked
	}

	if !store.CheckPassword(hash, password) {
		a.mu.Lock()
		if len(a.failures) >= 4096 { // guessing must not eat up the memory
			clear(a.failures)
		}
		a.failures[client] = failure{f.count + 1, now.Add(failWindow)}
		a.mu.Unlock()
		return loginWrong
	}

	token := rand.Text()
	a.mu.Lock()
	delete(a.failures, client)
	a.sessions[sha256.Sum256([]byte(token))] = session{now.Add(sessionTTL), hash}
	a.mu.Unlock()
	setCookie(w, r, token, int(sessionTTL.Seconds()))
	return loginOK
}

func (a *auth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieFor(r)); err == nil {
		a.mu.Lock()
		delete(a.sessions, sha256.Sum256([]byte(c.Value)))
		a.mu.Unlock()
	}
	setCookie(w, r, "", -1)
}

func (a *auth) purge(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}
	for k, f := range a.failures {
		if now.After(f.until) {
			delete(a.failures, k)
		}
	}
}

type vpnKey struct{}

func fromVPN(r *http.Request) bool { return r.Context().Value(vpnKey{}) != nil }

func cookieFor(r *http.Request) string {
	if fromVPN(r) {
		return vpnCookieName
	}
	return cookieName
}

func setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	//nolint:gosec // without Secure only inside the VPN, see vpnCookieName
	http.SetCookie(w, &http.Cookie{Name: cookieFor(r), Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: !fromVPN(r), SameSite: http.SameSiteStrictMode})
}

// clientNet decides whose attempts are counted. The panel only sees the proxy's
// address, so it takes the last one from X-Forwarded-For: the proxy added it,
// while the earlier ones may come from the client. The header is only trusted
// from a local proxy. IPv6 is counted per /64, which is what one customer gets.
func clientNet(r *http.Request) netip.Prefix {
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	addr := ap.Addr().Unmap()
	if addr.IsLoopback() {
		xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		last := strings.TrimSpace(xff[strings.LastIndex(xff, ",")+1:])
		if a, err := netip.ParseAddr(last); err == nil {
			addr = a.Unmap()
		}
	}
	bits := addr.BitLen()
	if addr.Is6() {
		bits = 64
	}
	p, _ := addr.Prefix(bits)
	return p
}
