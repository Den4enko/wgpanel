package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"

	"github.com/Den4enko/wgpanel/internal/panel"
)

// The files are inside the binary. The kernel loads their pages from disk on
// demand and evicts them by itself; they are not on the Go heap.
//
//go:embed ui
var files embed.FS

const idleTimeout = 5 * time.Minute

// templates parses the templates on first use and drops them when idle.
type templates struct {
	mu   sync.Mutex
	t    *template.Template
	used time.Time
}

func (l *templates) get() (*template.Template, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used = time.Now()
	if l.t == nil {
		t, err := template.New("").Funcs(template.FuncMap{
			"bytes": formatBytes, "ago": formatAgo, "asset": assetURL,
			"addrs": panel.Join[netip.Addr], "join": strings.Join, "prefixes": panel.Join[netip.Prefix],
		}).ParseFS(files, "ui/*.html")
		if err != nil {
			return nil, err
		}
		l.t = t
	}
	return l.t, nil
}

// releaseIdle clears the reference to the templates, so the garbage collector can
// take them, and FreeOSMemory returns the pages to the system right away.
func (l *templates) releaseIdle(now time.Time) {
	l.mu.Lock()
	idle := l.t != nil && now.Sub(l.used) > idleTimeout
	if idle {
		l.t = nil
	}
	l.mu.Unlock()
	if idle {
		debug.FreeOSMemory()
	}
}

// render builds the page in a buffer first: on a template error the client gets
// a proper code 500 instead of half a page with code 200.
func (s *Server) render(w http.ResponseWriter, code int, name string, data any) {
	t, err := s.tmpl.get()
	var buf bytes.Buffer
	if err == nil {
		err = t.ExecuteTemplate(&buf, name, data)
	}
	if err != nil {
		s.log.Error("template not rendered", "name", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = buf.WriteTo(w) // the client is gone, nothing to do
}

var contentTypes = map[string]string{
	"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
	"htmx.min.js": "text/javascript; charset=utf-8", "icon.svg": "image/svg+xml",
}

// assetURL adds a hash of the content to the address. The browser caches the file
// forever, and the address changes when the panel is updated.
func assetURL(name string) (string, error) {
	data, err := files.ReadFile("ui/" + name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "/static/" + name + "?v=" + hex.EncodeToString(sum[:6]), nil
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ct, ok := contentTypes[name] // only this list: templates are not served
	if !ok {
		http.NotFound(w, r)
		return
	}
	f, err := files.Open("ui/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, name, time.Time{}, f.(io.ReadSeeker))
}

// qrSVG draws the QR code as a single vector path: sharp on any screen and with no
// separate file. The library adds the 4-module white margin itself.
func qrSVG(text string) (template.HTML, error) {
	q, err := qrcode.New(text, qrcode.Low) // less redundancy means larger modules
	if err != nil {
		return "", err
	}
	bits := q.Bitmap()
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="qr" viewBox="0 0 %d %[1]d" role="img" aria-label="Configuration QR code" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h%[1]dv%[1]dH0z"/><path fill="#000" d="`, len(bits))
	for y, row := range bits {
		for x := 0; x < len(row); x++ {
			start := x
			for x < len(row) && row[x] {
				x++
			}
			if x > start {
				fmt.Fprintf(&b, "M%d %dh%dv1H%dz", start, y, x-start, start)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	// template.HTML turns escaping off. That is safe here: the string only has
	// numbers in it, the config text itself is not included.
	return template.HTML(b.String()), nil //nolint:gosec // see above
}

func dataURL(text string) template.URL {
	return template.URL("data:application/octet-stream;base64," + base64.StdEncoding.EncodeToString([]byte(text))) //nolint:gosec // base64 only
}

func formatBytes(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v, i := float64(n), 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	format := "%.1f %s"
	if i == 0 || v >= 100 {
		format = "%.0f %s"
	}
	return fmt.Sprintf(format, v, units[i])
}

func formatAgo(t time.Time) string {
	if t.IsZero() {
		return "never connected"
	}
	d := time.Since(t)
	switch {
	case d < 5*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d d ago", int(d.Hours()/24))
	}
}
