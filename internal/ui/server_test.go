package ui

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// newTestApp starts an App (QUIC on localhost, no mDNS) and its UI server.
func newTestApp(t *testing.T, name string) (*App, *Server) {
	t.Helper()
	id, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.Listen("127.0.0.1:0", id)
	if err != nil {
		t.Fatal(err)
	}
	app, err := NewApp(Config{Dir: t.TempDir(), Name: name, ID: id, Listener: ln, IPs: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { app.Run(ctx); close(done) }()
	srv, err := Serve(app, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.Close()
		cancel()
		<-done
		ln.Close()
		app.Close()
	})
	return app, srv
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func do(t *testing.T, method, rawURL, host string, header http.Header, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// login performs the one-time login and returns the session cookie.
func login(t *testing.T, s *Server) *http.Cookie {
	t.Helper()
	resp := do(t, "GET", s.LoginURL(), "", nil, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: status %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(c.Name, "cipher_") {
			return c
		}
	}
	t.Fatal("login set no session cookie")
	return nil
}

func withCookie(c *http.Cookie, origin string) http.Header {
	h := http.Header{"Cookie": {c.Name + "=" + c.Value}}
	if origin != "" {
		h.Set("Origin", origin)
	}
	return h
}

func TestListensOnLoopbackOnly(t *testing.T) {
	_, s := newTestApp(t, "A")
	host, _, err := net.SplitHostPort(s.Addr())
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("UI listens on %q", s.Addr())
	}
}

func TestHostHeaderMustBeOurs(t *testing.T) {
	_, s := newTestApp(t, "A")
	c := login(t, s)
	_, port, _ := net.SplitHostPort(s.Addr())
	base := "http://" + s.Addr()
	for _, h := range []string{"127.0.0.1:" + port, "localhost:" + port} {
		if r := do(t, "GET", base+"/api/state", h, withCookie(c, ""), nil); r.StatusCode != 200 {
			t.Errorf("Host %q: status %d, want 200", h, r.StatusCode)
		}
	}
	// DNS rebinding: an attacker's name resolving to 127.0.0.1.
	for _, h := range []string{"evil.example:" + port, "127.0.0.1", "127.0.0.1:1", "localhost", "127.0.0.1:" + port + ".evil.example", "[::1]:" + port} {
		if r := do(t, "GET", base+"/api/state", h, withCookie(c, ""), nil); r.StatusCode != http.StatusForbidden {
			t.Errorf("Host %q: status %d, want 403", h, r.StatusCode)
		}
	}
}

func TestLoginTokenIsOneTime(t *testing.T) {
	_, s := newTestApp(t, "A")
	first := s.LoginURL()
	u, _ := url.Parse(first)
	wrong := "http://" + s.Addr() + "/?t=" + strings.Repeat("A", len(u.Query().Get("t")))
	if r := do(t, "GET", wrong, "", nil, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong token: status %d", r.StatusCode)
	}
	resp := do(t, "GET", first, "", nil, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	var c *http.Cookie
	for _, k := range resp.Cookies() {
		c = k
	}
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie %+v: want HttpOnly, SameSite=Strict, Path=/", c)
	}
	if strings.Contains(first, c.Value) {
		t.Fatal("the session cookie is the login token (a leaked URL would be a session)")
	}
	// Used once: the same URL no longer logs anyone in...
	if r := do(t, "GET", first, "", nil, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("reused token: status %d", r.StatusCode)
	}
	// ...and there is a fresh one for opening the app again.
	if s.LoginURL() == first {
		t.Fatal("login URL not replaced after use")
	}
	if r := do(t, "GET", s.LoginURL(), "", nil, nil); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("fresh login URL: status %d", r.StatusCode)
	}
}

func TestEverythingNeedsTheSession(t *testing.T) {
	_, s := newTestApp(t, "A")
	base := "http://" + s.Addr()
	for _, p := range []string{"/", "/app.js", "/api/state", "/api/events", "/api/qr.png"} {
		if r := do(t, "GET", base+p, "", nil, nil); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s without session: status %d", p, r.StatusCode)
		}
		bad := http.Header{"Cookie": {"cipher_x=nope"}}
		if r := do(t, "GET", base+p, "", bad, nil); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s with a bad cookie: status %d", p, r.StatusCode)
		}
	}
	c := login(t, s)
	for _, p := range []string{"/", "/app.js", "/style.css", "/swipe.mjs", "/api/state", "/api/qr.png"} {
		if r := do(t, "GET", base+p, "", withCookie(c, ""), nil); r.StatusCode != 200 {
			t.Errorf("%s with session: status %d", p, r.StatusCode)
		}
	}
	if r := do(t, "GET", base+"/swipe.test.mjs", "", withCookie(c, ""), nil); r.StatusCode != http.StatusNotFound {
		t.Errorf("test file served: status %d", r.StatusCode)
	}
}

// Cross-site requests can't change anything: POSTs need our own Origin.
func TestChangesNeedSameOrigin(t *testing.T) {
	_, s := newTestApp(t, "A")
	c := login(t, s)
	u := "http://" + s.Addr() + "/api/unstage"
	body := func() io.Reader { return strings.NewReader(`{"id":"all"}`) }
	for _, o := range []string{"", "http://evil.example", "null", "http://" + s.Addr() + ".evil.example"} {
		if r := do(t, "POST", u, "", withCookie(c, o), body()); r.StatusCode != http.StatusForbidden {
			t.Errorf("Origin %q: status %d, want 403", o, r.StatusCode)
		}
	}
	if r := do(t, "POST", u, "", withCookie(c, "http://"+s.Addr()), body()); r.StatusCode != 200 {
		t.Errorf("own Origin: status %d", r.StatusCode)
	}
	if r := do(t, "GET", u, "", withCookie(c, "http://"+s.Addr()), nil); r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET on an action: status %d", r.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	_, s := newTestApp(t, "A")
	c := login(t, s)
	r := do(t, "GET", "http://"+s.Addr()+"/", "", withCookie(c, ""), nil)
	csp := r.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "frame-ancestors 'none'", "script-src 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP allows inline code: %q", csp)
	}
	for h, want := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"} {
		if got := r.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
}
