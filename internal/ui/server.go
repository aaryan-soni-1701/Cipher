package ui

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/aaryan-soni-1701/cipher/web"
)

// Server is the local web page and its API. It listens on 127.0.0.1 only.
//
// Who may use it: only the browser that opened the one-time login URL
// printed by (and opened by) the app. Logging in swaps that URL's token for
// a session cookie (HttpOnly, SameSite=Strict), and a new login URL replaces
// the used one, so a URL seen by someone else later is worthless.
//
// Other web pages open in the same browser can't use it either:
//   - the Host header must be exactly 127.0.0.1:PORT or localhost:PORT,
//     which stops DNS rebinding (an attacker's domain resolving to 127.0.0.1);
//   - requests that change something must carry our own Origin;
//   - a strict Content-Security-Policy forbids inline and foreign scripts.
type Server struct {
	app    *App
	ln     net.Listener
	http   *http.Server
	port   int
	cookie string // cookie name: per port, since cookies ignore ports

	// OnLogin, if set, is called with the next login URL after each login.
	OnLogin func(next string)

	mu       sync.Mutex
	login    string          // current one-time login token
	sessions map[string]bool // valid session cookie values
}

// Serve starts the page on 127.0.0.1:port (0 = any free port).
func Serve(app *App, port int) (*Server, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("ui: %w", err)
	}
	s := &Server{app: app, ln: ln, port: ln.Addr().(*net.TCPAddr).Port,
		login: randomToken(), sessions: map[string]bool{}}
	s.cookie = "cipher_" + strconv.Itoa(s.port)
	// No overall write timeout: the event stream and uploads are long-lived.
	s.http = &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	go s.http.Serve(ln)
	return s, nil
}

// Addr is the address the page is served on.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// LoginURL is the current one-time URL that opens the app.
func (s *Server) LoginURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("http://127.0.0.1:%d/?t=%s", s.port, s.login)
}

// Close stops the server.
func (s *Server) Close() error { return s.http.Close() }

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) hostOK(h string) bool {
	p := strconv.Itoa(s.port)
	return h == "127.0.0.1:"+p || h == "localhost:"+p
}

func (s *Server) originOK(o string) bool {
	p := strconv.Itoa(s.port)
	return o == "http://127.0.0.1:"+p || o == "http://localhost:"+p
}

func (s *Server) hasSession(r *http.Request) bool {
	c, err := r.Cookie(s.cookie)
	if err != nil || c.Value == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for v := range s.sessions {
		if eq(v, c.Value) {
			return true
		}
	}
	return false
}

func forbid(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	io.WriteString(w, "Open Cipher from the link shown in its terminal window.\n")
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "+
			"img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !s.hostOK(r.Host) {
			forbid(w)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && r.URL.Path == "/" && r.Method == http.MethodGet {
			s.doLogin(w, r, t)
			return
		}
		if !s.hasSession(r) {
			forbid(w)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.originOK(r.Header.Get("Origin")) {
			forbid(w)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) doLogin(w http.ResponseWriter, r *http.Request, t string) {
	s.mu.Lock()
	ok := eq(t, s.login)
	var session, next string
	if ok {
		session = randomToken()
		s.sessions[session] = true
		s.login = randomToken() // one-time: the used URL stops working
		next = fmt.Sprintf("http://127.0.0.1:%d/?t=%s", s.port, s.login)
	}
	s.mu.Unlock()
	if !ok {
		if s.hasSession(r) { // an old URL reloaded in a logged-in browser
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		forbid(w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: session, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode})
	// Redirect so the token isn't left in the address bar or history.
	http.Redirect(w, r, "/", http.StatusSeeOther)
	if s.OnLogin != nil {
		go s.OnLogin(next)
	}
}

var staticFiles = map[string]string{
	"/":          "index.html",
	"/app.js":    "app.js",
	"/style.css": "style.css",
	"/swipe.mjs": "swipe.mjs",
}

func contentType(name string) string {
	switch {
	case len(name) > 5 && name[len(name)-5:] == ".html":
		return "text/html; charset=utf-8"
	case len(name) > 4 && name[len(name)-4:] == ".css":
		return "text/css; charset=utf-8"
	}
	return "text/javascript; charset=utf-8"
}

func (s *Server) routes(mux *http.ServeMux) {
	for path, name := range staticFiles {
		pattern := "GET " + path
		if path == "/" {
			pattern = "GET /{$}" // exactly "/", not every path
		}
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			b, err := web.Files.ReadFile(name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", contentType(name))
			w.Write(b)
		})
	}
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.app.snapshot())
	})
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/qr.png", func(w http.ResponseWriter, r *http.Request) {
		png, err := s.app.link().PNG(320)
		if err != nil {
			http.Error(w, "no QR", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(png)
	})

	type idReq struct {
		ID string `json:"id"`
	}
	// POST-only: the router answers other methods with 405 by itself.
	action := func(path string, fn func(r *http.Request) error) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			if err := fn(r); err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, ErrBusy) {
					code = http.StatusConflict
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		})
	}
	withID := func(fn func(string) error) func(*http.Request) error {
		return func(r *http.Request) error {
			var q idReq
			if err := readJSON(r, &q); err != nil {
				return err
			}
			return fn(q.ID)
		}
	}
	action("/api/unstage", withID(s.app.Unstage))
	action("/api/pair", withID(s.app.PairDevice))
	action("/api/send", withID(s.app.Send))
	action("/api/cancel", withID(s.app.Cancel))
	action("/api/discard", withID(s.app.Discard))
	action("/api/answer", func(r *http.Request) error {
		var q struct {
			ID string `json:"id"`
			OK bool   `json:"ok"`
		}
		if err := readJSON(r, &q); err != nil {
			return err
		}
		return s.app.Answer(q.ID, q.OK)
	})
	action("/api/pair-manual", func(r *http.Request) error {
		var q struct {
			Addr string `json:"addr"`
			Code string `json:"code"`
		}
		if err := readJSON(r, &q); err != nil {
			return err
		}
		return s.app.PairManual(q.Addr, q.Code)
	})
	action("/api/pair-link", func(r *http.Request) error {
		var q struct {
			Link string `json:"link"`
		}
		if err := readJSON(r, &q); err != nil {
			return err
		}
		return s.app.PairLink(q.Link)
	})
	action("/api/pick", func(r *http.Request) error {
		var q struct {
			Folder bool `json:"folder"`
		}
		if err := readJSON(r, &q); err != nil {
			return err
		}
		return s.app.Pick(r.Context(), q.Folder)
	})
	action("/api/open-folder", func(r *http.Request) error { return openPath(s.app.cfg.Dir) })
	action("/api/upload", func(r *http.Request) error {
		q := r.URL.Query()
		if q.Get("dir") == "1" {
			return s.app.UploadDir(q.Get("batch"), q.Get("path"))
		}
		return s.app.Upload(q.Get("batch"), q.Get("path"), r.Body, r.ContentLength)
	})
	action("/api/upload-done", func(r *http.Request) error {
		var q struct {
			Batch string `json:"batch"`
		}
		if err := readJSON(r, &q); err != nil {
			return err
		}
		return s.app.FinishUpload(q.Batch)
	})
}

// events streams the state (Server-Sent Events) whenever it changes,
// checked 5 times a second so progress callbacks never block on it.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	send := func() bool {
		b, err := json.Marshal(s.app.snapshot())
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		fl.Flush()
		return true
	}
	last := s.app.version.Load()
	if !send() {
		return
	}
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		case <-tick.C:
			if v := s.app.version.Load(); v != last {
				last = v
				if !send() {
					return
				}
			}
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// readJSON decodes a small JSON body strictly.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("bad request")
	}
	return nil
}
