package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/discovery"
)

// page acts like the web page of one app instance.
type page struct {
	t      *testing.T
	app    *App
	srv    *Server
	cookie *http.Cookie
}

func newPage(t *testing.T, name string) *page {
	app, srv := newTestApp(t, name)
	return &page{t: t, app: app, srv: srv, cookie: login(t, srv)}
}

func (p *page) id() string   { return p.app.cfg.ID.Fingerprint.String() }
func (p *page) addr() string { return "127.0.0.1:" + strconv.Itoa(p.app.port) }

func (p *page) req(method, path string, body io.Reader) (int, map[string]any) {
	p.t.Helper()
	r := do(p.t, method, "http://"+p.srv.Addr()+path, "", withCookie(p.cookie, "http://"+p.srv.Addr()), body)
	var m map[string]any
	json.NewDecoder(r.Body).Decode(&m)
	return r.StatusCode, m
}

func (p *page) post(path string, v any) (int, map[string]any) {
	p.t.Helper()
	b, _ := json.Marshal(v)
	return p.req("POST", path, bytes.NewReader(b))
}

func (p *page) mustPost(path string, v any) {
	p.t.Helper()
	if code, m := p.post(path, v); code != 200 {
		p.t.Fatalf("%s %v: %d %v", path, v, code, m)
	}
}

func (p *page) state() stateJSON {
	p.t.Helper()
	r := do(p.t, "GET", "http://"+p.srv.Addr()+"/api/state", "", withCookie(p.cookie, ""), nil)
	var s stateJSON
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		p.t.Fatal(err)
	}
	return s
}

// wait polls the state until ok returns true.
func (p *page) wait(what string, ok func(stateJSON) bool) stateJSON {
	p.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		s := p.state()
		if ok(s) {
			return s
		}
		if time.Now().After(deadline) {
			b, _ := json.MarshalIndent(s, "", " ")
			p.t.Fatalf("%s: timed out waiting for %s; state:\n%s", p.app.cfg.Name, what, b)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (p *page) prompt(kind string) promptJSON {
	p.t.Helper()
	var got promptJSON
	p.wait(kind+" prompt", func(s stateJSON) bool {
		for _, q := range s.Prompts {
			if q.Kind == kind {
				got = q
				return true
			}
		}
		return false
	})
	return got
}

func (p *page) answer(q promptJSON, ok bool) {
	p.t.Helper()
	p.mustPost("/api/answer", map[string]any{"id": q.ID, "ok": ok})
}

func (p *page) paired(other *page) bool {
	for _, d := range p.state().Devices {
		if d.ID == other.id() && d.Paired {
			return true
		}
	}
	return false
}

func (p *page) waitPaired(other *page) {
	p.t.Helper()
	p.wait("paired with "+other.app.cfg.Name, func(stateJSON) bool { return p.paired(other) })
}

func (p *page) hasNotice(sub string) bool {
	for _, n := range p.state().Notices {
		if strings.Contains(n.Text, sub) {
			return true
		}
	}
	return false
}

func (p *page) waitNotice(sub string) {
	p.t.Helper()
	p.wait("notice "+sub, func(stateJSON) bool { return p.hasNotice(sub) })
}

func (p *page) upload(batch, rel string, data []byte) (int, map[string]any) {
	q := url.Values{"batch": {batch}, "path": {rel}}
	return p.req("POST", "/api/upload?"+q.Encode(), bytes.NewReader(data))
}

func (p *page) lastTransfer() xferJSON {
	s := p.state()
	if len(s.Transfers) == 0 {
		return xferJSON{}
	}
	return s.Transfers[len(s.Transfers)-1]
}

func (p *page) waitTransfer(state string) xferJSON {
	p.t.Helper()
	var x xferJSON
	p.wait("transfer "+state, func(s stateJSON) bool {
		if len(s.Transfers) == 0 {
			return false
		}
		x = s.Transfers[len(s.Transfers)-1]
		return x.State == state
	})
	return x
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func pairManually(t *testing.T, a, b *page) {
	t.Helper()
	a.mustPost("/api/pair-manual", map[string]string{"addr": b.addr(), "code": b.state().Me.Code})
	qa, qb := a.prompt("number"), b.prompt("number")
	if qa.Number == "" || qa.Number != qb.Number {
		t.Fatalf("numbers differ: %q vs %q", qa.Number, qb.Number)
	}
	if qa.Peer != b.app.cfg.Name || qb.Peer != a.app.cfg.Name {
		t.Fatalf("prompt peers %q, %q", qa.Peer, qb.Peer)
	}
	a.answer(qa, true)
	b.answer(qb, true)
	a.waitPaired(b)
	b.waitPaired(a)
}

// The whole flow: pair by code + number, drop files, swipe (send), accept,
// verified; then the other device sends back without pairing again.
func TestPairStageSendAndSendBack(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	pairManually(t, a, b)

	big := randBytes(3<<20 + 17)
	for _, f := range []struct {
		rel  string
		data []byte
	}{{"photos/big.bin", big}, {"photos/sub/note.txt", []byte("hi")}, {"single.txt", []byte("one")}} {
		if code, m := a.upload("b1", f.rel, f.data); code != 200 {
			t.Fatalf("upload %s: %d %v", f.rel, code, m)
		}
	}
	q := url.Values{"batch": {"b1"}, "path": {"photos/empty"}, "dir": {"1"}}
	if code, m := a.req("POST", "/api/upload?"+q.Encode(), nil); code != 200 {
		t.Fatalf("upload dir: %d %v", code, m)
	}
	a.mustPost("/api/upload-done", map[string]string{"batch": "b1"})
	st := a.state().Staged
	if len(st) != 2 || st[0].Size+st[1].Size != uint64(len(big)+2+3) {
		t.Fatalf("staged %+v", st)
	}

	a.mustPost("/api/send", map[string]string{"id": b.id()})
	offer := b.prompt("offer")
	if offer.Peer != "Alpha" || offer.Files != 3 || len(offer.Items) != 2 {
		t.Fatalf("offer %+v", offer)
	}
	b.answer(offer, true)
	ax, bx := a.waitTransfer("done"), b.waitTransfer("done")
	if bx.Verified != 3 || ax.Verified != 3 || bx.Done != bx.Total {
		t.Fatalf("verified: sender %d, receiver %d", ax.Verified, bx.Verified)
	}
	got, err := os.ReadFile(filepath.Join(b.app.cfg.Dir, "photos", "big.bin"))
	if err != nil || !bytes.Equal(got, big) {
		t.Fatal("received big.bin differs")
	}
	if st, err := os.Stat(filepath.Join(b.app.cfg.Dir, "photos", "empty")); err != nil || !st.IsDir() {
		t.Fatal("empty folder missing")
	}
	if len(a.state().Staged) != 0 {
		t.Fatal("card not cleared after a successful send")
	}
	if left, _ := os.ReadDir(filepath.Join(a.app.staging, "b1")); len(left) != 0 {
		t.Fatalf("staging copies not deleted: %v", left)
	}

	// Back the other way: no pairing, no number; only the accept question.
	back := filepath.Join(t.TempDir(), "reply.txt")
	os.WriteFile(back, []byte("thanks"), 0o644)
	if err := b.app.StagePaths([]string{back}); err != nil {
		t.Fatal(err)
	}
	b.mustPost("/api/send", map[string]string{"id": a.id()})
	q2 := a.prompt("offer")
	for _, p := range a.state().Prompts {
		if p.Kind == "number" {
			t.Fatal("asked for a number check when sending back to a paired device")
		}
	}
	a.answer(q2, true)
	b.waitTransfer("done")
	if got, _ := os.ReadFile(filepath.Join(a.app.cfg.Dir, "reply.txt")); string(got) != "thanks" {
		t.Fatalf("reply: %q", got)
	}
	// Remembered staged file was ours (not a temp copy): never deleted.
	if _, err := os.Stat(back); err != nil {
		t.Fatal("sending deleted the user's own file")
	}
}

func TestPairByLinkNeedsNoNumber(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	old := b.state().Me.Link
	a.mustPost("/api/pair-link", map[string]string{"link": old})
	a.waitPaired(b)
	b.waitPaired(a)
	if len(a.state().Prompts)+len(b.state().Prompts) != 0 {
		t.Fatal("link pairing asked a question")
	}
	if b.state().Me.Link == old {
		t.Fatal("link not replaced after use")
	}
	// The key is single-use: the same link again fails.
	c := newPage(t, "Charlie")
	c.mustPost("/api/pair-link", map[string]string{"link": old})
	c.waitNotice("already been used")
	if c.paired(b) {
		t.Fatal("a used link paired again")
	}
}

func TestWrongCodeThenDecline(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	code := b.state().Me.Code
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	a.mustPost("/api/pair-manual", map[string]string{"addr": b.addr(), "code": wrong})
	a.waitNotice("wrong code (4 attempts left)")
	b.waitNotice("wrong pairing code")
	if a.paired(b) || b.paired(a) {
		t.Fatal("paired with a wrong code")
	}

	a.mustPost("/api/pair-link", map[string]string{"link": b.state().Me.Link})
	a.waitPaired(b)
	f := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(f, []byte("x"), 0o644)
	a.app.StagePaths([]string{f})
	a.mustPost("/api/send", map[string]string{"id": b.id()})
	b.answer(b.prompt("offer"), false)
	a.waitTransfer("declined")
	b.waitTransfer("declined")
	if left, _ := os.ReadDir(b.app.cfg.Dir); len(left) != 0 {
		t.Fatalf("declined offer wrote %v", left)
	}
	if len(a.state().Staged) != 1 {
		t.Fatal("declined files should stay on the card")
	}
}

func TestNumberMismatchPairsNobody(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	a.mustPost("/api/pair-manual", map[string]string{"addr": b.addr(), "code": b.state().Me.Code})
	qa, qb := a.prompt("number"), b.prompt("number")
	b.answer(qb, false)
	_ = qa // A never answers: B's "no" withdraws A's question
	a.wait("question withdrawn", func(s stateJSON) bool { return len(s.Prompts) == 0 })
	a.waitNotice("didn't match")
	if a.paired(b) || b.paired(a) {
		t.Fatal("paired although the numbers were rejected")
	}
}

func TestSendNeedsPairingAndFiles(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	// B is "nearby" (as if discovered) but not paired.
	a.app.mergePeers([]discovery.Peer{{ID: "0123456789abcdef", Name: "Bravo", Addr: b.addr(), FP: b.app.cfg.ID.Fingerprint}})
	f := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(f, []byte("x"), 0o644)
	a.app.StagePaths([]string{f})
	if code, m := a.post("/api/send", map[string]string{"id": b.id()}); code != 400 || !strings.Contains(m["error"].(string), "pair") {
		t.Fatalf("send to an unpaired device: %d %v", code, m)
	}
	if code, _ := a.post("/api/send", map[string]string{"id": "nonsense"}); code != 400 {
		t.Fatalf("send to unknown device: %d", code)
	}
	a.mustPost("/api/unstage", map[string]string{"id": "all"})
	a.mustPost("/api/pair-link", map[string]string{"link": b.state().Me.Link})
	a.waitPaired(b)
	if code, m := a.post("/api/send", map[string]string{"id": b.id()}); code != 400 {
		t.Fatalf("send with nothing staged: %d %v", code, m)
	}
	// Nearby-device pairing (discovery path): both see the number.
	c := newPage(t, "Charlie")
	c.app.mergePeers([]discovery.Peer{{ID: "0123456789abcdef", Name: "Bravo", Addr: b.addr(), FP: b.app.cfg.ID.Fingerprint}})
	c.mustPost("/api/pair", map[string]string{"id": b.id()})
	qc, qb := c.prompt("number"), b.prompt("number")
	if qc.Number != qb.Number {
		t.Fatal("numbers differ")
	}
	c.answer(qc, true)
	b.answer(qb, true)
	c.waitPaired(b)
}

func TestUploadRejectsUnsafePaths(t *testing.T) {
	a := newPage(t, "Alpha")
	for _, rel := range []string{"", "../x", "/etc/passwd", "a/../b", "a/./b", `a\b`, "C:x", "a//b", "a/", ".."} {
		if code, _ := a.upload("b1", rel, []byte("x")); code != 400 {
			t.Errorf("upload path %q: status %d", rel, code)
		}
	}
	for _, batch := range []string{"", "../x", "A", "b/c", strings.Repeat("a", 33)} {
		if code, _ := a.upload(batch, "ok.txt", []byte("x")); code != 400 {
			t.Errorf("batch %q: status %d", batch, code)
		}
	}
	if code, _ := a.upload("b1", "same.txt", []byte("x")); code != 200 {
		t.Fatal("good upload refused")
	}
	if code, _ := a.upload("b1", "same.txt", []byte("y")); code != 400 {
		t.Fatal("overwrote an upload")
	}
	// Nothing escaped the staging folder.
	if _, err := os.Stat(filepath.Join(filepath.Dir(a.app.staging), "x")); err == nil {
		t.Fatal("upload escaped the staging folder")
	}
	// Two items with the same name can't both be on the card (the
	// receiver would refuse the offer).
	a.mustPost("/api/upload-done", map[string]string{"batch": "b1"})
	if code, _ := a.upload("b2", "same.txt", []byte("z")); code != 200 {
		t.Fatal("upload refused")
	}
	if code, _ := a.post("/api/upload-done", map[string]string{"batch": "b2"}); code != 400 {
		t.Fatal("staged two items with the same name")
	}
}

func TestCancelThenDiscard(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	a.mustPost("/api/pair-link", map[string]string{"link": b.state().Me.Link})
	a.waitPaired(b)
	f := filepath.Join(t.TempDir(), "huge.bin")
	h, _ := os.Create(f)
	io.CopyN(h, rand.Reader, 256<<20)
	h.Close()
	a.app.StagePaths([]string{f})
	a.mustPost("/api/send", map[string]string{"id": b.id()})
	b.answer(b.prompt("offer"), true)
	x := b.wait("bytes arriving", func(s stateJSON) bool {
		return len(s.Transfers) > 0 && s.Transfers[0].Done > 0
	}).Transfers[0]
	b.mustPost("/api/cancel", map[string]string{"id": x.ID})
	bx := b.waitTransfer("cancelled")
	a.waitTransfer("cancelled")
	if !bx.Discardable {
		t.Fatal("a cancelled transfer should offer Discard")
	}
	if left, _ := os.ReadDir(b.app.cfg.Dir); len(left) == 0 {
		t.Fatal("expected partial files before discarding")
	}
	b.mustPost("/api/discard", map[string]string{"id": bx.ID})
	if left, _ := os.ReadDir(b.app.cfg.Dir); len(left) != 0 {
		t.Fatalf("discard left %v", left)
	}
	if code, _ := b.post("/api/discard", map[string]string{"id": bx.ID}); code != 400 {
		t.Fatal("discarded twice")
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("the sender's file was touched")
	}
}

func TestOneThingAtATime(t *testing.T) {
	a, b, c := newPage(t, "Alpha"), newPage(t, "Bravo"), newPage(t, "Charlie")
	a.mustPost("/api/pair-manual", map[string]string{"addr": b.addr(), "code": b.state().Me.Code})
	qb := b.prompt("number") // B is now busy pairing with A
	c.mustPost("/api/pair-link", map[string]string{"link": b.state().Me.Link})
	c.waitNotice("busy")
	if code, m := a.post("/api/pair-link", map[string]string{"link": c.state().Me.Link}); code != 409 {
		t.Fatalf("A started a second pairing: %d %v", code, m)
	}
	b.answer(qb, false)
}

func TestPickers(t *testing.T) {
	look := func(have ...string) func(string) (string, error) {
		return func(p string) (string, error) {
			for _, h := range have {
				if h == p {
					return "/usr/bin/" + p, nil
				}
			}
			return "", exec.ErrNotFound
		}
	}
	cases := []struct {
		goos string
		have []string
		want *picker
	}{
		{"darwin", []string{"osascript"}, macPicker},
		{"windows", []string{"powershell"}, winPicker},
		{"linux", []string{"zenity", "kdialog"}, zenityPicker},
		{"linux", []string{"kdialog"}, kdialogPicker},
		{"linux", nil, nil},
		{"darwin", nil, nil},
	}
	for _, c := range cases {
		if got := pickerFor(c.goos, look(c.have...)); got != c.want {
			t.Errorf("%s with %v: wrong picker", c.goos, c.have)
		}
	}
	got := parsePicked([]byte("/a/b c\r\n\n/d/e/\n   \n"))
	if len(got) != 2 || got[0] != "/a/b c" || got[1] != "/d/e/" {
		t.Fatalf("parsePicked: %q", got)
	}

	// Cancel (exit status 1) is no selection, not an error; a missing tool is an error.
	if _, err := exec.LookPath("sh"); err != nil || runtime.GOOS == "windows" {
		t.Skip("no sh")
	}
	p := &picker{files: []string{"sh", "-c", "exit 1"}, folder: []string{"sh", "-c", "printf '/x/y\\n'"}}
	if paths, err := p.pick(context.Background(), false); err != nil || paths != nil {
		t.Fatalf("cancel: %v %v", paths, err)
	}
	if paths, err := p.pick(context.Background(), true); err != nil || len(paths) != 1 || paths[0] != "/x/y" {
		t.Fatalf("folder: %v %v", paths, err)
	}
	p = &picker{files: []string{"cipher-no-such-dialog-tool"}}
	if _, err := p.pick(context.Background(), false); err == nil {
		t.Fatal("missing tool not reported")
	}
}
