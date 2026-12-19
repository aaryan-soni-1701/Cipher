package ui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/discovery"
)

// Anyone on the network can answer mDNS with a paired device's (public)
// fingerprint. That must not rename it, point it somewhere else or unpair it.
func TestMDNSCantRedirectPairedDevice(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	pairManually(t, a, b)
	fp := b.app.cfg.ID.Fingerprint
	a.app.mergePeers([]discovery.Peer{{Name: "Evil Name", Addr: "127.0.0.1:1", FP: fp}})
	for _, d := range a.state().Devices {
		if d.ID == b.id() && (d.Name != "Bravo" || d.Addr == "127.0.0.1:1" || !d.Paired) {
			t.Fatalf("paired device changed by an mDNS answer: %+v", d)
		}
	}
	// And sending still reaches the real device.
	f := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(f, []byte("hi"), 0o644)
	if err := a.app.StagePaths([]string{f}); err != nil {
		t.Fatal(err)
	}
	a.mustPost("/api/send", map[string]string{"id": b.id()})
	b.answer(b.prompt("offer"), true)
	a.waitTransfer("done")
}

// A number check started by the other computer says so, and from where;
// one we started doesn't.
func TestIncomingNumberPromptSaysWhere(t *testing.T) {
	a, b := newPage(t, "Alpha"), newPage(t, "Bravo")
	a.mustPost("/api/pair-manual", map[string]string{"addr": b.addr(), "code": b.state().Me.Code})
	qa, qb := a.prompt("number"), b.prompt("number")
	if qa.From != "" {
		t.Fatalf("our own pairing shows from=%q", qa.From)
	}
	if qb.From != "127.0.0.1" {
		t.Fatalf("incoming pairing from=%q, want 127.0.0.1", qb.From)
	}
	a.answer(qa, false) // withdraws b's question too
}
