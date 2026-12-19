package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/discovery"
)

func TestAskOnlyYesMeansYes(t *testing.T) {
	cases := map[string]bool{"y\n": true, "YES\n": true, " yes \n": true, "n\n": false, "\n": false, "yep\n": false, "": false}
	for in, want := range cases {
		// Input arrives after the question (earlier lines are dropped).
		pr := newPrompterAfter(t, in)
		if got := pr.ask(context.Background(), "ok?", time.Second); got != want {
			t.Errorf("answer %q: got %v, want %v", in, got, want)
		}
	}
}

// newPrompterAfter returns a prompter whose input arrives just after the
// question is asked.
func newPrompterAfter(t *testing.T, in string) *prompter {
	r, w := io.Pipe()
	t.Cleanup(func() { w.Close() })
	go func() {
		time.Sleep(50 * time.Millisecond)
		io.WriteString(w, in)
		w.Close()
	}()
	return newPrompter(r, io.Discard)
}

func TestAskDropsTypeAhead(t *testing.T) {
	// "y" typed before the question must not answer it.
	pr := newPrompter(strings.NewReader("y\n"), io.Discard)
	time.Sleep(50 * time.Millisecond)
	if pr.ask(context.Background(), "ok?", 200*time.Millisecond) {
		t.Fatal("an answer typed before the question was accepted")
	}
}

func TestAskTimesOutAndCancels(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	pr := newPrompter(r, io.Discard)
	start := time.Now()
	if pr.ask(context.Background(), "ok?", 100*time.Millisecond) {
		t.Fatal("timeout answered yes")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout did not fire")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if pr.ask(ctx, "ok?", time.Minute) {
		t.Fatal("cancelled ask answered yes")
	}
}

func TestCheckSendFlags(t *testing.T) {
	good := [][4]string{
		{"Blue Otter", "", "", ""},
		{"", "cipher://x", "", ""},
		{"", "", "192.168.1.5:5000", "012345"},
		{"", "", "[fe80::1]:5000", "999999"},
	}
	for _, g := range good {
		if err := checkSendFlags(g[0], g[1], g[2], g[3]); err != nil {
			t.Errorf("%q: %v", g, err)
		}
	}
	bad := [][4]string{
		{"", "", "", ""},                        // nothing
		{"a", "cipher://x", "", ""},             // two ways
		{"a", "", "1.2.3.4:5", "123456"},        // two ways
		{"", "", "1.2.3.4:5", ""},               // --to without --code
		{"a", "", "", "123456"},                 // --code without --to
		{"", "", "laptop.local:5000", "123456"}, // host name: IP only
		{"", "", "1.2.3.4", "123456"},           // no port
		{"", "", "1.2.3.4:0", "123456"},         // bad port
		{"", "", "1.2.3.4:70000", "123456"},     // bad port
		{"", "", "1.2.3.4:5000", "12345"},       // short code
		{"", "", "1.2.3.4:5000", "12345a"},      // not digits
		{"", "", "1.2.3.4:5000", "1234567"},     // long code
	}
	for _, b := range bad {
		if err := checkSendFlags(b[0], b[1], b[2], b[3]); err == nil {
			t.Errorf("%q accepted", b)
		}
	}
}

func TestPickPeer(t *testing.T) {
	peers := []discovery.Peer{
		{ID: "1", Name: "Blue Otter", Addr: "10.0.0.2:1"},
		{ID: "2", Name: "Red Fox", Addr: "10.0.0.3:1"},
		{ID: "3", Name: "Red Fox", Addr: "10.0.0.4:1"},
	}
	if p, err := pickPeer(peers, "blue otter"); err != nil || p.ID != "1" {
		t.Errorf("got %v, %v", p, err)
	}
	if _, err := pickPeer(peers, "Red Fox"); err == nil || !strings.Contains(err.Error(), "2 devices") {
		t.Errorf("duplicate names: %v", err)
	}
	if _, err := pickPeer(peers, "Green Owl"); err == nil || !strings.Contains(err.Error(), `"Blue Otter"`) {
		t.Errorf("missing name should list what was found: %v", err)
	}
	if _, err := pickPeer(nil, "x"); err == nil || !strings.Contains(err.Error(), "no Cipher devices") {
		t.Errorf("empty: %v", err)
	}
}

func TestCheckName(t *testing.T) {
	for _, n := range []string{"Blue Otter", "Aaryan's laptop", "ラップトップ"} {
		if err := checkName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", strings.Repeat("x", 65), "bad\x1b[31m", "tab\there", "\xff"} {
		if checkName(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
}
