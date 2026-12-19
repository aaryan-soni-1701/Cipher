package main

import (
	"context"
	"testing"
	"time"
)

func TestParseSize(t *testing.T) {
	good := map[string]uint32{"1": 1, "256K": 256 << 10, "256k": 256 << 10, "1M": 1 << 20, " 4M ": 4 << 20, "65536": 65536}
	for in, want := range good {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "0M", "5M", "4097K", "-1", "1G", "1.5M", "M", "abc", "99999999999"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) accepted", in)
		}
	}
}

func TestHumanBytes(t *testing.T) {
	cases := map[uint64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 3 << 20: "3.0 MiB", 2 << 30: "2.00 GiB"}
	for in, want := range cases {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestPlural(t *testing.T) {
	if plural(1, "file") != "1 file" || plural(0, "file") != "0 files" || plural(1000, "file") != "1000 files" {
		t.Fatal("bad plural")
	}
}

func TestRate(t *testing.T) {
	if got := rate(100e6, time.Second); got != "100.0 MB/s" {
		t.Errorf("rate = %q", got)
	}
	if got := rate(1, 0); got != "-" {
		t.Errorf("rate with zero duration = %q", got)
	}
}

// Bad arguments must be rejected before any network activity.
func TestRunSendRejectsBadArgs(t *testing.T) {
	to := []string{"--to", "127.0.0.1:1", "--code", "123456"}
	with := func(extra ...string) []string { return append(append([]string{}, to...), extra...) }
	cases := map[string][]string{
		"no args":         {},
		"missing file":    with(),
		"missing code":    {"--to", "127.0.0.1:1", "file"},
		"bad link":        {"--link", "https://example.com", "file"},
		"bad chunk size":  with("--chunk-size", "8M", "file"),
		"zero chunk size": with("--chunk-size", "0", "file"),
		"bad name":        with("--name", "", "file"),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := runSend(ctx, args); err == nil {
				t.Fatal("accepted bad arguments")
			}
		})
	}
}

func TestRunReceiveRejectsBadPort(t *testing.T) {
	for _, p := range []string{"-1", "65536"} {
		if err := runReceive(context.Background(), []string{"--port", p}); err == nil {
			t.Errorf("port %s accepted", p)
		}
	}
}

func TestLanIPsNeverEmpty(t *testing.T) {
	if len(lanIPs()) == 0 {
		t.Fatal("no addresses to show the user")
	}
}
