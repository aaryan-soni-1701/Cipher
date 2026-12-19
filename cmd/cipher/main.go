// Command cipher shares files between two computers on the same local network.
//
//	cipher receive [--dir DIR] [--port N]
//	cipher send --to IP:PORT --fp FINGERPRINT [--streams N] [--chunk-size 1M] FILE_OR_FOLDER...
//
// Terminal only for now; the UI arrives in stage 5. An interrupted transfer
// resumes when the same send is run again.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/transfer"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// version is overwritten at build time by CI: -ldflags "-X main.version=...".
var version = "dev"

const usage = `cipher: fast, private, offline file sharing on your local network

Usage:
  cipher receive [--dir DIR] [--port N] [--name NAME]
  cipher send --to IP:PORT --fp FINGERPRINT [--streams N] [--chunk-size SIZE] FILE_OR_FOLDER...
  cipher --version

Start "receive" on one computer; it prints the exact "send" command to run on
the other. If a transfer is interrupted, run both commands again: it resumes
where it stopped. To start over instead, delete the ".part" and
".cipher-resume" entries in the receiving folder.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	// Ctrl-C cancels ctx; transfers then stop cleanly and keep the .part file.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "receive":
		err = runReceive(ctx, os.Args[2:])
	case "send":
		err = runSend(ctx, os.Args[2:])
	case "--version", "-version", "version":
		fmt.Println("cipher", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "cipher: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			err = errors.New("cancelled")
		}
		fmt.Fprintln(os.Stderr, "\ncipher:", err)
		os.Exit(1)
	}
}

func runReceive(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("receive", flag.ExitOnError)
	dir := fs.String("dir", ".", "folder to save received files in")
	port := fs.Int("port", 0, "UDP port to listen on (0 = any free port)")
	name := fs.String("name", "", "display name shown to the sender")
	fs.Parse(args)
	if *port < 0 || *port > 65535 {
		return errors.New("--port must be between 0 and 65535")
	}

	id, err := transport.NewIdentity()
	if err != nil {
		return err
	}
	ln, err := transport.Listen(fmt.Sprintf("0.0.0.0:%d", *port), id)
	if err != nil {
		return err
	}
	defer ln.Close()
	p := ln.Addr().(*net.UDPAddr).Port

	fmt.Printf("Receiving into %s\n", *dir)
	fmt.Printf("Fingerprint: %s\n\n", id.Fingerprint)
	fmt.Println("On the other computer, run:")
	for _, ip := range lanIPs() {
		fmt.Printf("  cipher send --to %s --fp %s FILE_OR_FOLDER...\n", net.JoinHostPort(ip, strconv.Itoa(p)), id.Fingerprint)
	}
	fmt.Println("\nWaiting for a sender... (Ctrl-C to stop)")

	conn, err := ln.Accept(ctx)
	if err != nil {
		return err
	}
	ln.Close() // one transfer per run
	fmt.Printf("Connected: %s\n", conn.RemoteAddr())

	prog := newProgress()
	res, err := transfer.Receive(ctx, conn, *dir, transfer.Options{Name: *name, OnProgress: prog.update})
	prog.stop()
	printFailures(res)
	if err != nil {
		if res.ChunksSent+res.ChunksSkipped > 0 {
			fmt.Fprintln(os.Stderr, "Partial data kept: run the same transfer again to resume.")
		}
		return err
	}
	fmt.Printf("Received %s (%s) in %s, %s%s\n", plural(len(res.Files), "file"), humanBytes(res.Size),
		res.Elapsed.Round(time.Millisecond), rate(res.BytesSent, res.Elapsed), resumeNote(res))
	for _, it := range res.Items {
		fmt.Printf("  saved %s\n", it)
	}
	fmt.Println("All files verified ✓ (BLAKE3)")
	return nil
}

// printFailures lists files that failed their integrity check.
func printFailures(res transfer.Result) {
	for _, f := range res.Files {
		if f.Hash != "" && !f.Verified {
			fmt.Fprintf(os.Stderr, "  ✗ %s failed its integrity check\n", f.Path)
		}
	}
}

func resumeNote(res transfer.Result) string {
	if res.ChunksSkipped == 0 {
		return ""
	}
	total := res.ChunksSent + res.ChunksSkipped
	return fmt.Sprintf(" (resumed: %d of %d chunks were already there)", res.ChunksSkipped, total)
}

func runSend(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "receiver address, IP:PORT (printed by cipher receive)")
	fpHex := fs.String("fp", "", "receiver fingerprint (printed by cipher receive)")
	streams := fs.Int("streams", transfer.DefaultStreams, "parallel data streams (1-16)")
	chunk := fs.String("chunk-size", "1M", "chunk size, e.g. 256K, 1M, 4M")
	name := fs.String("name", "", "display name shown to the receiver")
	fs.Parse(args)
	if *to == "" || *fpHex == "" || fs.NArg() == 0 {
		return errors.New("usage: cipher send --to IP:PORT --fp FINGERPRINT FILE_OR_FOLDER...")
	}
	fp, err := transport.ParseFingerprint(*fpHex)
	if err != nil {
		return err
	}
	chunkSize, err := parseSize(*chunk)
	if err != nil {
		return err
	}

	id, err := transport.NewIdentity()
	if err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, err := transport.Dial(dctx, *to, id, fp)
	cancel()
	if err != nil {
		return err
	}
	fmt.Printf("Connected to %s (fingerprint verified)\n", *to)

	prog := newProgress()
	res, err := transfer.Send(ctx, conn, fs.Args(), transfer.Options{
		ChunkSize: chunkSize, Streams: *streams, Name: *name, OnProgress: prog.update})
	prog.stop()
	for _, sk := range res.Skipped {
		fmt.Fprintf(os.Stderr, "  skipped %s: %s\n", sk.Path, sk.Reason)
	}
	printFailures(res)
	if err != nil {
		return err
	}
	fmt.Printf("Sent %s (%s) in %s, %s, %d streams × %s chunks%s\n", plural(len(res.Files), "file"),
		humanBytes(res.Size), res.Elapsed.Round(time.Millisecond), rate(res.BytesSent, res.Elapsed),
		*streams, humanBytes(uint64(chunkSize)), resumeNote(res))
	fmt.Println("All files verified by the receiver ✓ (BLAKE3)")
	return nil
}

// progress prints a live line to stderr twice a second. update is called
// from many goroutines, so it only stores numbers atomically.
type progress struct {
	done, total atomic.Uint64
	quit        chan struct{}
	finished    chan struct{}
}

func newProgress() *progress {
	p := &progress{quit: make(chan struct{}), finished: make(chan struct{})}
	go p.loop()
	return p
}

func (p *progress) update(done, total uint64) {
	p.total.Store(total)
	for { // keep the maximum: concurrent calls can arrive out of order
		cur := p.done.Load()
		if done <= cur || p.done.CompareAndSwap(cur, done) {
			return
		}
	}
}

func (p *progress) loop() {
	defer close(p.finished)
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var last uint64
	lastT := time.Now()
	for {
		select {
		case <-p.quit:
			fmt.Fprint(os.Stderr, "\r\033[K")
			return
		case now := <-t.C:
			d, tot := p.done.Load(), p.total.Load()
			if tot == 0 {
				continue
			}
			speed := float64(d-last) / now.Sub(lastT).Seconds()
			last, lastT = d, now
			eta := "--"
			if speed > 0 {
				eta = time.Duration(float64(tot-d) / speed * float64(time.Second)).Round(time.Second).String()
			}
			fmt.Fprintf(os.Stderr, "\r\033[K%5.1f%%  %s / %s  %7.1f MB/s  ETA %s",
				100*float64(d)/float64(tot), humanBytes(d), humanBytes(tot), speed/1e6, eta)
		}
	}
}

func (p *progress) stop() { close(p.quit); <-p.finished }

// lanIPs lists this machine's IPv4 addresses that another device on the LAN
// could reach. Falls back to loopback so local testing still works.
func lanIPs() []string {
	var ips []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() {
			continue
		}
		ips = append(ips, n.IP.String())
	}
	if len(ips) == 0 {
		ips = []string{"127.0.0.1"}
	}
	return ips
}

func parseSize(s string) (uint32, error) {
	mult := uint64(1)
	u := strings.ToUpper(strings.TrimSpace(s))
	switch {
	case strings.HasSuffix(u, "K"):
		mult, u = 1<<10, strings.TrimSuffix(u, "K")
	case strings.HasSuffix(u, "M"):
		mult, u = 1<<20, strings.TrimSuffix(u, "M")
	}
	n, err := strconv.ParseUint(u, 10, 32)
	if err != nil || n == 0 || n*mult > transfer.MaxChunkSize {
		return 0, fmt.Errorf("--chunk-size %q: must be between 1 and 4M", s)
	}
	return uint32(n * mult), nil
}

func humanBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func rate(b uint64, d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f MB/s", float64(b)/d.Seconds()/1e6)
}
