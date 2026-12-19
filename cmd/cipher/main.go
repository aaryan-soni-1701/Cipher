// Command cipher shares files between two computers on the same local network.
//
//	cipher receive [--dir DIR] [--port N]
//	cipher send --to IP:PORT --fp FINGERPRINT [--streams N] [--chunk-size 1M] FILE
//
// Stage 2: terminal only, one file per run. The UI arrives in stage 5.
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
  cipher send --to IP:PORT --fp FINGERPRINT [--streams N] [--chunk-size SIZE] FILE
  cipher --version

Start "receive" on one computer; it prints the exact "send" command to run on
the other.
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
		fmt.Printf("  cipher send --to %s --fp %s FILE\n", net.JoinHostPort(ip, strconv.Itoa(p)), id.Fingerprint)
	}
	fmt.Println("\nWaiting for a sender... (Ctrl-C to stop)")

	conn, err := ln.Accept(ctx)
	if err != nil {
		return err
	}
	ln.Close() // one transfer per run in stage 2
	fmt.Printf("Connected: %s\n", conn.RemoteAddr())

	prog := newProgress()
	res, err := transfer.Receive(ctx, conn, *dir, transfer.Options{Name: *name, OnProgress: prog.update})
	prog.stop()
	if err != nil {
		return err
	}
	fmt.Printf("Received %s (%s) in %s, %s\n", res.Path, humanBytes(res.Size),
		res.Elapsed.Round(time.Millisecond), rate(res.Size, res.Elapsed))
	fmt.Printf("BLAKE3 %s  verified ✓\n", res.Hash)
	return nil
}

func runSend(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "receiver address, IP:PORT (printed by cipher receive)")
	fpHex := fs.String("fp", "", "receiver fingerprint (printed by cipher receive)")
	streams := fs.Int("streams", transfer.DefaultStreams, "parallel data streams (1-16)")
	chunk := fs.String("chunk-size", "1M", "chunk size, e.g. 256K, 1M, 4M")
	name := fs.String("name", "", "display name shown to the receiver")
	fs.Parse(args)
	if *to == "" || *fpHex == "" || fs.NArg() != 1 {
		return errors.New("usage: cipher send --to IP:PORT --fp FINGERPRINT FILE")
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
	res, err := transfer.Send(ctx, conn, fs.Arg(0), transfer.Options{
		ChunkSize: chunkSize, Streams: *streams, Name: *name, OnProgress: prog.update})
	prog.stop()
	if err != nil {
		return err
	}
	fmt.Printf("Sent %s (%s) in %s, %s, %d streams × %s chunks\n", res.Name, humanBytes(res.Size),
		res.Elapsed.Round(time.Millisecond), rate(res.Size, res.Elapsed), *streams, humanBytes(uint64(chunkSize)))
	fmt.Printf("BLAKE3 %s  verified by receiver ✓\n", res.Hash)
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

func rate(b uint64, d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f MB/s", float64(b)/d.Seconds()/1e6)
}
