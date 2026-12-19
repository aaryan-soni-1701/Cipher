// Command cipher shares files between two computers on the same local network.
//
//	cipher [--dir DIR] [--name NAME]   the app: opens in your browser
//	cipher receive [--dir DIR] [--port N] [--name NAME] [--qr]
//	cipher send (--peer NAME | --link LINK | --to IP:PORT --code CODE) FILE_OR_FOLDER...
//	cipher peers
//
// The terminal commands are for scripting and benchmarks. An interrupted
// transfer resumes when the same send is run again.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aaryan-soni-1701/cipher/internal/discovery"
	"github.com/aaryan-soni-1701/cipher/internal/pairing"
	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
	"github.com/aaryan-soni-1701/cipher/internal/ui"
	"github.com/quic-go/quic-go"
)

// version is overwritten at build time by CI: -ldflags "-X main.version=...".
var version = "dev"

const usage = `cipher: fast, private, offline file sharing on your local network

Usage:
  cipher [--dir DIR] [--name NAME] [--port N] [--ui-port N] [--no-browser]
                 the app: opens in your web browser (on this computer only)
  cipher receive [--dir DIR] [--port N] [--name NAME] [--qr]
  cipher peers   [--wait 3s]
  cipher send --peer NAME            [options] FILE_OR_FOLDER...
  cipher send --link 'cipher://...'  [options] FILE_OR_FOLDER...
  cipher send --to IP:PORT --code 123456 [options] FILE_OR_FOLDER...
  cipher --version

Send options: [--streams N] [--chunk-size SIZE] [--name NAME] [--wait 3s]

Or, in the terminal: start "receive" on one computer and leave it running; it shows its name, a
link and a 6-digit code. On the other computer, send to it by name (both
screens then show a 6-digit number: check they match), by link (no check
needed), or by address and code (plus the number check).

If a transfer is interrupted, send again: it resumes where it stopped. To
start over instead, delete the ".part" and ".cipher-resume" entries in the
receiving folder.
`

// askTimeout is how long a question waits for the user before answering no.
const askTimeout = 2 * time.Minute

func main() {
	// Ctrl-C cancels ctx; transfers then stop cleanly and keep the .part file.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := "app"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "app":
		err = runApp(ctx, nil)
	case "receive":
		err = runReceive(ctx, os.Args[2:])
	case "send":
		err = runSend(ctx, os.Args[2:])
	case "peers":
		err = runPeers(ctx, os.Args[2:])
	case "--version", "-version", "version":
		fmt.Println("cipher", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		if strings.HasPrefix(cmd, "-") { // app flags, e.g. cipher --dir X
			err = runApp(ctx, os.Args[1:])
			break
		}
		fmt.Fprintf(os.Stderr, "cipher: unknown command %q\n\n%s", cmd, usage)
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

// checkName validates a display name given with --name.
func checkName(n string) error {
	if n == "" || len(n) > 64 || !utf8.ValidString(n) {
		return errors.New("--name must be 1 to 64 characters")
	}
	for _, r := range n {
		if !unicode.IsPrint(r) {
			return errors.New("--name must not contain control characters")
		}
	}
	return nil
}

// defaultDir is where the app saves received files: Downloads if there is
// one, else the home folder.
func defaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	if d := filepath.Join(home, "Downloads"); isDir(d) {
		return d
	}
	return home
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func runApp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("cipher", flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "folder to save received files in")
	name := fs.String("name", pairing.RandomName(), "display name shown to other devices")
	port := fs.Int("port", 0, "UDP port for transfers (0 = any free port)")
	uiPort := fs.Int("ui-port", 0, "local port for the page (0 = any free port)")
	noBrowser := fs.Bool("no-browser", false, "don't open the browser; just print the link")
	fs.Parse(args)
	if *port < 0 || *port > 65535 || *uiPort < 0 || *uiPort > 65535 {
		return errors.New("ports must be between 0 and 65535")
	}
	if err := checkName(*name); err != nil {
		return err
	}
	if !isDir(*dir) {
		return fmt.Errorf("--dir %s: not a folder", *dir)
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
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
	app, err := ui.NewApp(ui.Config{Dir: abs, Name: *name, ID: id, Listener: ln, IPs: lanIPs(), Discover: true})
	if err != nil {
		return err
	}
	defer app.Close()
	srv, err := ui.Serve(app, *uiPort)
	if err != nil {
		return err
	}
	defer srv.Close()
	srv.OnLogin = func(next string) {
		fmt.Printf("\nOpened in your browser. To open Cipher in another browser, use this one-time link:\n  %s\n", next)
	}

	done := make(chan struct{})
	go func() { app.Run(ctx); close(done) }()

	url := srv.LoginURL()
	fmt.Printf("Cipher is running as %q, saving received files in %s\n", *name, abs)
	if !*noBrowser {
		if err := ui.OpenBrowser(url); err != nil {
			fmt.Println("Couldn't open a browser by itself.")
		}
	}
	fmt.Printf("Open Cipher with this one-time link (it only works on this computer):\n  %s\n", url)
	fmt.Println("Leave this window open while you use Cipher. Ctrl-C quits.")
	<-done
	fmt.Println("\nCipher stopped.")
	return nil
}

func runReceive(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("receive", flag.ExitOnError)
	dir := fs.String("dir", ".", "folder to save received files in")
	port := fs.Int("port", 0, "UDP port to listen on (0 = any free port)")
	name := fs.String("name", pairing.RandomName(), "display name shown to senders")
	showQR := fs.Bool("qr", false, "also show the link as a QR code")
	fs.Parse(args)
	if *port < 0 || *port > 65535 {
		return errors.New("--port must be between 0 and 65535")
	}
	if err := checkName(*name); err != nil {
		return err
	}
	if st, err := os.Stat(*dir); err != nil || !st.IsDir() {
		return fmt.Errorf("--dir %s: not a folder", *dir)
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
	ips := lanIPs()

	var netIPs []net.IP
	for _, ip := range ips {
		netIPs = append(netIPs, net.ParseIP(ip))
	}
	adv, err := discovery.Advertise(*name, p, netIPs, id.Fingerprint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Note: can't announce on the network (%v); use the link or code below.\n", err)
	} else {
		defer adv.Close()
	}

	pr := newPrompter(os.Stdin, os.Stdout)
	guard := pairing.NewGuard()
	var printMu sync.Mutex
	show := func() {
		printMu.Lock()
		defer printMu.Unlock()
		printPairing(*name, ips, p, id.Fingerprint, guard, *showQR)
	}
	guard.OnChange = func() {
		fmt.Println("\nThe link and code changed (they are single-use and expire after 10 minutes).")
		show()
	}
	srv := pairing.NewServer(guard, func(ctx context.Context, peer, number string) bool {
		fmt.Printf("\n%q wants to connect.\nNumber check: %s\n", peer, number)
		return pr.ask(ctx, "Does the other computer show exactly this number?", askTimeout)
	})

	fmt.Printf("Receiving into %s as %q\n", *dir, *name)
	show()
	fmt.Println("Waiting for senders... (Ctrl-C to stop)")

	// One transfer at a time: a sender that connects meanwhile gets "busy".
	var busy atomic.Bool
	var wg sync.WaitGroup
	defer wg.Wait() // let a running transfer stop cleanly and keep its .part files
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !busy.CompareAndSwap(false, true) {
			fmt.Println("\n(Another device tried to connect during a transfer and was told to wait.)")
			go transfer.Busy(conn)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer busy.Store(false)
			receiveOne(ctx, conn, *dir, *name, srv, pr)
			if ctx.Err() == nil {
				fmt.Println("\nWaiting for senders... (Ctrl-C to stop)")
			}
		}()
	}
}

// printPairing shows the ways to reach this receiver. The code and key are
// shown on screen on purpose (that is how they get to the other device);
// they are never written to a log.
func printPairing(name string, ips []string, port int, fp transport.Fingerprint, g *pairing.Guard, qr bool) {
	fmt.Println("\nOn the other computer, run one of:")
	fmt.Printf("  cipher send --peer %q FILES...   (then compare the 6-digit number)\n", name)
	key, code := g.Key(), g.Code()
	var first pairing.Link
	for i, ip := range ips {
		l := pairing.Link{Addr: net.JoinHostPort(ip, strconv.Itoa(port)), FP: fp, Key: key}
		if i == 0 {
			first = l
		}
		fmt.Printf("  cipher send --link '%s' FILES...\n", l)
	}
	for _, ip := range ips {
		fmt.Printf("  cipher send --to %s --code %s FILES...\n", net.JoinHostPort(ip, strconv.Itoa(port)), code)
	}
	if qr {
		if s, err := first.TerminalQR(); err == nil {
			fmt.Print(s)
		}
	}
	fmt.Println()
}

func receiveOne(ctx context.Context, conn *quic.Conn, dir, name string, srv *pairing.Server, pr *prompter) {
	fmt.Printf("\nConnection from %s\n", conn.RemoteAddr())
	handshake := func(ctx context.Context, c *transfer.Control) error {
		if err := srv.Handshake(ctx, c); err != nil {
			return err
		}
		fmt.Printf("Paired with %q ✓\n", c.Peer.Name)
		return nil
	}
	decide := func(ctx context.Context, o transfer.OfferInfo) error {
		fmt.Printf("%q wants to send %s (%s):\n", o.Peer, plural(o.Files, "file"), humanBytes(o.Size))
		for i, it := range o.Items {
			if i == 10 {
				fmt.Printf("  ... and %d more\n", len(o.Items)-10)
				break
			}
			fmt.Printf("  %q\n", it)
		}
		if o.Needed < o.Size {
			fmt.Printf("(resuming: %s still to receive)\n", humanBytes(o.Needed))
		}
		if !pr.ask(ctx, "Accept?", askTimeout) {
			return transfer.ErrDeclined
		}
		return nil
	}

	prog := newProgress()
	res, err := transfer.Receive(ctx, conn, dir, transfer.Options{
		Name: name, OnProgress: prog.update, Handshake: handshake, Decide: decide})
	prog.stop()
	printFailures(res)
	if err != nil {
		if res.ChunksSent+res.ChunksSkipped > 0 {
			fmt.Fprintln(os.Stderr, "Partial data kept: send again to resume.")
		}
		switch {
		case errors.Is(err, context.Canceled):
			fmt.Fprintln(os.Stderr, "Transfer stopped: cancelled")
		case errors.Is(err, transfer.ErrNotAuthorized):
			fmt.Fprintln(os.Stderr, "Connection refused:", err)
		default:
			fmt.Fprintln(os.Stderr, "Transfer failed:", err)
		}
		return
	}
	fmt.Printf("Received %s (%s) in %s, %s%s\n", plural(len(res.Files), "file"), humanBytes(res.Size),
		res.Elapsed.Round(time.Millisecond), rate(res.BytesSent, res.Elapsed), resumeNote(res))
	for _, it := range res.Items {
		fmt.Printf("  saved %q\n", it)
	}
	fmt.Println("All files verified ✓ (BLAKE3)")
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
	peer := fs.String("peer", "", "receiver's name, as shown by cipher receive or cipher peers")
	link := fs.String("link", "", "receiver's link (cipher://...), as shown by cipher receive")
	to := fs.String("to", "", "receiver address, IP:PORT (use with --code)")
	code := fs.String("code", "", "receiver's 6-digit code (use with --to)")
	wait := fs.Duration("wait", 3*time.Second, "how long to look for --peer on the network")
	streams := fs.Int("streams", transfer.DefaultStreams, "parallel data streams (1-16)")
	chunk := fs.String("chunk-size", "1M", "chunk size, e.g. 256K, 1M, 4M")
	name := fs.String("name", pairing.RandomName(), "display name shown to the receiver")
	fs.Parse(args)
	if err := checkSendFlags(*peer, *link, *to, *code); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("nothing to send: list files or folders after the options")
	}
	if err := checkName(*name); err != nil {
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

	pr := newPrompter(os.Stdin, os.Stdout)
	confirm := func(ctx context.Context, peer, number string) bool {
		fmt.Printf("Number check: %s\n", number)
		return pr.ask(ctx, fmt.Sprintf("Does %q show exactly this number?", peer), askTimeout)
	}
	dial := func(addr string, pin transport.Fingerprint) (*quic.Conn, error) {
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if pin.IsZero() {
			return transport.DialForSAS(dctx, addr, id)
		}
		return transport.Dial(dctx, addr, id, pin)
	}

	var (
		conn   *quic.Conn
		client pairing.Client
		target string
	)
	switch {
	case *link != "":
		l, err := pairing.ParseLink(*link)
		if err != nil {
			return err
		}
		target = l.Addr
		client = pairing.Client{Method: protocol.PairKey, Secret: l.Key, Pinned: l.FP}
		conn, err = dial(l.Addr, l.FP)
		if errors.Is(err, transport.ErrFingerprintMismatch) {
			return errors.New("the device at that address is not the one in the link " +
				"(it may have restarted: use its new link)")
		}
		if err != nil {
			return err
		}
	case *to != "":
		target = *to
		client = pairing.Client{Method: protocol.PairCode, Secret: *code, Confirm: confirm}
		if conn, err = dial(*to, transport.Fingerprint{}); err != nil {
			return err
		}
	default:
		fmt.Printf("Looking for %q...\n", *peer)
		found, err := discovery.Browse(ctx, *wait, "")
		if err != nil {
			return err
		}
		pk, err := pickPeer(found, *peer)
		if err != nil {
			return err
		}
		target = pk.Addr
		client = pairing.Client{Method: protocol.PairSAS, Confirm: confirm}
		if conn, err = dial(pk.Addr, transport.Fingerprint{}); err != nil {
			return err
		}
	}
	fmt.Printf("Connected to %s\n", target)

	handshake := func(ctx context.Context, c *transfer.Control) error {
		if client.Method != protocol.PairKey {
			fmt.Printf("Pairing with %q: waiting for both of you to check the number...\n", c.Peer.Name)
		}
		if err := client.Handshake(ctx, c); err != nil {
			var wc *pairing.WrongCodeError
			if client.Method == protocol.PairKey && errors.As(err, &wc) {
				return errors.New("this link has already been used or has expired; " +
					"use the new link shown by cipher receive")
			}
			return err
		}
		fmt.Printf("Paired with %q ✓  Waiting for them to accept...\n", c.Peer.Name)
		return nil
	}
	prog := newProgress()
	res, err := transfer.Send(ctx, conn, fs.Args(), transfer.Options{
		ChunkSize: chunkSize, Streams: *streams, Name: *name, OnProgress: prog.update, Handshake: handshake})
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

// checkSendFlags makes sure exactly one way of finding the receiver is used.
func checkSendFlags(peer, link, to, code string) error {
	n := 0
	for _, v := range []string{peer, link, to} {
		if v != "" {
			n++
		}
	}
	switch {
	case n != 1:
		return errors.New("choose one of --peer NAME, --link LINK, or --to IP:PORT --code CODE")
	case to != "" && code == "":
		return errors.New("--to needs --code (the 6-digit code shown by cipher receive)")
	case to == "" && code != "":
		return errors.New("--code goes with --to")
	}
	if to != "" {
		host, port, err := net.SplitHostPort(to)
		if err != nil || net.ParseIP(host) == nil {
			return fmt.Errorf("--to %q: want IP:PORT, e.g. 192.168.1.23:52987", to)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("--to %q: bad port", to)
		}
		if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			return errors.New("--code must be the 6 digits shown by cipher receive")
		}
	}
	return nil
}

// pickPeer finds the one discovered device called name (ignoring case).
func pickPeer(peers []discovery.Peer, name string) (discovery.Peer, error) {
	var match []discovery.Peer
	for _, p := range peers {
		if strings.EqualFold(p.Name, name) {
			match = append(match, p)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		if len(peers) == 0 {
			return discovery.Peer{}, fmt.Errorf("no Cipher devices found on this network; " +
				"check both are on the same Wi-Fi, or use --link or --to")
		}
		var names []string
		for _, p := range peers {
			names = append(names, strconv.Quote(p.Name))
		}
		return discovery.Peer{}, fmt.Errorf("no device called %q; found: %s", name, strings.Join(names, ", "))
	}
	return discovery.Peer{}, fmt.Errorf("%d devices are called %q; use --link or --to instead", len(match), name)
}

func runPeers(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("peers", flag.ExitOnError)
	wait := fs.Duration("wait", 3*time.Second, "how long to listen for answers")
	fs.Parse(args)
	fmt.Println("Looking for Cipher devices on this network...")
	peers, err := discovery.Browse(ctx, *wait, "")
	if err != nil {
		return err
	}
	if len(peers) == 0 {
		fmt.Println("None found. Is cipher receive running on the other computer, on the same network?")
		return nil
	}
	for _, p := range peers {
		fmt.Printf("  %-24q %s\n", p.Name, p.Addr)
	}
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
