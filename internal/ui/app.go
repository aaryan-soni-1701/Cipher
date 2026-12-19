// Package ui is the app: one identity that both receives (always listening)
// and sends, with its state shown on a local web page (see server.go).
//
// Everything the page shows comes from App.snapshot; everything it does
// goes through App's methods. Every change bumps a version number, and the
// page's event stream sends a fresh snapshot when the version changes.
package ui

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/discovery"
	"github.com/aaryan-soni-1701/cipher/internal/pairing"
	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

const (
	askTimeout   = 2 * time.Minute  // a question to the user times out as "no"
	pairTimeout  = 3 * time.Minute  // a whole pairing attempt
	dialTimeout  = 15 * time.Second // reaching the other device
	browseEvery  = 4 * time.Second
	browseWait   = 2 * time.Second
	forgetAfter  = 15 * time.Second // drop an unpaired device not seen this long
	keepFinished = 20               // finished transfers kept on screen
	keepNotices  = 10
)

// ErrBusy: one pairing or transfer at a time.
var ErrBusy = errors.New("busy with another transfer or pairing; try again when it finishes")

// Config is what the app needs from main.
type Config struct {
	Dir      string // where received files go
	Name     string // our display name
	ID       *transport.Identity
	Listener *quic.Listener // already listening (on all interfaces)
	IPs      []string       // our LAN addresses, for the link and mDNS
	Discover bool           // advertise and browse with mDNS
}

// App is the running Cipher app.
type App struct {
	cfg     Config
	port    int
	guard   *pairing.Guard
	pairSrv *pairing.Server
	staging string // temporary copies of dropped files
	version atomic.Uint64
	busy    atomic.Bool
	wg      sync.WaitGroup
	adv     *discovery.Advertiser

	mu        sync.Mutex // guards everything below
	devices   map[transport.Fingerprint]*device
	staged    []*stagedItem
	prompts   []*prompt
	transfers []*xfer
	notices   []notice
	pairing   string // name of the device we're pairing with, "" if none
	nextID    int
}

type device struct {
	fp     transport.Fingerprint
	name   string
	addr   string // ip:port, "" if unknown
	paired bool
	seen   time.Time // last mDNS answer
}

type stagedItem struct {
	id    string
	name  string // top-level name the receiver will see
	path  string // absolute path on this computer
	size  uint64
	files int
	temp  bool // a copy we made of a dropped file: delete when done
}

type prompt struct {
	id       string
	kind     string // "number" or "offer"
	peer     string
	number   string
	from     string // incoming number check: the other computer's IP
	offer    transfer.OfferInfo
	deadline time.Time
	answer   chan bool // buffered: the first answer wins
}

type xfer struct {
	id          string
	out         bool
	peer        string
	peerID      string // fingerprint hex
	items       []string
	state       string // connecting, waiting, active, done, failed, cancelled, declined
	err         string
	total, done uint64
	files       []transfer.FileResult
	fileDone    []uint64
	fileState   []transfer.FileState
	started     time.Time
	ended       time.Time
	cancel      context.CancelFunc
	discardable bool
	staged      []*stagedItem // outgoing: what was sent (unstaged on success)
}

type notice struct {
	id   string
	text string
	kind string // ok, error, info
}

// NewApp prepares the app; Run starts it.
func NewApp(cfg Config) (*App, error) {
	if cfg.ID == nil || cfg.Listener == nil {
		return nil, errors.New("ui: identity and listener are required")
	}
	if st, err := os.Stat(cfg.Dir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("ui: download folder %s: not a folder", cfg.Dir)
	}
	staging, err := os.MkdirTemp("", "cipher-staging-")
	if err != nil {
		return nil, err
	}
	a := &App{
		cfg:     cfg,
		port:    cfg.Listener.Addr().(*net.UDPAddr).Port,
		guard:   pairing.NewGuard(),
		staging: staging,
		devices: map[transport.Fingerprint]*device{},
	}
	a.guard.OnChange = a.bump
	a.pairSrv = pairing.NewServer(a.guard, a.confirmNumber)
	return a, nil
}

// Run listens for other devices until ctx is cancelled, then waits for
// running transfers to stop (they keep their partial files for resume).
func (a *App) Run(ctx context.Context) {
	if a.cfg.Discover {
		var ips []net.IP
		for _, s := range a.cfg.IPs {
			ips = append(ips, net.ParseIP(s))
		}
		adv, err := discovery.Advertise(a.cfg.Name, a.port, ips, a.cfg.ID.Fingerprint)
		if err != nil {
			a.notify("info", "Can't announce on this network, so others won't see you nearby. Use the code or link instead.")
		} else {
			a.adv = adv
			a.wg.Go(func() { a.browseLoop(ctx) })
		}
	}
	for {
		conn, err := a.cfg.Listener.Accept(ctx)
		if err != nil {
			break
		}
		if !a.busy.CompareAndSwap(false, true) {
			go transfer.Busy(conn)
			continue
		}
		a.wg.Go(func() {
			defer a.busy.Store(false)
			a.receive(ctx, conn)
		})
	}
	if a.adv != nil {
		a.adv.Close()
	}
	a.wg.Wait()
}

// Close deletes the temporary copies of dropped files. Call after Run.
func (a *App) Close() { os.RemoveAll(a.staging) }

func (a *App) bump() { a.version.Add(1) }

func (a *App) newID() string { // callers hold a.mu
	a.nextID++
	return fmt.Sprintf("%d", a.nextID)
}

func (a *App) notify(kind, text string) {
	a.mu.Lock()
	a.notices = append(a.notices, notice{id: a.newID(), text: text, kind: kind})
	if len(a.notices) > keepNotices {
		a.notices = a.notices[len(a.notices)-keepNotices:]
	}
	a.mu.Unlock()
	a.bump()
}

// friendly turns an error into a short phrase for the page (never a local
// path from the peer: our own errors only mention our own files). Use
// sentence() to show it on its own.
func friendly(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, transport.ErrFingerprintMismatch):
		return "that device has restarted (its identity changed): pair with it again"
	}
	s := err.Error()
	for _, prefix := range []string{"transfer: ", "pairing: ", "transport: ", "pairing failed: "} {
		s = strings.ReplaceAll(s, prefix, "")
	}
	if s == "" {
		return "something went wrong"
	}
	return s
}

// sentence capitalises the first letter.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ---- Devices ----

func (a *App) browseLoop(ctx context.Context) {
	t := time.NewTicker(browseEvery)
	defer t.Stop()
	for {
		peers, err := discovery.Browse(ctx, browseWait, a.adv.ID())
		if err == nil {
			a.mergePeers(peers)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) mergePeers(peers []discovery.Peer) {
	now := time.Now()
	a.mu.Lock()
	for _, p := range peers {
		if p.FP == a.cfg.ID.Fingerprint {
			continue
		}
		d := a.devices[p.FP]
		if d == nil {
			d = &device{fp: p.FP}
			a.devices[p.FP] = d
		}
		d.seen = now
		// Anyone can answer mDNS with a paired device's fingerprint (it's
		// public), so a paired device's name and address only change from
		// connections that proved who they are (rememberPeer).
		if !d.paired {
			d.name, d.addr = p.Name, p.Addr
		} else if d.addr == "" {
			d.addr = p.Addr // a hint: the pinned dial still checks who answers
		}
	}
	for fp, d := range a.devices {
		if !d.paired && now.Sub(d.seen) > forgetAfter {
			delete(a.devices, fp)
		}
	}
	a.mu.Unlock()
	a.bump()
}

// rememberPeer records a device we paired with, in either direction. addr
// may be "" (unknown); a known one is kept.
func (a *App) rememberPeer(fp transport.Fingerprint, name, addr string) {
	a.pairSrv.Remember(fp)
	a.mu.Lock()
	d := a.devices[fp]
	if d == nil {
		d = &device{fp: fp}
		a.devices[fp] = d
	}
	d.paired, d.name = true, name
	if addr != "" {
		d.addr = addr
	}
	a.mu.Unlock()
	a.bump()
}

func addrFrom(remote net.Addr, port uint16) string {
	u, ok := remote.(*net.UDPAddr)
	if !ok || port == 0 {
		return ""
	}
	return net.JoinHostPort(u.IP.String(), fmt.Sprint(port))
}

func (a *App) lookup(id string) (*device, error) {
	fp, err := transport.ParseFingerprint(id)
	if err != nil {
		return nil, errors.New("unknown device")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.devices[fp]
	if d == nil {
		return nil, errors.New("that device is no longer nearby")
	}
	cp := *d
	return &cp, nil
}

// ---- Questions to the user ----

// ask shows p on the page and waits for the answer. No answer within
// askTimeout, or ctx ending, counts as no.
func (a *App) ask(ctx context.Context, p *prompt) bool {
	p.answer = make(chan bool, 1)
	p.deadline = time.Now().Add(askTimeout)
	a.mu.Lock()
	p.id = a.newID()
	a.prompts = append(a.prompts, p)
	a.mu.Unlock()
	a.bump()
	defer func() {
		a.mu.Lock()
		for i, q := range a.prompts {
			if q == p {
				a.prompts = append(a.prompts[:i], a.prompts[i+1:]...)
				break
			}
		}
		a.mu.Unlock()
		a.bump()
	}()
	t := time.NewTimer(askTimeout)
	defer t.Stop()
	select {
	case ok := <-p.answer:
		return ok
	case <-ctx.Done():
	case <-t.C:
	}
	return false
}

// Answer is the page's reply to a prompt.
func (a *App) Answer(id string, ok bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.prompts {
		if p.id == id {
			select {
			case p.answer <- ok:
			default: // already answered
			}
			return nil
		}
	}
	return errors.New("that question has expired")
}

// confirmNumber is the pairing.Confirmer for both directions. A number
// check the other computer started carries its IP (see receive), so the page
// can say who is asking.
func (a *App) confirmNumber(ctx context.Context, peer, number string) bool {
	from, _ := ctx.Value(fromKey{}).(string)
	return a.ask(ctx, &prompt{kind: "number", peer: peer, number: number, from: from})
}

// fromKey marks a context as handling an incoming connection; the value is
// the other computer's IP.
type fromKey struct{}

// ---- Receiving ----

func (a *App) receive(ctx context.Context, conn *quic.Conn) {
	peerFP, err := transport.PeerFingerprint(conn)
	if err != nil {
		conn.CloseWithError(1, "bad certificate")
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if u, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		ctx = context.WithValue(ctx, fromKey{}, u.IP.String())
	}
	var x *xfer
	var peerName string
	handshake := func(ctx context.Context, c *transfer.Control) error {
		peerName = c.Peer.Name
		if err := a.pairSrv.Handshake(ctx, c); err != nil {
			return err
		}
		a.rememberPeer(peerFP, c.Peer.Name, addrFrom(conn.RemoteAddr(), c.Peer.Port))
		return nil
	}
	decide := func(ctx context.Context, info transfer.OfferInfo) error {
		a.mu.Lock()
		x = &xfer{id: a.newID(), peer: info.Peer, peerID: peerFP.String(), items: info.Items, total: info.Size,
			state: "waiting", started: time.Now(), cancel: cancel}
		a.addTransfer(x)
		a.mu.Unlock()
		a.bump()
		if !a.ask(ctx, &prompt{kind: "offer", peer: info.Peer, offer: info}) {
			return transfer.ErrDeclined
		}
		a.setState(x, "active")
		return nil
	}
	o := a.progressOptions(func() *xfer { return x })
	o.Name, o.Port, o.Handshake, o.Decide = a.cfg.Name, uint16(a.port), handshake, decide
	res, err := transfer.Receive(ctx, conn, a.cfg.Dir, o)
	switch {
	case res.PairOnly:
		a.notify("ok", fmt.Sprintf("Paired with %s", peerName))
	case x == nil && err != nil: // failed before an offer: pairing
		var wc *pairing.WrongCodeError
		if errors.As(err, &wc) {
			a.notify("error", "Someone entered a wrong pairing code")
		} else if !errors.Is(err, context.Canceled) {
			a.notify("error", "Pairing failed: "+friendly(err))
		}
	case x != nil:
		a.finish(x, err, func(x *xfer) {
			// A transfer that was accepted and didn't finish may have left
			// partial files: offer to discard them (or resume by resending).
			x.discardable = err != nil && x.files != nil
		})
		if err == nil {
			a.notify("ok", fmt.Sprintf("Received %d file(s) from %s, all verified", len(res.Files), x.peer))
		}
	}
}

// progressOptions returns transfer callbacks that update the transfer
// returned by cur (which may not exist yet when they're set up).
func (a *App) progressOptions(cur func() *xfer) transfer.Options {
	return transfer.Options{
		OnProgress: func(done, total uint64) {
			a.mu.Lock()
			if x := cur(); x != nil {
				x.done, x.total = done, total
			}
			a.mu.Unlock()
			a.bump()
		},
		OnFiles: func(fs []transfer.FileResult) {
			a.mu.Lock()
			if x := cur(); x != nil {
				x.files = fs
				x.fileDone = make([]uint64, len(fs))
				x.fileState = make([]transfer.FileState, len(fs))
				x.state = "active"
			}
			a.mu.Unlock()
			a.bump()
		},
		OnFile: func(i int, done uint64, st transfer.FileState) {
			a.mu.Lock()
			if x := cur(); x != nil && i >= 0 && i < len(x.files) {
				x.fileDone[i], x.fileState[i] = done, st
			}
			a.mu.Unlock()
			a.bump()
		},
	}
}

func (a *App) addTransfer(x *xfer) { // callers hold a.mu
	a.transfers = append(a.transfers, x)
	finished := 0
	for _, t := range a.transfers {
		if !t.ended.IsZero() {
			finished++
		}
	}
	for i := 0; finished > keepFinished && i < len(a.transfers); {
		if !a.transfers[i].ended.IsZero() {
			a.transfers = append(a.transfers[:i], a.transfers[i+1:]...)
			finished--
			continue
		}
		i++
	}
}

func (a *App) setState(x *xfer, s string) {
	a.mu.Lock()
	x.state = s
	a.mu.Unlock()
	a.bump()
}

// finish records how a transfer ended; extra runs under the lock.
func (a *App) finish(x *xfer, err error, extra func(*xfer)) {
	a.mu.Lock()
	x.ended = time.Now()
	switch {
	case err == nil:
		x.state, x.done = "done", x.total
	case errors.Is(err, transfer.ErrDeclined), errors.Is(err, transfer.ErrRejected):
		x.state, x.err = "declined", sentence(friendly(err))
	case errors.Is(err, context.Canceled), errors.Is(err, transfer.ErrCancelled):
		x.state, x.err = "cancelled", sentence(friendly(err))
	default:
		x.state, x.err = "failed", sentence(friendly(err))
	}
	if extra != nil {
		extra(x)
	}
	a.mu.Unlock()
	a.bump()
}

// Cancel stops a transfer (partial files are kept for resume).
func (a *App) Cancel(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.transfers {
		if x.id == id && x.ended.IsZero() {
			x.cancel()
			return nil
		}
	}
	return errors.New("that transfer has already finished")
}

// Discard deletes what a failed or cancelled incoming transfer left behind.
func (a *App) Discard(id string) error {
	a.mu.Lock()
	var x *xfer
	for _, t := range a.transfers {
		if t.id == id && !t.out && t.discardable {
			x = t
		}
	}
	a.mu.Unlock()
	if x == nil {
		return errors.New("nothing to discard for that transfer")
	}
	if err := transfer.DiscardPartial(a.cfg.Dir, x.items); err != nil {
		return err
	}
	a.mu.Lock()
	x.discardable = false
	x.err += " (partial files discarded)"
	a.mu.Unlock()
	a.bump()
	return nil
}

// ---- Pairing (outgoing) ----

// PairDevice pairs with a nearby (discovered) device: both users compare
// the number.
func (a *App) PairDevice(id string) error {
	d, err := a.lookup(id)
	if err != nil {
		return err
	}
	if d.addr == "" {
		return errors.New("that device's address is unknown")
	}
	// Pinned to the advertised fingerprint (a fake advertisement then just
	// fails to connect); the number check is still what authenticates it.
	return a.pairWith(d.name, d.addr, d.fp, pairing.Client{Method: protocol.PairSAS})
}

// PairManual pairs by address and the other device's 6-digit code, plus the
// number check.
func (a *App) PairManual(addr, code string) error {
	if err := checkAddr(addr); err != nil {
		return err
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return errors.New("the code is the 6 digits shown on the other device")
	}
	return a.pairWith(addr, addr, transport.Fingerprint{}, pairing.Client{Method: protocol.PairCode, Secret: code})
}

// PairLink pairs using the other device's link (no number check: the link
// pins its certificate).
func (a *App) PairLink(s string) error {
	l, err := pairing.ParseLink(strings.TrimSpace(s))
	if err != nil {
		return errors.New("that isn't a valid Cipher link")
	}
	if l.FP == a.cfg.ID.Fingerprint {
		return errors.New("that's this device's own link")
	}
	return a.pairWith(l.Addr, l.Addr, l.FP, pairing.Client{Method: protocol.PairKey, Secret: l.Key, Pinned: l.FP})
}

func checkAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || net.ParseIP(host) == nil {
		return errors.New("enter the address as IP:port, e.g. 192.168.1.23:52987")
	}
	var p int
	if _, err := fmt.Sscan(port, &p); err != nil || p < 1 || p > 65535 {
		return errors.New("the port must be between 1 and 65535")
	}
	return nil
}

func (a *App) dial(ctx context.Context, addr string, pin transport.Fingerprint) (*quic.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if pin.IsZero() {
		return transport.DialForSAS(dctx, addr, a.cfg.ID)
	}
	return transport.Dial(dctx, addr, a.cfg.ID, pin)
}

func (a *App) pairWith(label, addr string, pin transport.Fingerprint, c pairing.Client) error {
	if !a.busy.CompareAndSwap(false, true) {
		return ErrBusy
	}
	a.mu.Lock()
	a.pairing = label
	a.mu.Unlock()
	a.bump()
	c.Confirm = a.confirmNumber
	a.wg.Go(func() {
		defer a.busy.Store(false)
		defer func() {
			a.mu.Lock()
			a.pairing = ""
			a.mu.Unlock()
			a.bump()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), pairTimeout)
		defer cancel()
		conn, err := a.dial(ctx, addr, pin)
		if err != nil {
			a.notify("error", "Couldn't reach "+label+": "+friendly(err))
			return
		}
		var fp transport.Fingerprint
		handshake := func(ctx context.Context, ctl *transfer.Control) error {
			if fp, err = transport.PeerFingerprint(ctl.Conn); err != nil {
				return err
			}
			if fp == a.cfg.ID.Fingerprint {
				return errors.New("that's this device")
			}
			return c.Handshake(ctx, ctl)
		}
		peer, err := transfer.Pair(ctx, conn, transfer.Options{Name: a.cfg.Name, Port: uint16(a.port), Handshake: handshake})
		if err != nil {
			var wc *pairing.WrongCodeError
			if c.Method == protocol.PairKey && errors.As(err, &wc) {
				a.notify("error", "That link has already been used or has expired: ask for the new one")
			} else {
				a.notify("error", "Pairing failed: "+friendly(err))
			}
			return
		}
		a.rememberPeer(fp, peer.Name, addr)
		a.notify("ok", "Paired with "+peer.Name)
	})
	return nil
}

// ---- Sending ----

// Send sends everything staged to a paired device.
func (a *App) Send(id string) error {
	d, err := a.lookup(id)
	if err != nil {
		return err
	}
	if !d.paired {
		return errors.New("pair with " + d.name + " first")
	}
	if d.addr == "" {
		return errors.New("can't reach " + d.name + ": its address is unknown (pair from that device again)")
	}
	a.mu.Lock()
	items := append([]*stagedItem(nil), a.staged...)
	a.mu.Unlock()
	if len(items) == 0 {
		return errors.New("add files first")
	}
	if !a.busy.CompareAndSwap(false, true) {
		return ErrBusy
	}
	ctx, cancel := context.WithCancel(context.Background())
	var paths, names []string
	var total uint64
	for _, it := range items {
		paths, names, total = append(paths, it.path), append(names, it.name), total+it.size
	}
	a.mu.Lock()
	x := &xfer{id: a.newID(), out: true, peer: d.name, peerID: d.fp.String(), items: names, total: total,
		state: "connecting", started: time.Now(), cancel: cancel, staged: items}
	a.addTransfer(x)
	a.mu.Unlock()
	a.bump()

	a.wg.Go(func() {
		defer a.busy.Store(false)
		defer cancel()
		conn, err := a.dial(ctx, d.addr, d.fp)
		if err != nil {
			if errors.Is(err, transport.ErrFingerprintMismatch) {
				a.mu.Lock()
				if dd := a.devices[d.fp]; dd != nil {
					dd.paired = false
				}
				a.mu.Unlock()
			}
			a.finish(x, err, nil)
			return
		}
		client := pairing.Client{Method: protocol.PairPaired, Pinned: d.fp}
		handshake := func(ctx context.Context, c *transfer.Control) error {
			if err := client.Handshake(ctx, c); err != nil {
				return err
			}
			a.setState(x, "waiting") // for the other user to accept
			return nil
		}
		o := a.progressOptions(func() *xfer { return x })
		o.Name, o.Port, o.Handshake = a.cfg.Name, uint16(a.port), handshake
		res, err := transfer.Send(ctx, conn, paths, o)
		a.finish(x, err, nil)
		if err == nil {
			a.unstage(items)
			a.notify("ok", fmt.Sprintf("Sent %d file(s) to %s, all verified", len(res.Files), d.name))
		}
	})
	return nil
}

// ---- Staging ----

// StagePaths adds files or folders on this computer to the card.
func (a *App) StagePaths(paths []string) error { return a.stage(paths, false) }

func (a *App) stage(paths []string, temp bool) error {
	var add []*stagedItem
	for _, p := range paths {
		p = filepath.Clean(p)
		srcs, _, _, err := transfer.BuildOffer([]string{p})
		if err != nil {
			return errors.New("can't send " + filepath.Base(p) + ": " + friendly(err))
		}
		it := &stagedItem{name: filepath.Base(p), path: p, files: len(srcs), temp: temp}
		for _, s := range srcs {
			it.size += s.Entry.Size
		}
		add = append(add, it)
	}
	a.mu.Lock()
	defer a.bump()
	defer a.mu.Unlock()
	names := map[string]bool{}
	for _, it := range a.staged {
		names[strings.ToLower(it.name)] = true
	}
	for _, it := range add {
		if names[strings.ToLower(it.name)] {
			return fmt.Errorf("there's already something called %q on the card", it.name)
		}
		names[strings.ToLower(it.name)] = true
	}
	for _, it := range add {
		it.id = a.newID()
		a.staged = append(a.staged, it)
	}
	return nil
}

// Unstage removes one item from the card ("all" clears it).
func (a *App) Unstage(id string) error {
	a.mu.Lock()
	var rm []*stagedItem
	for _, it := range a.staged {
		if id == "all" || it.id == id {
			rm = append(rm, it)
		}
	}
	a.mu.Unlock()
	if len(rm) == 0 && id != "all" {
		return errors.New("not on the card")
	}
	a.unstage(rm)
	return nil
}

func (a *App) unstage(items []*stagedItem) {
	a.mu.Lock()
	keep := a.staged[:0]
	for _, it := range a.staged {
		gone := false
		for _, r := range items {
			gone = gone || r == it
		}
		if !gone {
			keep = append(keep, it)
		}
	}
	a.staged = keep
	a.mu.Unlock()
	for _, it := range items {
		if it.temp && strings.HasPrefix(it.path, a.staging+string(filepath.Separator)) {
			os.RemoveAll(it.path)
		}
	}
	a.bump()
}

// ---- Snapshot for the page ----

type stateJSON struct {
	Me        meJSON       `json:"me"`
	Pickers   bool         `json:"pickers"`
	Devices   []deviceJSON `json:"devices"`
	Staged    []stagedJSON `json:"staged"`
	Prompts   []promptJSON `json:"prompts"`
	Transfers []xferJSON   `json:"transfers"`
	Notices   []noticeJSON `json:"notices"`
	Busy      bool         `json:"busy"`
	Pairing   string       `json:"pairing"`
	Version   uint64       `json:"version"`
}

type meJSON struct {
	Name  string   `json:"name"`
	Dir   string   `json:"dir"`
	Code  string   `json:"code"`
	Link  string   `json:"link"`
	Addrs []string `json:"addrs"`
}

type deviceJSON struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Addr   string `json:"addr"`
	Paired bool   `json:"paired"`
	Online bool   `json:"online"`
}

type stagedJSON struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Size  uint64 `json:"size"`
	Files int    `json:"files"`
}

type promptJSON struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Peer      string   `json:"peer"`
	Number    string   `json:"number,omitempty"`
	From      string   `json:"from,omitempty"` // number check started by the other computer, at this IP
	Items     []string `json:"items,omitempty"`
	Files     int      `json:"files,omitempty"`
	Size      uint64   `json:"size,omitempty"`
	Needed    uint64   `json:"needed,omitempty"`
	ExpiresIn int64    `json:"expiresIn"` // ms
}

type fileJSON struct {
	Path  string `json:"path"`
	Size  uint64 `json:"size"`
	Done  uint64 `json:"done"`
	State string `json:"state"`
}

type xferJSON struct {
	ID          string     `json:"id"`
	Out         bool       `json:"out"`
	Peer        string     `json:"peer"`
	PeerID      string     `json:"peerId"`
	Items       []string   `json:"items"`
	State       string     `json:"state"`
	Error       string     `json:"error,omitempty"`
	Total       uint64     `json:"total"`
	Done        uint64     `json:"done"`
	Files       []fileJSON `json:"files"`
	MoreFiles   int        `json:"moreFiles"`
	Verified    int        `json:"verified"`
	Failed      int        `json:"failed"`
	ElapsedMs   int64      `json:"elapsedMs"`
	Discardable bool       `json:"discardable"`
}

type noticeJSON struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	Kind string `json:"kind"`
}

const maxFilesShown = 200

func (a *App) link() pairing.Link {
	ip := "127.0.0.1"
	if len(a.cfg.IPs) > 0 {
		ip = a.cfg.IPs[0]
	}
	return pairing.Link{Addr: net.JoinHostPort(ip, fmt.Sprint(a.port)), FP: a.cfg.ID.Fingerprint, Key: a.guard.Key()}
}

func (a *App) snapshot() stateJSON {
	v := a.version.Load() // read first: a change after this re-sends
	s := stateJSON{Version: v, Busy: a.busy.Load(), Pickers: pickerAvailable()}
	s.Me = meJSON{Name: a.cfg.Name, Dir: a.cfg.Dir, Code: a.guard.Code(), Link: a.link().String()}
	for _, ip := range a.cfg.IPs {
		s.Me.Addrs = append(s.Me.Addrs, net.JoinHostPort(ip, fmt.Sprint(a.port)))
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Pairing = a.pairing
	s.Devices = []deviceJSON{}
	for _, d := range a.devices {
		s.Devices = append(s.Devices, deviceJSON{ID: d.fp.String(), Name: d.name, Addr: d.addr,
			Paired: d.paired, Online: now.Sub(d.seen) < forgetAfter})
	}
	sort.Slice(s.Devices, func(i, j int) bool {
		di, dj := s.Devices[i], s.Devices[j]
		if di.Paired != dj.Paired {
			return di.Paired
		}
		if di.Name != dj.Name {
			return di.Name < dj.Name
		}
		return di.ID < dj.ID
	})
	s.Staged = []stagedJSON{}
	for _, it := range a.staged {
		s.Staged = append(s.Staged, stagedJSON{ID: it.id, Name: it.name, Size: it.size, Files: it.files})
	}
	s.Prompts = []promptJSON{}
	for _, p := range a.prompts {
		pj := promptJSON{ID: p.id, Kind: p.kind, Peer: p.peer, Number: p.number, From: p.from,
			ExpiresIn: p.deadline.Sub(now).Milliseconds()}
		if p.kind == "offer" {
			pj.Items, pj.Files, pj.Size, pj.Needed = p.offer.Items, p.offer.Files, p.offer.Size, p.offer.Needed
		}
		s.Prompts = append(s.Prompts, pj)
	}
	s.Transfers = []xferJSON{}
	for _, x := range a.transfers {
		end := now
		if !x.ended.IsZero() {
			end = x.ended
		}
		xj := xferJSON{ID: x.id, Out: x.out, Peer: x.peer, PeerID: x.peerID, Items: x.items, State: x.state, Error: x.err,
			Total: x.total, Done: x.done, ElapsedMs: end.Sub(x.started).Milliseconds(),
			Discardable: x.discardable, Files: []fileJSON{}}
		for i, f := range x.files {
			switch x.fileState[i] {
			case transfer.FileVerified:
				xj.Verified++
			case transfer.FileFailed:
				xj.Failed++
			}
			if i < maxFilesShown {
				xj.Files = append(xj.Files, fileJSON{Path: f.Path, Size: f.Size, Done: x.fileDone[i], State: x.fileState[i].String()})
			}
		}
		if len(x.files) > maxFilesShown {
			xj.MoreFiles = len(x.files) - maxFilesShown
		}
		s.Transfers = append(s.Transfers, xj)
	}
	s.Notices = []noticeJSON{}
	for _, n := range a.notices {
		s.Notices = append(s.Notices, noticeJSON{ID: n.id, Text: n.text, Kind: n.kind})
	}
	return s
}

// randomToken returns a long random URL-safe secret.
func randomToken() string { return rand.Text() + rand.Text() }
