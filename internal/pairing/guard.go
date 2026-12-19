package pairing

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// Guard holds the receiver's current 6-digit code (typed by hand on the
// manual path) and one-time link key (inside the link/QR). Both are
// one-time: they change after a successful use, after MaxAttempts wrong
// guesses in total (across all connections, so reconnecting doesn't buy
// more tries), and after CodeLifetime. They are shown on the receiver's
// screen and never logged.
type Guard struct {
	// OnChange, if set, is called after the code and key change, so the
	// screen can show the new ones. It runs without the Guard's lock held,
	// so it may call Code and Key.
	OnChange func()

	now      func() time.Time
	mu       sync.Mutex
	code     string
	key      string
	issued   time.Time
	failures int
}

// NewGuard creates a Guard with a fresh code and key.
func NewGuard() *Guard {
	g := &Guard{now: time.Now}
	g.rotateLocked()
	return g
}

// Code returns the current 6-digit code.
func (g *Guard) Code() string {
	g.mu.Lock()
	changed := g.expireLocked()
	c := g.code
	g.mu.Unlock()
	g.notify(changed)
	return c
}

// Key returns the current one-time link key.
func (g *Guard) Key() string {
	g.mu.Lock()
	changed := g.expireLocked()
	k := g.key
	g.mu.Unlock()
	g.notify(changed)
	return k
}

// CheckCode reports whether guess is the current code, and how many
// attempts are left after a wrong guess (0 means the code just changed).
func (g *Guard) CheckCode(guess string) (bool, int) { return g.check(guess, false) }

// CheckKey is CheckCode for the link key. Both share one attempt budget.
func (g *Guard) CheckKey(guess string) (bool, int) { return g.check(guess, true) }

func (g *Guard) check(guess string, isKey bool) (bool, int) {
	g.mu.Lock()
	changed := g.expireLocked()
	want := g.code
	if isKey {
		want = g.key
	}
	// Constant time, so response timing doesn't reveal correct digits.
	ok := subtle.ConstantTimeCompare([]byte(guess), []byte(want)) == 1
	left := 0
	if ok {
		g.rotateLocked() // one-time
		changed = true
	} else {
		g.failures++
		left = MaxAttempts - g.failures
		if left <= 0 {
			g.rotateLocked()
			changed, left = true, 0
		}
	}
	g.mu.Unlock()
	g.notify(changed)
	return ok, left
}

func (g *Guard) expireLocked() bool {
	if g.now().Sub(g.issued) > CodeLifetime {
		g.rotateLocked()
		return true
	}
	return false
}

func (g *Guard) rotateLocked() {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic("pairing: no randomness: " + err.Error()) // crypto/rand never fails on supported OSes
	}
	g.code = fmt.Sprintf("%06d", n.Int64())
	g.key = rand.Text() // 26 base32 characters, 130 bits
	g.issued = g.now()
	g.failures = 0
}

func (g *Guard) notify(changed bool) {
	if changed && g.OnChange != nil {
		g.OnChange()
	}
}
