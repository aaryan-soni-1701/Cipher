package pairing

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
)

// memChannel is one end of an in-memory control stream.
type memChannel struct {
	in  <-chan protocol.Message
	out chan<- protocol.Message
}

func (m memChannel) Send(msg protocol.Message) error { m.out <- msg; return nil }
func (m memChannel) Recv() (protocol.Message, error) {
	select {
	case msg, ok := <-m.in:
		if !ok {
			return nil, errors.New("closed")
		}
		return msg, nil
	case <-time.After(5 * time.Second):
		return nil, errors.New("timeout")
	}
}

func memPipe() (memChannel, memChannel) {
	a, b := make(chan protocol.Message, 16), make(chan protocol.Message, 16)
	return memChannel{in: a, out: b}, memChannel{in: b, out: a}
}

type sasOut struct {
	num string
	err error
}

func runBoth(t *testing.T, chA, chB Channel, expA, expB []byte) (string, string, error, error) {
	t.Helper()
	ch := make(chan sasOut, 1)
	go func() {
		n, err := runSAS(context.Background(), chB, expB, false)
		ch <- sasOut{n, err}
	}()
	numA, errA := runSAS(context.Background(), chA, expA, true)
	b := <-ch
	return numA, b.num, errA, b.err
}

func TestNumberFormatAndDeterminism(t *testing.T) {
	exp, nA, nB := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	n := number(exp, nA, nB)
	if !regexp.MustCompile(`^[0-9]{3} [0-9]{3}$`).MatchString(n) {
		t.Fatalf("number %q not in the form \"123 456\"", n)
	}
	if number(exp, nA, nB) != n {
		t.Fatal("not deterministic")
	}
	if number(exp, nB, nA) == n || number(bytes.Repeat([]byte{9}, 32), nA, nB) == n {
		t.Fatal("number ignores its inputs")
	}
}

func TestCommitment(t *testing.T) {
	n1, n2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if len(commitment(n1)) != 32 || bytes.Equal(commitment(n1), commitment(n2)) || bytes.Equal(commitment(n1), n1) {
		t.Fatal("bad commitment")
	}
}

func TestSASSameOnBothEnds(t *testing.T) {
	exp := bytes.Repeat([]byte{7}, 32)
	a, b := memPipe()
	numA, numB, errA, errB := runBoth(t, a, b, exp, exp)
	if errA != nil || errB != nil {
		t.Fatalf("errors: %v, %v", errA, errB)
	}
	if numA != numB {
		t.Fatalf("numbers differ on an honest connection: %s vs %s", numA, numB)
	}
}

// A man in the middle relays every message between two separate TLS
// sessions. The numbers then come from different exporters and differ, so
// the users see a mismatch.
func TestSASDiffersAcrossMITM(t *testing.T) {
	expA, expB := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	a, mFromA := memPipe()
	mToB, b := memPipe()
	go func() { // relay both ways
		for {
			m, err := mFromA.Recv()
			if err != nil {
				return
			}
			mToB.Send(m)
			if r, err := mToB.Recv(); err == nil {
				mFromA.Send(r)
			}
		}
	}()
	numA, numB, errA, errB := runBoth(t, a, b, expA, expB)
	if errA != nil || errB != nil {
		t.Fatalf("errors: %v, %v", errA, errB)
	}
	if numA == numB {
		t.Fatalf("relayed SAS matched (%s): a man in the middle would go unnoticed", numA)
	}
}

// The receiver must check the sender's revealed nonce against its earlier
// commitment; otherwise a man in the middle could pick its nonce last.
func TestSASRejectsBrokenCommitment(t *testing.T) {
	exp := bytes.Repeat([]byte{7}, 32)
	a, b := memPipe()
	done := make(chan error, 1)
	go func() {
		_, err := runSAS(context.Background(), b, exp, false)
		done <- err
	}()
	a.Send(protocol.SASCommit{Commit: commitment(bytes.Repeat([]byte{1}, 32))})
	if _, err := a.Recv(); err != nil { // receiver's nonce
		t.Fatal(err)
	}
	a.Send(protocol.SASNonce{Nonce: bytes.Repeat([]byte{2}, 32)}) // not what was committed
	if err := <-done; !errors.Is(err, transfer.ErrProtocol) {
		t.Fatalf("got %v, want ErrProtocol", err)
	}
}

func TestSASRejectsBadSizes(t *testing.T) {
	exp := bytes.Repeat([]byte{7}, 32)
	for name, msgs := range map[string][]protocol.Message{
		"short commit": {protocol.SASCommit{Commit: []byte{1}}},
		"wrong type":   {protocol.Done{}},
	} {
		a, b := memPipe()
		done := make(chan error, 1)
		go func() {
			_, err := runSAS(context.Background(), b, exp, false)
			done <- err
		}()
		for _, m := range msgs {
			a.Send(m)
		}
		if err := <-done; !errors.Is(err, transfer.ErrProtocol) {
			t.Errorf("%s: got %v, want ErrProtocol", name, err)
		}
	}
}

func fixed(v bool) Confirmer {
	return func(context.Context, string, string) bool { return v }
}

func TestConfirmNumbers(t *testing.T) {
	cases := []struct{ a, b, wantOK bool }{{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false}}
	for _, c := range cases {
		x, y := memPipe()
		done := make(chan error, 1)
		go func() { done <- confirmNumbers(context.Background(), y, "x", "123 456", fixed(c.b)) }()
		errA := confirmNumbers(context.Background(), x, "y", "123 456", fixed(c.a))
		errB := <-done
		if c.wantOK && (errA != nil || errB != nil) {
			t.Errorf("%v/%v: errors %v, %v", c.a, c.b, errA, errB)
		}
		if !c.wantOK && (!errors.Is(errA, ErrMismatch) || !errors.Is(errB, ErrMismatch)) {
			t.Errorf("%v/%v: want ErrMismatch on both, got %v, %v", c.a, c.b, errA, errB)
		}
	}
}

// When the other user says no, our user's question is withdrawn at once
// instead of waiting for an answer that no longer matters.
func TestConfirmStopsWhenPeerSaysNo(t *testing.T) {
	x, y := memPipe()
	go confirmNumbers(context.Background(), y, "x", "123 456", fixed(false))
	waiting := func(ctx context.Context, _, _ string) bool { <-ctx.Done(); return false }
	done := make(chan error, 1)
	go func() { done <- confirmNumbers(context.Background(), x, "y", "123 456", waiting) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrMismatch) {
			t.Fatalf("got %v, want ErrMismatch", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("still asking our user after the other user said no")
	}
}
