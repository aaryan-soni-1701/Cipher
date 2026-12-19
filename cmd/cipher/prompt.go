package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

// prompter asks yes/no questions on the terminal. One goroutine reads input
// lines into a channel, so a question can give up (timeout, Ctrl-C) without
// leaving a read stuck.
type prompter struct {
	out   io.Writer
	lines chan string // closed at end of input
}

func newPrompter(in io.Reader, out io.Writer) *prompter {
	p := &prompter{out: out, lines: make(chan string)}
	go func() {
		defer close(p.lines)
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			p.lines <- sc.Text()
		}
	}()
	return p
}

// ask prints question and waits up to timeout for an answer. Only "y" or
// "yes" counts as yes; anything else, end of input, a timeout or a cancelled
// ctx is a no, so the safe answer is always the default.
func (p *prompter) ask(ctx context.Context, question string, timeout time.Duration) bool {
	// Drop anything typed before the question was shown.
	for drained := false; !drained; {
		select {
		case _, ok := <-p.lines:
			if !ok {
				drained = true
			}
		default:
			drained = true
		}
	}
	fmt.Fprintf(p.out, "%s [y/N] ", question)
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case line, ok := <-p.lines:
		if !ok {
			fmt.Fprintln(p.out, "(no input: no)")
			return false
		}
		a := strings.ToLower(strings.TrimSpace(line))
		return a == "y" || a == "yes"
	case <-t.C:
		fmt.Fprintln(p.out, "\n(no answer: no)")
	case <-ctx.Done():
		fmt.Fprintln(p.out)
	}
	return false
}
