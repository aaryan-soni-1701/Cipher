package pairing

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGuardCodeFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		g := NewGuard()
		if !regexp.MustCompile(`^[0-9]{6}$`).MatchString(g.Code()) {
			t.Fatalf("code %q is not 6 digits", g.Code())
		}
		if !regexp.MustCompile(`^[A-Z2-7]{26}$`).MatchString(g.Key()) {
			t.Fatalf("key %q is not 26 base32 characters", g.Key())
		}
		seen[g.Code()] = true
	}
	if len(seen) < 190 { // 200 draws from a million: collisions should be rare
		t.Fatalf("only %d distinct codes in 200: not random enough", len(seen))
	}
}

func TestGuardCorrectCodeIsOneTime(t *testing.T) {
	g := NewGuard()
	changed := 0
	g.OnChange = func() { changed++ }
	code := g.Code()
	if ok, _ := g.CheckCode(code); !ok {
		t.Fatal("correct code rejected")
	}
	if g.Code() == code {
		t.Fatal("code not rotated after use")
	}
	if ok, _ := g.CheckCode(code); ok {
		t.Fatal("used code accepted twice")
	}
	if changed == 0 {
		t.Fatal("OnChange not called")
	}
}

func TestGuardLocksAfterFiveWrongAttempts(t *testing.T) {
	g := NewGuard()
	code := g.Code()
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 1; i <= MaxAttempts; i++ {
		ok, left := g.CheckCode(wrong)
		if ok {
			t.Fatal("wrong code accepted")
		}
		if left != MaxAttempts-i {
			t.Fatalf("attempt %d: %d left, want %d", i, left, MaxAttempts-i)
		}
	}
	// The fifth failure rotated the code: the old correct one is now useless.
	if ok, _ := g.CheckCode(code); ok {
		t.Fatal("code still valid after 5 wrong attempts")
	}
	if ok, _ := g.CheckCode(g.Code()); !ok {
		t.Fatal("new code rejected")
	}
}

func TestGuardKeyAndCodeShareTheAttemptBudget(t *testing.T) {
	g := NewGuard()
	key := g.Key()
	for i := 0; i < 3; i++ {
		g.CheckCode("not-a-code")
	}
	for i := 0; i < 2; i++ {
		g.CheckKey("AAAAAAAAAAAAAAAAAAAAAAAAAA")
	}
	if ok, _ := g.CheckKey(key); ok {
		t.Fatal("key still valid after 5 failures in total")
	}
}

func TestGuardCodeExpires(t *testing.T) {
	now := time.Now()
	g := NewGuard()
	g.now = func() time.Time { return now }
	code := g.Code()
	now = now.Add(CodeLifetime + time.Second)
	if ok, _ := g.CheckCode(code); ok {
		t.Fatal("expired code accepted")
	}
	if g.Code() == code {
		t.Fatal("expired code not replaced")
	}
}

func TestGuardRejectsMalformed(t *testing.T) {
	g := NewGuard()
	for _, c := range []string{"", " " + g.Code(), g.Code() + "0", strings.Repeat("9", 1000)} {
		if ok, _ := g.CheckCode(c); ok {
			t.Fatalf("accepted %q", c)
		}
	}
}

func TestRandomName(t *testing.T) {
	re := regexp.MustCompile(`^[A-Z][a-z]+ [A-Z][a-z]+$`)
	names := map[string]bool{}
	for i := 0; i < 100; i++ {
		n := RandomName()
		if !re.MatchString(n) {
			t.Fatalf("name %q is not two capitalised words", n)
		}
		names[n] = true
	}
	if len(names) < 50 {
		t.Fatalf("only %d distinct names in 100", len(names))
	}
}
