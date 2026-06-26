package totp

import (
	"testing"
	"time"
)

// RFC 6238 Appendix B test vectors (SHA1 seed "12345678901234567890").
func TestRFC6238Vectors(t *testing.T) {
	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32 of the ASCII seed
	cases := []struct {
		unix int64
		want string // 8-digit code
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	p := Params{Secret: seed, Algorithm: "SHA1", Digits: 8, Period: 30}
	for _, c := range cases {
		got, _, err := p.At(time.Unix(c.unix, 0))
		if err != nil {
			t.Fatalf("At(%d) error: %v", c.unix, err)
		}
		if got != c.want {
			t.Errorf("At(%d) = %q, want %q", c.unix, got, c.want)
		}
	}
}

func TestParseOtpauthURI(t *testing.T) {
	p, err := Parse("otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Example&digits=8&period=60&algorithm=SHA256")
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if p.Secret != "GEZDGNBVGY3TQOJQ" {
		t.Errorf("secret = %q", p.Secret)
	}
	if p.Digits != 8 || p.Period != 60 || p.Algorithm != "SHA256" {
		t.Errorf("params = %+v", p)
	}
}

func TestParseRawSeedDefaults(t *testing.T) {
	p, err := Parse("gezd gnbv gy3t qojq") // spaces + lowercase tolerated
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if p.Secret != "GEZDGNBVGY3TQOJQ" {
		t.Errorf("normalized secret = %q", p.Secret)
	}
	if p.Digits != 6 || p.Period != 30 || p.Algorithm != "SHA1" {
		t.Errorf("defaults wrong: %+v", p)
	}
}

func TestSecondsRemaining(t *testing.T) {
	p := Params{Secret: "GEZDGNBVGY3TQOJQ", Algorithm: "SHA1", Digits: 6, Period: 30}
	_, rem, err := p.At(time.Unix(10, 0)) // 10s into a 30s step
	if err != nil {
		t.Fatal(err)
	}
	if rem != 20 {
		t.Errorf("seconds remaining = %d, want 20", rem)
	}
}

func TestParseEmpty(t *testing.T) {
	if _, err := Parse(""); err == nil {
		t.Error("expected error for empty value")
	}
}
