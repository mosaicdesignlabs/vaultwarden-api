// Package totp computes RFC 6238 TOTP codes from a stored secret, with no
// external dependencies. The secret may be a raw base32 seed or an
// otpauth:// URI (as produced by scanning a QR code), and supports the
// SHA1/SHA256/SHA512 algorithms and configurable digits/period.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Params describes a parsed TOTP configuration.
type Params struct {
	Secret    string // raw base32 seed
	Algorithm string // SHA1 (default), SHA256, SHA512
	Digits    int    // default 6
	Period    int    // seconds, default 30
}

// Parse normalizes a stored TOTP value (raw base32 seed or otpauth:// URI)
// into Params.
func Parse(value string) (Params, error) {
	p := Params{Algorithm: "SHA1", Digits: 6, Period: 30}
	v := strings.TrimSpace(value)
	if v == "" {
		return p, fmt.Errorf("empty totp value")
	}

	if strings.HasPrefix(strings.ToLower(v), "otpauth://") {
		u, err := url.Parse(v)
		if err != nil {
			return p, fmt.Errorf("parse otpauth uri: %w", err)
		}
		q := u.Query()
		p.Secret = q.Get("secret")
		if alg := q.Get("algorithm"); alg != "" {
			p.Algorithm = strings.ToUpper(alg)
		}
		if d := q.Get("digits"); d != "" {
			if n, err := strconv.Atoi(d); err == nil && n > 0 {
				p.Digits = n
			}
		}
		if per := q.Get("period"); per != "" {
			if n, err := strconv.Atoi(per); err == nil && n > 0 {
				p.Period = n
			}
		}
	} else {
		p.Secret = v
	}

	// Normalize the base32 seed (strip spaces, uppercase).
	p.Secret = strings.ToUpper(strings.ReplaceAll(p.Secret, " ", ""))
	if p.Secret == "" {
		return p, fmt.Errorf("no secret in totp value")
	}
	return p, nil
}

// Now returns the current code for the given stored value and the number of
// seconds remaining in the current time-step.
func Now(value string) (code string, secondsRemaining int, err error) {
	p, err := Parse(value)
	if err != nil {
		return "", 0, err
	}
	return p.At(time.Now())
}

// At returns the code valid at time t and seconds remaining in that step.
func (p Params) At(t time.Time) (string, int, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(p.Secret)
	if err != nil {
		// Some secrets include padding; try with padding too.
		key, err = base32.StdEncoding.DecodeString(p.Secret)
		if err != nil {
			return "", 0, fmt.Errorf("decode base32 secret: %w", err)
		}
	}

	period := int64(p.Period)
	counter := t.Unix() / period
	remaining := int(period - (t.Unix() % period))

	var newHash func() hash.Hash
	switch p.Algorithm {
	case "SHA256":
		newHash = sha256.New
	case "SHA512":
		newHash = sha512.New
	default:
		newHash = sha1.New
	}

	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))
	mac := hmac.New(newHash, key)
	mac.Write(buf)
	sum := mac.Sum(nil)

	// Dynamic truncation (RFC 4226).
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(1)
	for i := 0; i < p.Digits; i++ {
		mod *= 10
	}
	code := fmt.Sprintf("%0*d", p.Digits, bin%mod)
	return code, remaining, nil
}
