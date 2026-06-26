// Package passgen generates passwords and passphrases using crypto/rand.
//
// Two modes are supported:
//   - Passphrase: N capitalized words joined by a separator, optionally followed
//     by a random number (e.g. "WalrusJitterbugLamp28").
//   - Random: a random string drawn from selected character classes.
//
// The wordlist is generic; callers (e.g. an org policy layer) choose the
// parameters that satisfy their password rules.
package passgen

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

// PassphraseOptions controls passphrase generation.
type PassphraseOptions struct {
	Words      int    // number of words (default 3)
	Separator  string // between words (default "")
	Digits     int    // trailing random digits (default 2)
	Capitalize bool   // capitalize each word (default true)
}

// RandomOptions controls random-string generation.
type RandomOptions struct {
	Length  int  // default 20
	Upper   bool // include A-Z
	Lower   bool // include a-z
	Digits  bool // include 0-9
	Symbols bool // include punctuation
}

// Passphrase returns a passphrase per the given options.
func Passphrase(o PassphraseOptions) (string, error) {
	if o.Words <= 0 {
		o.Words = 3
	}
	if o.Digits < 0 {
		o.Digits = 0
	}

	parts := make([]string, 0, o.Words)
	for i := 0; i < o.Words; i++ {
		w, err := choice(words)
		if err != nil {
			return "", err
		}
		if o.Capitalize {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		parts = append(parts, w)
	}
	out := strings.Join(parts, o.Separator)

	if o.Digits > 0 {
		num, err := randomDigits(o.Digits)
		if err != nil {
			return "", err
		}
		out += num
	}
	return out, nil
}

// Random returns a random string per the given options. If no character class
// is selected, lower+upper+digits are used.
func Random(o RandomOptions) (string, error) {
	if o.Length <= 0 {
		o.Length = 20
	}
	var pool string
	if o.Upper {
		pool += "ABCDEFGHJKLMNPQRSTUVWXYZ"
	}
	if o.Lower {
		pool += "abcdefghijkmnpqrstuvwxyz"
	}
	if o.Digits {
		pool += "23456789"
	}
	if o.Symbols {
		pool += "!@#$%^&*()-_=+[]{}"
	}
	if pool == "" {
		pool = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
	}

	b := make([]byte, o.Length)
	for i := range b {
		idx, err := randInt(len(pool))
		if err != nil {
			return "", err
		}
		b[i] = pool[idx]
	}
	return string(b), nil
}

func choice(list []string) (string, error) {
	idx, err := randInt(len(list))
	if err != nil {
		return "", err
	}
	return list[idx], nil
}

func randomDigits(n int) (string, error) {
	out := make([]byte, n)
	for i := range out {
		d, err := randInt(10)
		if err != nil {
			return "", err
		}
		out[i] = byte('0' + d)
	}
	return string(out), nil
}

func randInt(n int) (int, error) {
	if n <= 0 {
		return 0, fmt.Errorf("randInt: n must be > 0")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}
