package passgen

import (
	"regexp"
	"strings"
	"testing"
)

func TestPassphraseDefault(t *testing.T) {
	// Default: 3 capitalized words + 2 digits, e.g. WalrusJitterbugLamp28.
	re := regexp.MustCompile(`^([A-Z][a-z]+){3}[0-9]{2}$`)
	for i := 0; i < 50; i++ {
		pw, err := Passphrase(PassphraseOptions{Words: 3, Digits: 2, Capitalize: true})
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(pw) {
			t.Fatalf("passphrase %q does not match expected format", pw)
		}
	}
}

func TestPassphraseSeparatorAndCount(t *testing.T) {
	pw, err := Passphrase(PassphraseOptions{Words: 4, Separator: "-", Digits: 0, Capitalize: false})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(pw, "-"); n != 3 {
		t.Errorf("expected 3 separators in %q, got %d", pw, n)
	}
}

func TestRandomLengthAndCharset(t *testing.T) {
	pw, err := Random(RandomOptions{Length: 32, Upper: true, Lower: true, Digits: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 32 {
		t.Fatalf("length = %d, want 32", len(pw))
	}
	// No symbols requested → must be alphanumeric.
	if regexp.MustCompile(`[^A-Za-z0-9]`).MatchString(pw) {
		t.Errorf("unexpected non-alphanumeric char in %q", pw)
	}
}

func TestRandomDefaultsWhenNoClass(t *testing.T) {
	pw, err := Random(RandomOptions{Length: 16})
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 16 {
		t.Errorf("length = %d, want 16", len(pw))
	}
}

func TestNoDuplicateWords(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range words {
		if seen[w] {
			t.Errorf("duplicate word in list: %q", w)
		}
		seen[w] = true
	}
}
