// Package apikeys implements scoped API-key authentication and authorization.
//
// A key store is loaded from a JSON file (API_KEYS_FILE). Each key carries a
// human-readable name, a set of scopes (read/write/delete), and an optional
// allow-list of collection names. When no file is configured, the store falls
// back to a single legacy key (the API_KEY env var) with full access, so
// existing single-key deployments keep working unchanged.
package apikeys

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Scopes.
const (
	ScopeRead   = "read"
	ScopeWrite  = "write"
	ScopeDelete = "delete"
)

// Key is a single API key and its authorization grants.
type Key struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	// Scopes is the set of allowed actions: "read", "write", "delete".
	Scopes []string `json:"scopes"`
	// Collections is an allow-list of org collection names this key may touch.
	// Empty means all collections the service account can see.
	Collections []string `json:"collections"`
	// AllowPersonal permits access to personal-vault items (those in no org
	// collection). Defaults to false for least privilege.
	AllowPersonal bool `json:"allowPersonal"`
}

// HasScope reports whether the key grants the given scope.
func (k *Key) HasScope(scope string) bool {
	for _, s := range k.Scopes {
		if strings.EqualFold(s, scope) {
			return true
		}
	}
	return false
}

// allowsCollection reports whether the key may access an item in the named
// collection. An empty Collections allow-list means all are allowed.
func (k *Key) allowsCollection(name string) bool {
	if len(k.Collections) == 0 {
		return true
	}
	for _, c := range k.Collections {
		if strings.EqualFold(c, name) {
			return true
		}
	}
	return false
}

// AllowsItem reports whether the key may access an item given the names of the
// collections that item belongs to. A personal item (no collections) is allowed
// only when AllowPersonal is set. An org item is allowed when any of its
// collections is in the allow-list (or the allow-list is empty).
func (k *Key) AllowsItem(collectionNames []string) bool {
	if len(collectionNames) == 0 {
		return k.AllowPersonal
	}
	for _, name := range collectionNames {
		if k.allowsCollection(name) {
			return true
		}
	}
	return false
}

// Store holds the configured keys.
type Store struct {
	keys []Key
}

type keysFile struct {
	Keys []Key `json:"keys"`
}

// Load builds a key store. If path is non-empty it loads scoped keys from that
// JSON file. Otherwise it builds a single full-access legacy key from legacyKey.
func Load(path, legacyKey string) (*Store, error) {
	if path == "" {
		if legacyKey == "" {
			return nil, fmt.Errorf("no API_KEYS_FILE and no API_KEY configured")
		}
		return &Store{keys: []Key{{
			Name:          "default",
			Key:           legacyKey,
			Scopes:        []string{ScopeRead, ScopeWrite, ScopeDelete},
			AllowPersonal: true,
		}}}, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read API_KEYS_FILE: %w", err)
	}
	var kf keysFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("parse API_KEYS_FILE: %w", err)
	}
	if len(kf.Keys) == 0 {
		return nil, fmt.Errorf("API_KEYS_FILE contains no keys")
	}
	for i, k := range kf.Keys {
		if k.Name == "" {
			return nil, fmt.Errorf("key #%d missing name", i)
		}
		if len(k.Key) < 32 {
			return nil, fmt.Errorf("key %q must be at least 32 characters", k.Name)
		}
		if len(k.Scopes) == 0 {
			return nil, fmt.Errorf("key %q has no scopes", k.Name)
		}
	}
	return &Store{keys: kf.Keys}, nil
}

// Resolve returns the key matching the provided token, using constant-time
// comparison against every configured key (so timing does not reveal which key,
// if any, matched).
func (s *Store) Resolve(token string) (*Key, bool) {
	var match *Key
	for i := range s.keys {
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.keys[i].Key)) == 1 {
			match = &s.keys[i]
		}
	}
	if match == nil {
		return nil, false
	}
	return match, true
}

// Count returns the number of configured keys.
func (s *Store) Count() int { return len(s.keys) }
