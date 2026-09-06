package vaultwarden

import "testing"

func TestIndexItemsPrefersLiveOverTrash(t *testing.T) {
	trash := DecryptedItem{ID: "old", Name: "login.example.com", Deleted: true}
	live := DecryptedItem{ID: "new", Name: "login.example.com", Deleted: false, Username: "user@example.com"}

	// Trash first, then live — last-write-wins used to hide the live item.
	byName, byID := indexItems([]DecryptedItem{trash, live})
	got := byName["login.example.com"]
	if got.Deleted || got.ID != "new" {
		t.Fatalf("trash-then-live: got id=%s deleted=%v", got.ID, got.Deleted)
	}
	if byID["old"].ID != "old" || byID["new"].ID != "new" {
		t.Fatalf("byID should keep both ciphers, got %d", len(byID))
	}

	// Live first, then trash — must still keep live.
	byName, _ = indexItems([]DecryptedItem{live, trash})
	got = byName["login.example.com"]
	if got.Deleted || got.ID != "new" {
		t.Fatalf("live-then-trash: got id=%s deleted=%v", got.ID, got.Deleted)
	}
}
