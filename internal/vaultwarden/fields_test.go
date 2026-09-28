package vaultwarden

import "testing"

func testKey(t *testing.T) SymmetricKey {
	t.Helper()
	key := SymmetricKey{EncKey: make([]byte, 32), MacKey: make([]byte, 32)}
	for i := range key.EncKey {
		key.EncKey[i] = byte(i + 1)
		key.MacKey[i] = byte(i + 33)
	}
	return key
}

func TestMergeCustomFieldsReplacesAndAppends(t *testing.T) {
	key := testKey(t)
	enc := func(s string) string {
		t.Helper()
		out, err := EncryptStr(s, key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	existing := []interface{}{
		map[string]interface{}{
			"type":     float64(0),
			"name":     enc("po_url"),
			"value":    enc("https://qual.example/po"),
			"linkedId": nil,
		},
		map[string]interface{}{
			"type":  float64(1),
			"name":  enc("shared_secret"),
			"value": enc("old-secret"),
		},
	}

	merged, err := mergeCustomFields(existing, map[string]string{
		"po_url":          "https://www.example/po",
		"deployment_mode": "production",
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 3 {
		t.Fatalf("got %d fields, want 3", len(merged))
	}

	got := map[string]string{}
	var poType interface{}
	var keptLink bool
	for _, item := range merged {
		fm := item.(map[string]interface{})
		name, err := DecryptStr(fm["name"].(string), key)
		if err != nil {
			t.Fatal(err)
		}
		value, err := DecryptStr(fm["value"].(string), key)
		if err != nil {
			t.Fatal(err)
		}
		got[name] = value
		if name == "po_url" {
			poType = fm["type"]
			_, keptLink = fm["linkedId"]
		}
		if name == "shared_secret" && value != "old-secret" {
			t.Fatalf("untouched field changed: %q", value)
		}
	}
	if got["po_url"] != "https://www.example/po" {
		t.Fatalf("po_url = %q", got["po_url"])
	}
	if got["deployment_mode"] != "production" {
		t.Fatalf("deployment_mode = %q", got["deployment_mode"])
	}
	if poType != float64(0) {
		t.Fatalf("po_url type = %v, want existing 0", poType)
	}
	if !keptLink {
		t.Fatal("linkedId was dropped")
	}
}
