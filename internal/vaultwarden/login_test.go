package vaultwarden

import "testing"

func passkeyLogin(t *testing.T, key SymmetricKey, counter string) map[string]interface{} {
	t.Helper()
	enc := func(s string) string {
		out, err := EncryptStr(s, key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	return map[string]interface{}{
		"username":             enc("user@example.com"),
		"password":             enc("old"),
		"totp":                 nil,
		"passwordRevisionDate": "2026-09-05T21:38:06.585Z",
		"uris":                 []interface{}{map[string]interface{}{"uri": enc("https://example.com"), "match": nil, "uriChecksum": "x"}},
		"fido2Credentials": []interface{}{map[string]interface{}{
			"credentialId": enc("00000000-0000-4000-8000-000000000001"),
			"keyValue":     enc("pkcs8"),
			"rpId":         enc("example.com"),
			"counter":      enc(counter),
			"creationDate": "2026-09-05T21:38:06.585Z",
		}},
	}
}

func decCounter(t *testing.T, login map[string]interface{}, key SymmetricKey) string {
	t.Helper()
	creds := login["fido2Credentials"].([]interface{})
	got, err := DecryptStr(creds[0].(map[string]interface{})["counter"].(string), key)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestBuildLoginKeepsPasskeysOnPasswordChange(t *testing.T) {
	key := testKey(t)
	login := passkeyLogin(t, key, "0")
	out, err := buildLogin(login, map[string]string{"password": "new"}, key)
	if err != nil {
		t.Fatal(err)
	}
	creds, _ := out["fido2Credentials"].([]interface{})
	if len(creds) != 1 {
		t.Fatalf("passkey dropped: %v", out["fido2Credentials"])
	}
	if creds[0].(map[string]interface{})["keyValue"] != login["fido2Credentials"].([]interface{})[0].(map[string]interface{})["keyValue"] {
		t.Fatal("passkey was re-encrypted or changed")
	}
	if out["passwordRevisionDate"] != login["passwordRevisionDate"] {
		t.Fatal("passwordRevisionDate dropped")
	}
	pw, _ := DecryptStr(out["password"].(string), key)
	if pw != "new" {
		t.Fatalf("password = %q", pw)
	}
	if decCounter(t, out, key) != "0" {
		t.Fatal("counter changed")
	}
}

func TestBuildLoginRaisesPasskeyCounter(t *testing.T) {
	key := testKey(t)
	login := passkeyLogin(t, key, "0")
	out, err := buildLogin(login, map[string]string{"passkey_counter": "1792361000"}, key)
	if err != nil {
		t.Fatal(err)
	}
	if got := decCounter(t, out, key); got != "1792361000" {
		t.Fatalf("counter = %q", got)
	}
	if decCounter(t, login, key) != "0" {
		t.Fatal("input login was mutated")
	}
}

func TestBuildLoginRefusesLowerPasskeyCounter(t *testing.T) {
	key := testKey(t)
	login := passkeyLogin(t, key, "500")
	for _, v := range []string{"500", "499", "-1", "abc", "4294967296"} {
		if _, err := buildLogin(login, map[string]string{"passkey_counter": v}, key); err == nil {
			t.Fatalf("counter %q accepted", v)
		}
	}
}

func TestBuildLoginCounterNeedsPasskey(t *testing.T) {
	key := testKey(t)
	login := passkeyLogin(t, key, "0")
	delete(login, "fido2Credentials")
	if _, err := buildLogin(login, map[string]string{"passkey_counter": "5"}, key); err == nil {
		t.Fatal("counter accepted on an item without a passkey")
	}
}
