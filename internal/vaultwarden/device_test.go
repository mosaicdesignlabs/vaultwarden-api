package vaultwarden

import "testing"

func TestDeviceIDStableAcrossRestarts(t *testing.T) {
	a := NewAPIClient("http://vaultwarden:80/", "artoo@example.com", "pw", "user.abc", "secret")
	b := NewAPIClient("http://vaultwarden:80", "artoo@example.com", "pw", "user.abc", "secret")
	if a.deviceID != b.deviceID {
		t.Fatalf("device id changed between clients: %s vs %s", a.deviceID, b.deviceID)
	}
}

func TestDeviceIDDiffersPerAccount(t *testing.T) {
	a := NewAPIClient("http://vaultwarden:80", "artoo@example.com", "pw", "user.abc", "secret")
	b := NewAPIClient("http://vaultwarden:80", "artoo@example.com", "pw", "user.def", "secret")
	c := NewAPIClient("http://vaultwarden:80", "Admin@Example.com", "pw", "", "")
	d := NewAPIClient("http://vaultwarden:80", "admin@example.com", "pw", "", "")
	if a.deviceID == b.deviceID {
		t.Fatal("different API keys share a device id")
	}
	if c.deviceID != d.deviceID {
		t.Fatal("email case changed the device id")
	}
}
