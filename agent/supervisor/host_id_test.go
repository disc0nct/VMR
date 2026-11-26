package main

import (
	"path/filepath"
	"testing"
)

func TestDeriveHostID(t *testing.T) {
	cases := []struct {
		hostname string
		deviceID string
		want     string
	}{
		{"debian", "cmwv4mhha000cvoetwygm1z1c", "HOST-debian-WYGM1Z1C"},
		{"Ubuntu-Server.local", "cmwv4mgw30003voet8r4470oq", "HOST-ubuntu-server-local-8R4470OQ"},
		{"web", "dev_1", "HOST-web-0000DEV1"},
		{"", "", "HOST-host-00000000"},
		{"a-very-long-hostname-that-exceeds-the-limit", "abc", "HOST-a-very-long-hostname-tha-00000ABC"},
	}
	for _, tc := range cases {
		if got := deriveHostID(tc.hostname, tc.deviceID); got != tc.want {
			t.Fatalf("deriveHostID(%q, %q) = %q, want %q", tc.hostname, tc.deviceID, got, tc.want)
		}
	}
}

func TestHostSlug(t *testing.T) {
	cases := map[string]string{
		"Ubuntu-Server.local": "ubuntu-server-local",
		"host_name":           "host-name",
		"  --  ":              "host",
		"":                    "host",
	}
	for in, want := range cases {
		if got := hostSlug(in); got != want {
			t.Fatalf("hostSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPersistConfigPreservesExistingHostID(t *testing.T) {
	dir := t.TempDir()
	persistConfig(Config{DataDir: dir, HostID: "HOST-keep-12345678"})
	// A later write from a caller that has no HostID in memory must not erase
	// the value on disk (this is the post-enrollment overwrite path).
	persistConfig(Config{DataDir: dir, ServerPubKey: "key"})
	got := loadConfig(filepath.Join(dir, "config.json"))
	if got.HostID != "HOST-keep-12345678" {
		t.Fatalf("persistConfig erased the stored Host ID, got %q", got.HostID)
	}
	if got.ServerPubKey != "key" {
		t.Fatalf("persistConfig did not write the server key, got %q", got.ServerPubKey)
	}
}
