package main

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// The Linux osquery mirror path (LVM-035). Debian/Ubuntu main have no osquery
// package and the public .deb is refused by AG-009 without an operator signing
// key, so the server-mirrored .deb is the only air-gapped source. These tests
// pin the arch routing, the manifest shape the server sends, and the install
// argv - none of them need a Debian host.

func TestOsqueryEntryForArch(t *testing.T) {
	amd := &managerManifestEntry{File: "osquery-amd64.deb", Sha256: "aa"}
	arm := &managerManifestEntry{File: "osquery-arm64.deb", Sha256: "bb"}
	mf := &managersManifest{Osquery: osqueryManifest{Amd64: amd, Arm64: arm}}

	for _, tc := range []struct {
		arch string
		want *managerManifestEntry
		kind string
	}{
		{"amd64", amd, "osquery-amd64"},
		{"arm64", arm, "osquery-arm64"},
		{"386", nil, ""},
		{"", nil, ""},
	} {
		got, kind := osqueryEntryForArch(mf, tc.arch)
		if got != tc.want || kind != tc.kind {
			t.Errorf("arch %q: got (%v, %q), want (%v, %q)", tc.arch, got, kind, tc.want, tc.kind)
		}
	}
	if got, kind := osqueryEntryForArch(nil, "amd64"); got != nil || kind != "" {
		t.Fatalf("nil manifest must select nothing, got (%v, %q)", got, kind)
	}
}

// The server's manifest is the contract; a field rename here would silently
// leave every Linux host on basic inventory. Unmarshal the exact JSON shape
// /agent/managers/manifest emits.
func TestManagersManifestParsesOsqueryBlock(t *testing.T) {
	const body = `{
		"available": true,
		"winget": null,
		"choco": null,
		"chocoLegacy": null,
		"osquery": {
			"amd64": { "file": "osquery-5.12.1-amd64.deb", "sizeBytes": 30579058, "sha256": "ABC123", "version": "5.12.1" },
			"arm64": null
		},
		"source": "server-mirror"
	}`
	var mf managersManifest
	if err := json.Unmarshal([]byte(body), &mf); err != nil {
		t.Fatalf("manifest did not parse: %v", err)
	}
	entry, kind := osqueryEntryForArch(&mf, "amd64")
	if entry == nil || kind != "osquery-amd64" {
		t.Fatalf("amd64 entry not selected: %+v %q", entry, kind)
	}
	if entry.File != "osquery-5.12.1-amd64.deb" || entry.Sha256 != "ABC123" || entry.Version != "5.12.1" {
		t.Fatalf("entry fields did not survive the JSON contract: %+v", entry)
	}
	if got, _ := osqueryEntryForArch(&mf, "arm64"); got != nil {
		t.Fatalf("a null arm64 entry must not select anything, got %+v", got)
	}
}

func TestInstallOsqueryFromMirroredDeb(t *testing.T) {
	type step struct {
		name string
		args []string
	}
	var calls []step
	env := aptToolEnv{Run: func(name string, args []string, _ time.Duration) error {
		calls = append(calls, step{name, args})
		return nil
	}}
	if !installOsqueryFromMirroredDebWith(env, "/tmp/osquery.deb") {
		t.Fatal("a successful dpkg must report installed")
	}
	if len(calls) != 2 {
		t.Fatalf("expected dpkg + dependency fix-up, got %d calls: %v", len(calls), calls)
	}
	if calls[0].name != "dpkg" || !reflect.DeepEqual(calls[0].args, []string{"-i", "/tmp/osquery.deb"}) {
		t.Fatalf("the .deb must be installed by path, got %q %v", calls[0].name, calls[0].args)
	}
	if calls[1].name != "apt-get" || !reflect.DeepEqual(calls[1].args, []string{"install", "-y", "-f"}) {
		t.Fatalf("expected the dependency fix-up, got %q %v", calls[1].name, calls[1].args)
	}
}

func TestInstallOsqueryFromMirroredDebRefusesOnDpkgFailure(t *testing.T) {
	aptCalled := false
	env := aptToolEnv{Run: func(name string, _ []string, _ time.Duration) error {
		if name == "apt-get" {
			aptCalled = true
		}
		if name == "dpkg" {
			return errTest("dpkg failed")
		}
		return nil
	}}
	if installOsqueryFromMirroredDebWith(env, "/tmp/osquery.deb") {
		t.Fatal("a failed dpkg must not report installed")
	}
	if aptCalled {
		t.Fatal("the dependency fix-up must not run after a failed dpkg")
	}
	if installOsqueryFromMirroredDebWith(env, "  ") {
		t.Fatal("an empty path must not be installed")
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }
