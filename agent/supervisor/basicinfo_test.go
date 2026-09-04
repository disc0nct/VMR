package main

import (
	"runtime"
	"testing"
)

func TestBasicSystemInfo(t *testing.T) {
	info := basicSystemInfo()
	for _, k := range []string{"hostname", "os", "osVersion", "arch"} {
		if info[k] == "" {
			t.Fatalf("basicSystemInfo missing/empty %q (server rejects empty enroll fields with 400)", k)
		}
		if len(info[k]) > 128 {
			t.Fatalf("%q too long (%d > 128): %s", k, len(info[k]), info[k])
		}
	}
	wantOS := "Linux"
	if runtime.GOOS == "windows" {
		wantOS = "Windows"
	}
	if info["os"] != wantOS {
		t.Fatalf("os = %q, want %q", info["os"], wantOS)
	}
}

func TestBasicSystemInfoHasOsBuild(t *testing.T) {
	info := basicSystemInfo()
	b, ok := info["osBuild"]
	if !ok || b == "" || len(b) > 128 {
		t.Fatalf("osBuild missing or out of bounds: %#v", info)
	}
}

func TestParseWindowsBuild(t *testing.T) {
	if got := parseWindowsBuild("Microsoft Windows [Version 10.0.17763.1]"); got != "17763" {
		t.Fatalf("got %q", got)
	}
}

func TestParseOsReleaseField(t *testing.T) {
	data := "NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n"
	if got := parseOsReleaseField(data, "VERSION_ID"); got != "22.04" {
		t.Fatalf("VERSION_ID = %q, want %q", got, "22.04")
	}
	if got := parseOsReleaseField(data, "NAME"); got != "Ubuntu" {
		t.Fatalf("NAME = %q, want %q", got, "Ubuntu")
	}
	if got := parseOsReleaseField(data, "MISSING"); got != "" {
		t.Fatalf("MISSING = %q, want empty", got)
	}
}
