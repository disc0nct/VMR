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
