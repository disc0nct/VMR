package main

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestOsqueryWindowsCandidates(t *testing.T) {
	got := osqueryWindowsCandidates(`C:\Program Files`)
	want := []string{
		filepath.Join(`C:\Program Files`, "osquery", "osqueryi.exe"),
		filepath.Join(`C:\Program Files`, "osquery", "osqueryd", "osqueryd.exe"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	if osqueryWindowsCandidates("") != nil {
		t.Fatalf("empty ProgramFiles must yield no candidates")
	}
}
