package main

import (
	"strings"
	"testing"
)

// F-17: the Ubuntu lab host reported LVM free-space exhaustion only after an
// operator approved the task and the agent ran `lvcreate` (exit 5). The
// preflight is a pure decision so it can be proven here, and the parser fails
// OPEN on output it cannot read rather than blocking every snapshot on a
// host whose `vgs` prints a different shape.
func TestParseVgFreeBytes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int64
		ok   bool
	}{
		{"plain", "5368709120", 5368709120, true},
		{"unit suffix and space", "  5368709120B\n", 5368709120, true},
		{"lowercase suffix", "268435456b", 268435456, true},
		{"zero is a real answer", "0", 0, true},
		{"empty", "   \n", 0, false},
		{"garbage", "not-a-number", 0, false},
		{"negative", "-1", 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseVgFreeBytes(c.in)
			if ok != c.ok || (ok && got != c.want) {
				t.Fatalf("parseVgFreeBytes(%q) = (%d,%v), want (%d,%v)", c.in, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestSnapshotFreeSpaceRefusal(t *testing.T) {
	// Positive control: the exact requirement is enough, one byte less is not.
	if msg := snapshotFreeSpaceRefusal("vg0", snapshotLvmRequiredBytes, true); msg != "" {
		t.Fatalf("the required amount must pass, got refusal: %s", msg)
	}
	msg := snapshotFreeSpaceRefusal("vg0", snapshotLvmRequiredBytes-1, true)
	if msg == "" {
		t.Fatal("one byte under the requirement must be refused")
	}
	if !strings.Contains(msg, "vg0") || !strings.Contains(msg, "preflight") {
		t.Fatalf("refusal must name the volume group and the preflight, got: %s", msg)
	}

	// Fail OPEN when the free-space answer could not be read: a missing vgs on
	// an otherwise healthy host must not block every snapshot.
	if msg := snapshotFreeSpaceRefusal("vg0", 0, false); msg != "" {
		t.Fatalf("an unreadable free-space answer must fail open, got: %s", msg)
	}
}
