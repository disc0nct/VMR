package main

// Tests for snapshot_create kind-detection helpers (pure parsing only).
// No btrfs/lvcreate/dpkg/Checkpoint-Computer exec happens here.

import (
	"strings"
	"testing"
)

func TestIsBtrfsRoot(t *testing.T) {
	if !isBtrfsRoot("btrfs\n", true) {
		t.Fatal("stat=btrfs + subvolume show ok must be btrfs")
	}
	if isBtrfsRoot("btrfs\n", false) {
		t.Fatal("subvolume show failure must not be btrfs")
	}
	if isBtrfsRoot("ext4\n", true) {
		t.Fatal("stat=ext4 must not be btrfs")
	}
}

func TestIsLvmRoot(t *testing.T) {
	if !isLvmRoot("/dev/mapper/vg-root\n", true) {
		t.Fatal("/dev/mapper/* with lvs must be lvm")
	}
	if !isLvmRoot("/dev/vg0/root", true) {
		t.Fatal("/dev/vg* with lvs must be lvm")
	}
	if isLvmRoot("/dev/mapper/vg-root", false) {
		t.Fatal("without lvs binary must not be lvm")
	}
	if isLvmRoot("/dev/sda1\n", true) {
		t.Fatal("plain partition must not be lvm")
	}
}

func TestParseSnapshotKind(t *testing.T) {
	if got := parseSnapshotKind("btrfs", "/dev/mapper/vg-root", true, true); got != "btrfs" {
		t.Fatalf("btrfs must win over lvm, got %q", got)
	}
	if got := parseSnapshotKind("ext4", "/dev/mapper/vg-root", false, true); got != "lvm" {
		t.Fatalf("lvm evidence must yield lvm, got %q", got)
	}
	if got := parseSnapshotKind("ext4", "/dev/sda1", false, true); got != "dpkg-state" {
		t.Fatalf("no match must fall back to dpkg-state, got %q", got)
	}
	if got := parseSnapshotKind("ext4", "/dev/mapper/vg-root", false, false); got != "dpkg-state" {
		t.Fatalf("lvm source without lvs must fall back, got %q", got)
	}
	if got := parseSnapshotKind("overlayfs", "/dev/sda1", false, false); got != "dpkg-state" {
		t.Fatalf("container root must fall back to dpkg-state, got %q", got)
	}
}

func TestSnapshotPathHelpers(t *testing.T) {
	if got := btrfsSnapshotPath(123); got != "/.snapshots/vmr-123" {
		t.Fatalf("btrfs path wrong: %q", got)
	}
	if got := lvmSnapshotName("abc"); got != "vmr-abc" {
		t.Fatalf("lvm name wrong: %q", got)
	}
	if got := dpkgSelectionsPath(456); !strings.HasSuffix(got, "snapshot-456.selections") {
		t.Fatalf("dpkg path wrong: %q", got)
	}
	if got := dpkgSelectionsPath(1); !strings.HasPrefix(got, "/var/lib/vmr/") {
		t.Fatalf("dpkg path must live under /var/lib/vmr: %q", got)
	}
}
