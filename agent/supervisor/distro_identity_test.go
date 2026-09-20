package main

// Table tests for all-distro os-release identification (Track A).
// Pure parsing only - no FS, no exec - so they run anywhere with `go test`.

import (
	"strings"
	"testing"
)

func TestParseOsReleaseIdentityTable(t *testing.T) {
	cases := []struct {
		name        string
		data        string
		wantID      string
		wantLike    []string
		wantVersion string
	}{
		{
			name:        "ubuntu 22.04",
			data:        "NAME=\"Ubuntu\"\nVERSION=\"22.04.5 LTS (Jammy Jellyfish)\"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\nUBUNTU_CODENAME=jammy\n",
			wantID:      "ubuntu",
			wantLike:    []string{"debian"},
			wantVersion: "22.04",
		},
		{
			name:        "debian 12",
			data:        "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nID=debian\n",
			wantID:      "debian",
			wantLike:    nil,
			wantVersion: "12",
		},
		{
			name:        "linux mint 21.2",
			data:        "NAME=\"Linux Mint\"\nVERSION=\"21.2 (Victoria)\"\nID=linuxmint\nID_LIKE=ubuntu\nPRETTY_NAME=\"Linux Mint 21.2\"\nVERSION_ID=\"21.2\"\nUBUNTU_CODENAME=jammy\n",
			wantID:      "linuxmint",
			wantLike:    []string{"ubuntu"},
			wantVersion: "21.2",
		},
		{
			name:        "fedora 40",
			data:        "NAME=\"Fedora Linux\"\nVERSION=\"40 (Workstation Edition)\"\nID=fedora\nVERSION_ID=40\nPRETTY_NAME=\"Fedora Linux 40 (Workstation Edition)\"\n",
			wantID:      "fedora",
			wantLike:    nil,
			wantVersion: "40",
		},
		{
			name:        "opensuse leap 15.6",
			data:        "NAME=\"openSUSE Leap\"\nVERSION=\"15.6\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\nPRETTY_NAME=\"openSUSE Leap 15.6\"\n",
			wantID:      "opensuse-leap",
			wantLike:    []string{"suse", "opensuse"},
			wantVersion: "15.6",
		},
		{
			name:        "opensuse tumbleweed rolling",
			data:        "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20240920\"\nPRETTY_NAME=\"openSUSE Tumbleweed\"\n",
			wantID:      "opensuse-tumbleweed",
			wantLike:    []string{"opensuse", "suse"},
			wantVersion: "20240920",
		},
		{
			name:        "sles 15 sp5",
			data:        "NAME=\"SLES\"\nVERSION=\"15-SP5\"\nVERSION_ID=\"15.5\"\nPRETTY_NAME=\"SUSE Linux Enterprise Server 15 SP5\"\nID=\"sles\"\nID_LIKE=\"suse\"\n",
			wantID:      "sles",
			wantLike:    []string{"suse"},
			wantVersion: "15.5",
		},
		{
			name:        "arch rolling no version",
			data:        "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n",
			wantID:      "arch",
			wantLike:    nil,
			wantVersion: "",
		},
		{
			name:        "alpine 3.20",
			data:        "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n",
			wantID:      "alpine",
			wantLike:    nil,
			wantVersion: "3.20.3",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseOsReleaseIdentity(tc.data)
			if got.id != tc.wantID {
				t.Fatalf("id = %q, want %q", got.id, tc.wantID)
			}
			if len(got.idLike) != len(tc.wantLike) {
				t.Fatalf("idLike = %v, want %v", got.idLike, tc.wantLike)
			}
			for i := range tc.wantLike {
				if got.idLike[i] != tc.wantLike[i] {
					t.Fatalf("idLike = %v, want %v", got.idLike, tc.wantLike)
				}
			}
			if got.versionID != tc.wantVersion {
				t.Fatalf("versionID = %q, want %q", got.versionID, tc.wantVersion)
			}
		})
	}
}

func TestMintUbuntuBase(t *testing.T) {
	if got := mintUbuntuBase("21.2", "jammy"); got != "22.04" {
		t.Fatalf("mint 21.2/jammy base = %q, want 22.04", got)
	}
	if got := mintUbuntuBase("21.2", ""); got != "22.04" {
		t.Fatalf("mint 21.2 without codename base = %q, want 22.04", got)
	}
	if got := mintUbuntuBase("22", "noble"); got != "24.04" {
		t.Fatalf("mint 22/noble base = %q, want 24.04", got)
	}
	if got := mintUbuntuBase("20.3", "focal"); got != "20.04" {
		t.Fatalf("mint 20.3/focal base = %q, want 20.04", got)
	}
	if got := mintUbuntuBase("99", ""); got != "" {
		t.Fatalf("unknown mint must yield empty base, got %q", got)
	}
}

func TestOsReleaseIsRolling(t *testing.T) {
	tw := parseOsReleaseIdentity("NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20240920\"\nPRETTY_NAME=\"openSUSE Tumbleweed\"\n")
	if !osReleaseIsRolling(tw) {
		t.Fatal("tumbleweed must be rolling")
	}
	arch := parseOsReleaseIdentity("NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n")
	if !osReleaseIsRolling(arch) {
		t.Fatal("arch must be rolling")
	}
	ubuntu := parseOsReleaseIdentity("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nVERSION_ID=\"22.04\"\n")
	if osReleaseIsRolling(ubuntu) {
		t.Fatal("ubuntu must not be rolling")
	}
	leap := parseOsReleaseIdentity("NAME=\"openSUSE Leap\"\nID=\"opensuse-leap\"\nPRETTY_NAME=\"openSUSE Leap 15.6\"\nVERSION_ID=\"15.6\"\n")
	if osReleaseIsRolling(leap) {
		t.Fatal("leap must not be rolling")
	}
}

func TestLinuxDistroFieldsKeys(t *testing.T) {
	// Shape contract: additive keys only, never empty values.
	fields := linuxDistroFields()
	for k, v := range fields {
		if k == "" || v == "" {
			t.Fatalf("distro field %q must be non-empty, got %q", k, v)
		}
		switch k {
		case "osId", "osIdLike", "osVersionId", "osUbuntuCodename":
		default:
			t.Fatalf("unexpected distro field %q", k)
		}
	}
	// os/osVersion/osBuild shape intact: basicSystemInfo keeps its keys.
	info := basicSystemInfo()
	for _, k := range []string{"hostname", "os", "osVersion", "arch", "osBuild"} {
		if _, ok := info[k]; !ok {
			t.Fatalf("basicSystemInfo must keep key %q", k)
		}
	}
	// No path leakage into distro fields.
	for k, v := range fields {
		if strings.Contains(v, "/etc/") {
			t.Fatalf("field %q must not leak paths: %q", k, v)
		}
	}
}
