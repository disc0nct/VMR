package main

// Track B: native manager execution (zypper/pacman/apk) + offline_pkg_install.
// All tests are pure (no exec of real managers, no network except loopback
// httptest for the sha-mismatch path which returns before any install exec)
// so they run anywhere with `go test`. Go 1.20-compatible.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// --- selector order: apt > dnf > yum > zypper > pacman > apk ---

func TestTrackBSelectOrder(t *testing.T) {
	cases := []struct {
		apt, dnf, yum, zyp, pac, apk bool
		want                         string
	}{
		{true, true, true, true, true, true, "apt-get"},
		{false, true, true, true, true, true, "dnf"},
		{false, false, true, true, true, true, "yum"},
		{false, false, false, true, true, true, "zypper"},
		{false, false, false, false, true, true, "pacman"},
		{false, false, false, false, false, true, "apk"},
		{false, false, false, false, false, false, ""},
	}
	for i, c := range cases {
		if got := selectLinuxPkgManager(c.apt, c.dnf, c.yum, c.zyp, c.pac, c.apk); got != c.want {
			t.Fatalf("case %d: got %q want %q", i, got, c.want)
		}
	}
}

// --- pkg_update argv per manager ---

func TestTrackBLinuxPkgUpdateCmds(t *testing.T) {
	if bin, args := linuxPkgUpdateCmd("apt-get", "nginx"); bin != "sh" || !strings.Contains(strings.Join(args, " "), "apt-get install --only-upgrade") {
		t.Fatalf("apt pkg_update wrong: %q %v", bin, args)
	}
	if bin, args := linuxPkgUpdateCmd("dnf", "nginx"); bin != "dnf" || strings.Join(args, " ") != "-y update nginx" {
		t.Fatalf("dnf pkg_update wrong: %q %v", bin, args)
	}
	if bin, args := linuxPkgUpdateCmd("yum", "nginx"); bin != "yum" || strings.Join(args, " ") != "-y update nginx" {
		t.Fatalf("yum pkg_update wrong: %q %v", bin, args)
	}
	if bin, args := linuxPkgUpdateCmd("zypper", "nginx"); bin != "zypper" || !strings.Contains(strings.Join(args, " "), "install") || !strings.Contains(strings.Join(args, " "), "nginx") {
		t.Fatalf("zypper pkg_update must be zypper install: %q %v", bin, args)
	}
	if bin, args := linuxPkgUpdateCmd("pacman", "nginx"); bin != "pacman" || strings.Join(args, " ") != "-S --noconfirm nginx" {
		t.Fatalf("pacman pkg_update must be pacman -S --noconfirm: %q %v", bin, args)
	}
	if bin, args := linuxPkgUpdateCmd("apk", "nginx"); bin != "apk" || strings.Join(args, " ") != "add nginx" {
		t.Fatalf("apk pkg_update must be apk add: %q %v", bin, args)
	}
	if bin, args := linuxPkgUpdateCmd("bogus", "nginx"); bin != "" || args != nil {
		t.Fatalf("unknown manager must yield empty: %q %v", bin, args)
	}
}

// --- patch_install argv per manager ---

func TestTrackBLinuxPatchCmds(t *testing.T) {
	if bin, args := linuxPatchCmd("apt-get", ""); bin != "sh" || !strings.Contains(strings.Join(args, " "), "apt-get upgrade") {
		t.Fatalf("apt patch wrong: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("dnf", ""); bin != "dnf" || !strings.Contains(strings.Join(args, " "), "--security") {
		t.Fatalf("dnf patch must keep --security: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("yum", ""); bin != "yum" || !strings.Contains(strings.Join(args, " "), "--security") {
		t.Fatalf("yum patch must keep --security: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("zypper", ""); bin != "zypper" || !strings.Contains(strings.Join(args, " "), "patch") {
		t.Fatalf("zypper patch must be zypper patch: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("pacman", ""); bin != "pacman" || strings.Join(args, " ") != "-Syu --noconfirm" {
		t.Fatalf("pacman full patch must be -Syu: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("pacman", "nginx"); bin != "pacman" || strings.Join(args, " ") != "-S --noconfirm nginx" {
		t.Fatalf("pacman scoped patch must be -S pkg: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("apk", ""); bin != "apk" || strings.Join(args, " ") != "upgrade" {
		t.Fatalf("apk full patch must be upgrade: %q %v", bin, args)
	}
	if bin, args := linuxPatchCmd("apk", "nginx"); bin != "apk" || strings.Join(args, " ") != "upgrade nginx" {
		t.Fatalf("apk scoped patch must be upgrade pkg: %q %v", bin, args)
	}
}

// --- software_remove argv + purge refusal ---

func TestTrackBLinuxRemoveCmds(t *testing.T) {
	if bin, args, err := linuxRemoveCmd("apt-get", "nginx", false); err != nil || bin != "apt-get" || strings.Join(args, " ") != "remove -y nginx" {
		t.Fatalf("apt remove wrong: %q %v err %v", bin, args, err)
	}
	if bin, args, err := linuxRemoveCmd("apt-get", "nginx", true); err != nil || bin != "apt-get" || strings.Join(args, " ") != "purge -y nginx" {
		t.Fatalf("apt purge wrong: %q %v err %v", bin, args, err)
	}
	if bin, args, err := linuxRemoveCmd("zypper", "nginx", false); err != nil || bin != "zypper" || !strings.Contains(strings.Join(args, " "), "remove") {
		t.Fatalf("zypper remove wrong: %q %v err %v", bin, args, err)
	}
	if bin, args, err := linuxRemoveCmd("pacman", "nginx", false); err != nil || bin != "pacman" || strings.Join(args, " ") != "-R --noconfirm nginx" {
		t.Fatalf("pacman remove must be -R: %q %v err %v", bin, args, err)
	}
	if bin, args, err := linuxRemoveCmd("apk", "nginx", false); err != nil || bin != "apk" || strings.Join(args, " ") != "del nginx" {
		t.Fatalf("apk remove must be del: %q %v err %v", bin, args, err)
	}
}

func TestTrackBPurgeRefusedOnNonApt(t *testing.T) {
	for _, mgr := range []string{"dnf", "yum", "zypper", "pacman", "apk"} {
		if _, _, err := linuxRemoveCmd(mgr, "nginx", true); err == nil {
			t.Fatalf("purge:true on %s must be refused", mgr)
		} else if !strings.Contains(strings.ToLower(err.Error()), "apt-only") {
			t.Fatalf("purge refusal on %s must say apt-only, got %q", mgr, err)
		}
	}
	if _, _, err := linuxRemoveCmd("apt-get", "nginx", true); err != nil {
		t.Fatalf("purge:true on apt must be allowed, got %v", err)
	}
}

// --- TOOL_MISSING text names all six managers ---

func TestTrackBToolMissingText(t *testing.T) {
	out, code := linuxToolMissing("pkg_update")
	if code == 0 {
		t.Fatalf("TOOL_MISSING must be non-zero, got %d", code)
	}
	if !strings.Contains(out, "TOOL_MISSING:") {
		t.Fatalf("must contain TOOL_MISSING marker, got %q", out)
	}
	for _, want := range []string{"apt-get", "dnf", "yum", "zypper", "pacman", "apk"} {
		if !strings.Contains(out, want) {
			t.Fatalf("TOOL_MISSING text must name %s, got %q", want, out)
		}
	}
}

// --- rollback legs ---

func TestTrackBRollbackZypperArgs(t *testing.T) {
	args := rollbackZypperArgs("nginx", "1.2.3")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--oldpackage") || !strings.Contains(joined, "nginx=1.2.3") {
		t.Fatalf("zypper rollback must be install --oldpackage pkg=ver, got %v", args)
	}
	if got := rollbackZypperNoVerArgs("nginx"); !strings.Contains(strings.Join(got, " "), "--oldpackage") {
		t.Fatalf("zypper no-ver rollback must keep --oldpackage, got %v", got)
	}
}

func TestTrackBPacmanRollback(t *testing.T) {
	pat := pacmanCachePattern("nginx", "1.2.3")
	if !strings.Contains(pat, "nginx-1.2.3-") || !strings.Contains(pat, "/var/cache/pacman/pkg") {
		t.Fatalf("pacman cache pattern must point at the archive cache, got %q", pat)
	}
	if args := pacmanRollbackArgs("/var/cache/pacman/pkg/nginx-1.2.3-1-x86_64.pkg.tar.zst"); strings.Join(args, " ") != "-U --noconfirm /var/cache/pacman/pkg/nginx-1.2.3-1-x86_64.pkg.tar.zst" {
		t.Fatalf("pacman rollback must be -U cached path, got %v", args)
	}
	if got := findPacmanCached("definitely-not-a-real-pkg-xyz", "0.0.0"); got != "" {
		t.Fatalf("missing cache must yield empty, got %q", got)
	}
}

func TestTrackBApkRollbackArgs(t *testing.T) {
	if args := apkRollbackArgs("nginx", "1.2.3-r0"); strings.Join(args, " ") != "add nginx=1.2.3-r0" {
		t.Fatalf("apk rollback must be add pkg=ver, got %v", args)
	}
}

// --- offline_pkg_install contract ---

func TestTrackBAllowListOffline(t *testing.T) {
	if !allowList["offline_pkg_install"] {
		t.Fatal("allowList must contain offline_pkg_install")
	}
}

func TestTrackBValidateOfflineParams(t *testing.T) {
	good := map[string]interface{}{
		"pkg": "nginx", "kind": "deb",
		"sha256": strings.Repeat("a", 64),
		"url":    "https://vmr.example.com/api/v1/agent/packages/nginx.deb",
	}
	if _, kind, _, _, _, err := validateOfflinePkgParams(good); err != nil || kind != "deb" {
		t.Fatalf("valid deb contract must pass, got %v kind %q", err, kind)
	}
	good["kind"] = "rpm"
	if _, kind, _, _, _, err := validateOfflinePkgParams(good); err != nil || kind != "rpm" {
		t.Fatalf("valid rpm contract must pass, got %v", err)
	}
	badKind := map[string]interface{}{"pkg": "nginx", "kind": "msi", "sha256": strings.Repeat("a", 64), "url": "https://x/y"}
	if _, _, _, _, _, err := validateOfflinePkgParams(badKind); err == nil {
		t.Fatal("bad kind must be rejected")
	}
	badSha := map[string]interface{}{"pkg": "nginx", "kind": "deb", "sha256": "not-hex", "url": "https://x/y"}
	if _, _, _, _, _, err := validateOfflinePkgParams(badSha); err == nil {
		t.Fatal("malformed sha256 must be rejected")
	}
	badURL := map[string]interface{}{"pkg": "nginx", "kind": "deb", "sha256": strings.Repeat("b", 64), "url": "file:///etc/passwd"}
	if _, _, _, _, _, err := validateOfflinePkgParams(badURL); err == nil {
		t.Fatal("non-http url must be rejected")
	}
	badPkg := map[string]interface{}{"pkg": "x; rm -rf /", "kind": "deb", "sha256": strings.Repeat("b", 64), "url": "https://x/y"}
	if _, _, _, _, _, err := validateOfflinePkgParams(badPkg); err == nil {
		t.Fatal("unsafe pkg must be rejected")
	}
	missing := map[string]interface{}{"pkg": "nginx", "kind": "deb"}
	if _, _, _, _, _, err := validateOfflinePkgParams(missing); err == nil {
		t.Fatal("missing sha256/url must be rejected")
	}
	badVer := map[string]interface{}{"pkg": "nginx", "kind": "deb", "sha256": strings.Repeat("b", 64), "url": "https://x/y", "targetVersion": "1.0;evil"}
	if _, _, _, _, _, err := validateOfflinePkgParams(badVer); err == nil {
		t.Fatal("unsafe targetVersion must be rejected")
	}
}

func TestTrackBOfflineStagedPath(t *testing.T) {
	sha := strings.Repeat("c", 64)
	if p := offlineStagedPath(sha, "deb"); !strings.HasSuffix(p, ".deb") || !strings.Contains(p, sha[:16]) {
		t.Fatalf("deb staged path wrong: %q", p)
	}
	if p := offlineStagedPath(sha, "rpm"); !strings.HasSuffix(p, ".rpm") || !strings.Contains(p, sha[:16]) {
		t.Fatalf("rpm staged path wrong: %q", p)
	}
	if got := offlineShaMismatchMsg("wanthex", "gothex"); !strings.Contains(got, "wanthex") || !strings.Contains(got, "gothex") || !strings.Contains(got, "sha256 mismatch") {
		t.Fatalf("mismatch message must name both digests, got %q", got)
	}
}

func TestTrackBOfflineValidationPaths(t *testing.T) {
	if out, code := handleOfflinePkgInstall(Config{}, nil); code == 0 || !strings.Contains(out, "requires") {
		t.Fatalf("nil params must fail, got %d %q", code, out)
	}
	badSha := map[string]interface{}{"pkg": "nginx", "kind": "deb", "sha256": "zzz", "url": "https://x/y"}
	if out, code := handleOfflinePkgInstall(Config{}, badSha); code == 0 || !strings.Contains(out, "sha256") {
		t.Fatalf("bad sha must fail with sha256, got %d %q", code, out)
	}
}

func TestTrackBOfflineShaMismatchRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fake-package-bytes"))
	}))
	defer srv.Close()
	params := map[string]interface{}{
		"pkg": "nginx", "kind": "deb",
		"sha256": strings.Repeat("d", 64),
		"url":    srv.URL + "/nginx.deb",
	}
	out, code := handleOfflinePkgInstall(Config{ServerURL: srv.URL, DataDir: t.TempDir()}, params)
	if code == 0 {
		t.Fatalf("sha mismatch must fail, got %q", out)
	}
	if !strings.Contains(out, "sha256 mismatch") {
		t.Fatalf("mismatch must be explicit, got %q", out)
	}
}

// --- snapshot rpm capability (additive) ---

func TestTrackBSnapshotRpmHelpers(t *testing.T) {
	if got := rpmSnapshotPath(456); got != "/var/lib/vmr/snapshot-456.rpm" {
		t.Fatalf("rpm path wrong: %q", got)
	}
	if args := rpmQaArgs(); strings.Join(args, " ") != "-qa" {
		t.Fatalf("rpm qa args must be -qa, got %v", args)
	}
	// dpkg fallback kind is unchanged (additive only).
	if got := parseSnapshotKind("ext4", "/dev/sda1", false, true); got != "dpkg-state" {
		t.Fatalf("fallback kind must stay dpkg-state, got %q", got)
	}
}
