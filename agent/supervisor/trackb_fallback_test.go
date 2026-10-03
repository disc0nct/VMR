package main

// Track B: native manager execution (zypper/pacman/apk) + offline_pkg_install.
// All tests are pure (no exec of real managers, no network except loopback
// httptest for the sha-mismatch path which returns before any install exec)
// so they run anywhere with `go test`. Go 1.20-compatible.

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	dir := filepath.Join(t.TempDir(), "vmr-priv-fixed")
	debPath, err := offlineStagedPath(dir, sha, "deb")
	if err != nil {
		t.Fatalf("offlineStagedPath(deb): %v", err)
	}
	if !strings.HasSuffix(debPath, ".deb") || !strings.Contains(debPath, sha[:16]) {
		t.Fatalf("deb staged path wrong: %q", debPath)
	}
	if filepath.Dir(debPath) != dir {
		t.Fatalf("deb staged outside the private dir: %q", debPath)
	}
	rpmPath, err := offlineStagedPath(dir, sha, "rpm")
	if err != nil {
		t.Fatalf("offlineStagedPath(rpm): %v", err)
	}
	if !strings.HasSuffix(rpmPath, ".rpm") || !strings.Contains(rpmPath, sha[:16]) {
		t.Fatalf("rpm staged path wrong: %q", rpmPath)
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

// --- AG-026: Red Hat scanner provisioning is two direct-argv steps ---
//
// The Red Hat fallback used to build ONE command string joining the repository
// step and the install step with `&&`, and hand it to a helper that calls
// exec.Command directly (it splits on whitespace and never starts a shell). So
// `&&` reached dnf as a literal ARGUMENT: the two steps collapsed into one
// invocation that dnf rejects, the scanner was never installed, and
// `trivyFound` was set from that exit code alone with nothing checking that a
// scanner existed.
//
// These tests drive the real argv construction through the recording seam: no
// package manager is started and nothing about the host is probed, so they run
// anywhere. The stronger form - the argv a real process receives - is in
// tools_download_test.go.

type execCall struct {
	Name string
	Args []string
}

// recordingRedHatRun returns a seam Run that appends (name, args) to calls and
// answers err. The args copy matters: a production step that reused its slice
// across two appends would otherwise be invisible here.
func recordingRedHatRun(calls *[]execCall, err error) func(string, ...string) error {
	return func(name string, args ...string) error {
		*calls = append(*calls, execCall{Name: name, Args: append([]string(nil), args...)})
		return err
	}
}

func redHatEnv(mgr string, run func(string, ...string) error, binary string) redHatProvisionEnv {
	return redHatProvisionEnv{
		Manager: mgr,
		Run:     run,
		Verify:  func() (string, bool) { return binary, binary != "" },
	}
}

func TestRedHatProvisioningDoesNotPassShellOperatorsAsArgv(t *testing.T) {
	// Both managers, because the two are chosen independently and the old
	// expression interpolated the chosen one twice.
	for _, mgr := range []string{"dnf", "yum"} {
		calls := make([]execCall, 0, 2)
		res, err := provisionTrivyRedHatWithExec(redHatEnv(mgr, recordingRedHatRun(&calls, nil), "/usr/bin/trivy"))
		if err != nil {
			t.Fatalf("%s: provisioning failed: %v", mgr, err)
		}
		if len(calls) != 2 {
			t.Fatalf("%s: calls=%d want 2 (repository then install): %#v", mgr, len(calls), calls)
		}
		for _, c := range calls {
			if c.Name != mgr {
				t.Fatalf("%s: step ran %q, not the detected manager", mgr, c.Name)
			}
			for _, a := range c.Args {
				if a == "&&" || a == "||" || a == ";" || a == "|" || a == "&" {
					t.Fatalf("%s: literal shell operator %q reached argv: %#v", mgr, a, c.Args)
				}
			}
			for _, a := range c.Args {
				if err := redHatArgvToken(a); err != nil {
					t.Fatalf("%s: %q in argv would not survive a command string: %v", mgr, a, err)
				}
			}
		}
		// The two steps are DIFFERENT operations, not one command twice: the
		// first configures the repository, the second installs the package.
		if got := strings.Join(calls[0].Args, " "); got != "config-manager --add-repo "+trivyRepoURL {
			t.Fatalf("%s: first step must configure the repository, got %q", mgr, got)
		}
		if got := strings.Join(calls[1].Args, " "); got != "install -y trivy" {
			t.Fatalf("%s: second step must install the package, got %q", mgr, got)
		}
		if !res.Healthy || res.Binary != "/usr/bin/trivy" {
			t.Fatalf("%s: a verified scanner must be reported healthy, got %#v", mgr, res)
		}
	}
}

func TestRepositoryFailureDoesNotInstallPackage(t *testing.T) {
	calls := make([]execCall, 0, 2)
	verifyCalls := 0
	repoDown := errors.New("repository unavailable")
	res, err := provisionTrivyRedHatWithExec(redHatProvisionEnv{
		Manager: "dnf",
		Run:     recordingRedHatRun(&calls, repoDown),
		// The repository step failed, so the artifact question is never asked.
		Verify: func() (string, bool) { verifyCalls++; return "/usr/bin/trivy", true },
	})
	if err == nil {
		t.Fatal("repository failure reported success")
	}
	if len(calls) != 1 || calls[0].Name != "dnf" {
		t.Fatalf("a failed repository step must not reach the install: %#v", calls)
	}
	if verifyCalls != 0 {
		t.Fatalf("the scanner was resolved after a failed install attempt (%d times)", verifyCalls)
	}
	if res.Healthy {
		t.Fatalf("a failed repository step reported a healthy scanner: %#v", res)
	}
	// Typed, and naming the stage: "the provisioning failed" cannot tell a
	// retryable repository outage from a host that will never provision.
	var pe *RedHatProvisioningError
	if !errors.As(err, &pe) {
		t.Fatalf("error is not typed: %T %v", err, err)
	}
	if pe.Stage != RedHatStageRepository {
		t.Fatalf("stage=%q want %q", pe.Stage, RedHatStageRepository)
	}
	if pe.Manager != "dnf" {
		t.Fatalf("manager=%q want dnf", pe.Manager)
	}
	// The cause survives, so a caller can branch on WHY without parsing prose.
	if pe.Unwrap() != repoDown || !errors.Is(err, repoDown) {
		t.Fatalf("the typed error must carry the cause: unwrap=%v", pe.Unwrap())
	}
	// Positive control in the same test: the SAME seam with a working
	// repository step DOES reach the install. Without this, "only one call"
	// would also be satisfied by a provisioner that never installs anything.
	ok := make([]execCall, 0, 2)
	if _, oerr := provisionTrivyRedHatWithExec(redHatEnv("dnf", recordingRedHatRun(&ok, nil), "/usr/bin/trivy")); oerr != nil {
		t.Fatalf("positive control failed: %v", oerr)
	}
	if len(ok) != 2 {
		t.Fatalf("positive control made %d calls, want 2", len(ok))
	}
}

func TestRedHatProvisioningHealthRequiresTheArtifact(t *testing.T) {
	// Both argv steps report success and there is still no scanner. The old
	// exit-code claim said "trivy installed" here.
	calls := make([]execCall, 0, 2)
	res, err := provisionTrivyRedHatWithExec(redHatEnv("dnf", recordingRedHatRun(&calls, nil), ""))
	if err == nil {
		t.Fatal("two successful steps reported a healthy scanner with no artifact")
	}
	if len(calls) != 2 {
		t.Fatalf("both steps ran, so this is a health verdict and not an ordering bug: %#v", calls)
	}
	var pe *RedHatProvisioningError
	if !errors.As(err, &pe) || pe.Stage != RedHatStageVerify {
		t.Fatalf("want a typed verify-stage failure, got %T %v", err, err)
	}
	if res.Healthy {
		t.Fatalf("no artifact but Healthy=true: %#v", res)
	}
	// The same two steps with the artifact present are healthy - otherwise the
	// assertion above would also be satisfied by a provisioner that can never
	// report health.
	res2, err2 := provisionTrivyRedHatWithExec(redHatEnv("dnf", recordingRedHatRun(&calls, nil), "/usr/bin/trivy"))
	if err2 != nil || !res2.Healthy {
		t.Fatalf("a verified scanner must be healthy: err=%v res=%#v", err2, res2)
	}
}

func TestRedHatProvisioningStopsOnInstallFailure(t *testing.T) {
	calls := make([]execCall, 0, 2)
	var err error
	_, err = provisionTrivyRedHatWithExec(redHatProvisionEnv{
		Manager: "yum",
		Run: func(name string, args ...string) error {
			calls = append(calls, execCall{Name: name, Args: append([]string(nil), args...)})
			if strings.Contains(strings.Join(args, " "), "install") {
				return errors.New("no match for argument: trivy")
			}
			return nil
		},
		Verify: func() (string, bool) { return "", false },
	})
	var pe *RedHatProvisioningError
	if !errors.As(err, &pe) || pe.Stage != RedHatStageInstall {
		t.Fatalf("want a typed install-stage failure, got %T %v", err, err)
	}
	if len(calls) != 2 {
		t.Fatalf("want repository then install, got %#v", calls)
	}
}

func TestRedHatManagerSelection(t *testing.T) {
	if got := redHatManager(true, true); got != "dnf" {
		t.Fatalf("dnf must win over yum, got %q", got)
	}
	if got := redHatManager(false, true); got != "yum" {
		t.Fatalf("yum must be the fallback, got %q", got)
	}
	if got := redHatManager(false, false); got != "" {
		t.Fatalf("neither manager must yield no manager, got %q", got)
	}
	// No manager means no provisioning at all, and a typed manager-stage
	// failure rather than a run of "" with argv.
	calls := make([]execCall, 0, 2)
	_, err := provisionTrivyRedHatWithExec(redHatEnv("", recordingRedHatRun(&calls, nil), ""))
	var pe *RedHatProvisioningError
	if !errors.As(err, &pe) || pe.Stage != RedHatStageManager {
		t.Fatalf("want a typed manager-stage failure, got %T %v", err, err)
	}
	if len(calls) != 0 {
		t.Fatalf("nothing may run without a manager: %#v", calls)
	}
}

func TestRedHatArgvBoundaryRefusesCommandStringSyntax(t *testing.T) {
	// Positive control first: the real steps pass, so the refusals below are
	// the guard biting and not a guard that refuses everything.
	if err := validateRedHatArgv("dnf", []string{"config-manager", "--add-repo", trivyRepoURL}); err != nil {
		t.Fatalf("the real repository step must be accepted: %v", err)
	}
	if err := validateRedHatArgv("dnf", []string{"install", "-y", "trivy"}); err != nil {
		t.Fatalf("the real install step must be accepted: %v", err)
	}
	// Every token a command STRING could have smuggled in: the operator that
	// caused this, its neighbours, and the quoting/redirection family.
	for _, bad := range []string{"&&", "||", ";", "|", "&", ">", ">>", "<", "2>&1", "$(id)", "`id`", "a b", "a\nb", "a\rb", "\x00", "'", "\"", "*", "?"} {
		if err := validateRedHatArgv("dnf", []string{"config-manager", bad}); err == nil {
			t.Fatalf("argv token %q was accepted", bad)
		}
	}
	if err := validateRedHatArgv("dnf && rm -rf /", []string{"install"}); err == nil {
		t.Fatal("an executable carrying a shell operator was accepted")
	}
	if err := validateRedHatArgv("dnf", nil); err == nil {
		t.Fatal("an argv with no arguments was accepted")
	}
	// The repository URL is validated where it becomes a repo file dnf will
	// trust afterwards, not only where it becomes an argv element.
	if _, _, err := redHatRepoStep("dnf", "http://insecure.example/trivy.repo"); err == nil {
		t.Fatal("a plaintext repository URL was accepted")
	}
	if _, _, err := redHatRepoStep("apt-get", trivyRepoURL); err == nil {
		t.Fatal("a non-Red-Hat manager was accepted")
	}
}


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
