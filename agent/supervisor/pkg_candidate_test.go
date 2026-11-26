package main

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestParseAptCachePolicy(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want aptCachePolicy
		ok   bool
	}{
		{
			name: "installed and candidate with version table",
			in:   "openssl:\r\n  Installed: 3.0.2-0ubuntu1.10\r\n  Candidate: 3.0.2-0ubuntu1.12\r\n  Version table:\r\n *** 3.0.2-0ubuntu1.10 500\r\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\r\n        3.0.2-0ubuntu1.12 500\r\n        500 http://archive.ubuntu.com/ubuntu jammy-security/main amd64 Packages\r\n",
			want: aptCachePolicy{Package: "openssl", Installed: "3.0.2-0ubuntu1.10", Candidate: "3.0.2-0ubuntu1.12"},
			ok:   true,
		},
		{
			name: "not installed is an empty identity",
			in:   "nginx:\n  Installed: (none)\n  Candidate: 1.24.0-2ubuntu7\n  Version table:\n     1.24.0-2ubuntu7 500\n",
			want: aptCachePolicy{Package: "nginx", Installed: "", Candidate: "1.24.0-2ubuntu7"},
			ok:   true,
		},
		{
			name: "no candidate is still a readable policy",
			in:   "retired-pkg:\n  Installed: 1.0\n  Candidate: (none)\n  Version table:\n *** 1.0 100\n",
			want: aptCachePolicy{Package: "retired-pkg", Installed: "1.0", Candidate: ""},
			ok:   true,
		},
		{
			name: "architecture-qualified package",
			in:   "libssl3:amd64:\n  Installed: 3.0.13-0ubuntu3\n  Candidate: 3.0.13-0ubuntu3.4\n",
			want: aptCachePolicy{Package: "libssl3:amd64", Installed: "3.0.13-0ubuntu3", Candidate: "3.0.13-0ubuntu3.4"},
			ok:   true,
		},
		{name: "empty", in: " \n", ok: false},
		{name: "command diagnostic", in: "N: Unable to locate package missing\n", ok: false},
		{name: "missing candidate field", in: "broken:\n  Installed: 1.0\n  Version table:\n *** 1.0 500\n", ok: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseAptCachePolicy(c.in)
			if ok != c.ok || (ok && got != c.want) {
				t.Fatalf("parseAptCachePolicy(%q) = (%#v, %v), want (%#v, %v)", c.in, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestProbeAptCandidate(t *testing.T) {
	previous := aptCachePolicyRunner
	t.Cleanup(func() { aptCachePolicyRunner = previous })

	var gotTimeout time.Duration
	var gotCoerce bool
	var gotDir string
	var gotEnv []string
	var gotName string
	var gotArgs []string
	aptCachePolicyRunner = func(timeout time.Duration, coerce bool, dir string, env []string, name string, args ...string) (string, int) {
		gotTimeout, gotCoerce, gotDir, gotEnv, gotName, gotArgs = timeout, coerce, dir, append([]string(nil), env...), name, append([]string(nil), args...)
		return "openssl:\n  Installed: 3.0.2-0ubuntu1.10\n  Candidate: 3.0.2-0ubuntu1.12\n  Version table:\n *** 3.0.2-0ubuntu1.10 500\n", 0
	}

	got := probeAptCandidate("openssl")
	if got.Status != "ok" || got.Package != "openssl" || got.Installed != "3.0.2-0ubuntu1.10" || got.Candidate != "3.0.2-0ubuntu1.12" || got.Source != "apt-cache-policy" {
		t.Fatalf("probe returned the wrong fact: %#v", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got.ObservedAt); err != nil {
		t.Fatalf("observedAt is not a wire timestamp: %q (%v)", got.ObservedAt, err)
	}
	if gotTimeout != 30*time.Second || gotCoerce || gotDir != "" || gotName != "apt-cache" {
		t.Fatalf("probe boundary = timeout:%v coerce:%v dir:%q name:%q", gotTimeout, gotCoerce, gotDir, gotName)
	}
	if !reflect.DeepEqual(gotEnv, []string{"LC_ALL=C", "LANG=C"}) {
		t.Fatalf("locale env = %#v, want a deterministic C locale", gotEnv)
	}
	if !reflect.DeepEqual(gotArgs, []string{"policy", "--", "openssl"}) {
		t.Fatalf("apt-cache argv = %#v, want argv-only policy probe with option terminator", gotArgs)
	}

	aptCachePolicyRunner = func(time.Duration, bool, string, []string, string, ...string) (string, int) {
		return "E: Unable to fetch some archives", 100
	}
	failed := probeAptCandidate("openssl")
	if failed.Status != "unreachable" || failed.Detail == "" || failed.Candidate != "" {
		t.Fatalf("a failed probe must be an explicit unreachable fact, got %#v", failed)
	}

	aptCachePolicyRunner = func(time.Duration, bool, string, []string, string, ...string) (string, int) {
		return "unexpected localized output", 0
	}
	malformed := probeAptCandidate("openssl")
	if malformed.Status != "unreachable" || malformed.Detail == "" {
		t.Fatalf("an unreadable policy must not become a candidate fact, got %#v", malformed)
	}
}

func TestPkgPreflightPayloadScope(t *testing.T) {
	previous := aptCandidateProbe
	t.Cleanup(func() { aptCandidateProbe = previous })

	calls := 0
	aptCandidateProbe = func(pkg string) aptCandidatePreflight {
		calls++
		return aptCandidatePreflight{
			Source: "apt-cache-policy", Package: pkg, Installed: "1.0", Candidate: "1.1",
			Status: "ok", ObservedAt: "2026-11-25T20:00:00Z",
		}
	}

	payload := pkgPreflightForResult("pkg_update", "openssl")
	if calls != 1 || payload == nil {
		t.Fatalf("pkg_update must carry the probed fact; calls=%d payload=%#v", calls, payload)
	}
	if payload["package"] != "openssl" || payload["candidate"] != "1.1" || payload["installed"] != "1.0" || payload["status"] != "ok" {
		t.Fatalf("payload lost the candidate identity: %#v", payload)
	}

	for _, action := range []string{"software_remove", "pip_update", "npm_update", "patch_install", "precheck"} {
		before := calls
		if got := pkgPreflightForResult(action, "openssl"); got != nil {
			t.Fatalf("%s must not carry an apt pkg_update fact: %#v", action, got)
		}
		if calls != before {
			t.Fatalf("%s invoked the apt probe", action)
		}
	}
	before := calls
	if got := pkgPreflightForResult("pkg_update", "  "); got != nil {
		t.Fatalf("an empty package must not carry a fact: %#v", got)
	}
	if calls != before {
		t.Fatal("an empty package invoked the apt probe")
	}
}

func TestPkgPreflightExecutionPayloadScope(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake apt executables exercise the Linux pkg_update path")
	}
	binDir := t.TempDir()
	writeExecutable := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// The real execute path runs, but both package-manager commands are harmless
	// local fixtures. This proves the consumer attaches the fact; testing only
	// pkgPreflightForResult would stay green if the payload assignment vanished.
	writeExecutable("apt-get", "#!/bin/sh\nexit 0\n")
	writeExecutable("apt-cache", "#!/bin/sh\nprintf 'openssl:\\n  Installed: 1.0\\n  Candidate: 1.0\\n  Version table:\\n *** 1.0 500\\n'\n")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	f := newAG022Fixture(t)
	pkgTask := ag022TaskID("candidate-payload")
	env := CommandEnvelopeV1{
		Version: 1, TaskID: pkgTask, DeviceID: ag022DeviceID, TenantID: "tenant-ag022",
		Action: "pkg_update", DryRun: false, Nonce: "nonce-" + pkgTask,
		IssuedAt:  time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339Nano),
		Artifacts: []CommandArtifactV1{}, Params: map[string]interface{}{"pkg": "openssl", "targetVersion": "2.0"},
	}
	f.deliver(signCommandEnvelopeForTest(t, env, ag022ServerKey(t)))
	f.awaitResults(pkgTask, 1)
	got := f.rec.resultFor(pkgTask)[0]
	preflight, ok := got["pkgPreflight"].(map[string]interface{})
	if !ok {
		t.Fatalf("pkg_update result did not carry pkgPreflight: %#v", got)
	}
	if preflight["package"] != "openssl" || preflight["installed"] != "1.0" || preflight["candidate"] != "1.0" || preflight["status"] != "ok" {
		t.Fatalf("wrong candidate fact on the wire: %#v", preflight)
	}

	controlTask := ag022TaskID("candidate-payload-control")
	f.deliver(f.signedTask(controlTask, "postcheck"))
	f.awaitResults(controlTask, 1)
	control := f.rec.resultFor(controlTask)[0]
	if _, present := control["pkgPreflight"]; present {
		t.Fatalf("a non-pkg_update result carried an apt candidate fact: %#v", control)
	}
}
