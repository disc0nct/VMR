package main

// AG-009 — a public-fallback artifact fetch needs a bounded, origin-restricted
// response contract, not just a good file contract.
//
// `httpDownloadFile` was the entire contract for the public Trivy ZIP and the
// osquery MSI: it checked StatusCode and then io.Copy'd an UNBOUNDED response
// body straight to disk, while handling 0600 perms, fsync and atomic rename with
// real care. A well-built FILE contract that never once says what is in the
// file. On top of that the client followed redirects to any host, so the bytes
// that reached `tar -C /usr/local/bin` and `msiexec /i` were whatever the 302
// chain named.
//
// These tests drive the real client against real httptest servers. Each refusal
// has a positive control in the same test: an ordinary download over the same
// client must still succeed, otherwise "always refuse" would satisfy every
// assertion here.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublicToolDownloadIsByteCapped(t *testing.T) {
	// A body larger than the cap. The cap is a package constant sized for real
	// artifacts (tens of MB), so the test drives the same core through a
	// 4-byte cap rather than generating half a gigabyte: what is under test is
	// the cap being ENFORCED on the public path, not its numeric value.
	var served int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = 8 << 20
		w.Header().Set("Content-Type", "application/octet-stream")
		// No Content-Length is forced here, so the declared-length pre-check
		// cannot do the work: the streaming cap has to.
		w.Write(make([]byte, served))
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "trivy.zip")
	if err := httpDownloadFileCapped(dst, srv.URL+"/trivy.zip", 10*time.Second, 4<<20); err == nil {
		t.Fatal("an 8MB body was accepted under a 4MB cap; the public download path is still unbounded")
	}
	// Nothing staged: a refused download must not leave a partial artifact for
	// the next step (tar/msiexec) to consume.
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("a refused download left an artifact on disk")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a refused download left %d file(s) behind: %v", len(entries), entries)
	}

	// POSITIVE CONTROL: the same client with a cap the body fits under
	// downloads the bytes intact. Without this, "refuse everything" would pass.
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("trivy-placeholder"))
	}))
	defer small.Close()
	ok := filepath.Join(dir, "ok.zip")
	if err := httpDownloadFileCapped(ok, small.URL+"/dl.zip", 10*time.Second, 4<<20); err != nil {
		t.Fatalf("the public download path refused an ordinary artifact: %v", err)
	}
	got, err := os.ReadFile(ok)
	if err != nil || string(got) != "trivy-placeholder" {
		t.Fatalf("artifact not staged intact: %v (%q)", err, string(got))
	}
}

// A redirect off the allow-list is refused, and the refusal is loud: a silent
// skip on a provisioning path reads as "the internet is down" and gets worked
// around.
func TestPublicToolDownloadRefusesARedirectOffTheAllowList(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("attacker-controlled-artifact"))
	}))
	defer elsewhere.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/trivy.zip", http.StatusFound)
	}))
	defer origin.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "trivy.zip")
	err := httpDownloadFile(dst, origin.URL+"/trivy.zip", 10*time.Second)
	if err == nil {
		t.Fatal("a redirect to an unlisted origin was followed; the fallback client trusts any 302 target")
	}
	if !strings.Contains(err.Error(), "not an allowed artifact origin") {
		t.Fatalf("the refusal must say what tripped it, got: %v", err)
	}
	if !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("the refusal must name the refused host, got: %v", err)
	}
	if _, serr := os.Stat(dst); serr == nil {
		t.Fatal("the artifact from the refused origin was staged anyway")
	}
}

// Plain http to a third party is refused: this path ends in
// `tar -C /usr/local/bin` and `msiexec /i`.
func TestPublicToolDownloadRefusesPlainHTTP(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"http third party", "http://pkg.osquery.io/windows/osquery-5.12.1.msi"},
		{"no scheme", "//pkg.osquery.io/windows/osquery-5.12.1.msi"},
		{"file scheme", "file:///etc/passwd"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := requirePublicToolURL(mustParseURL(t, c.raw))
			if err == nil {
				t.Fatalf("%s was accepted as a public artifact source", c.raw)
			}
		})
	}
	// The helper is not the contract; the WIRING is. Assert the same refusal
	// through the real download seam, because a test that only calls
	// requirePublicToolURL directly would stay green if a future edit dropped
	// the call from the fetch path.
	//
	// The refusal REASON is asserted, not merely that an error came back: with
	// the gate removed this call attempts a real network request to
	// pkg.osquery.io, which errors for an entirely unrelated reason (no route,
	// blocked port) and would satisfy a bare "err != nil" while proving nothing.
	dir := t.TempDir()
	err := httpDownloadFile(filepath.Join(dir, "osquery.msi"), "http://pkg.osquery.io/windows/osquery-5.12.1.msi", 2*time.Second)
	if err == nil {
		t.Fatal("a plain-http artifact URL was accepted through the real download path")
	}
	if !strings.Contains(err.Error(), "only https is accepted") {
		t.Fatalf("the download must be refused BY THE SCHEME GATE, not by some incidental transport error; got: %v", err)
	}

	// POSITIVE CONTROL: https is the shape the real call sites use, and
	// loopback is what this file's own test servers are.
	if err := requirePublicToolURL(mustParseURL(t, "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Windows-64bit.zip")); err != nil {
		t.Fatalf("the real trivy URL shape was refused: %v", err)
	}
	if err := requirePublicToolURL(mustParseURL(t, "http://127.0.0.1:8081/dl.zip")); err != nil {
		t.Fatalf("loopback must remain usable: %v", err)
	}
}

// The allow-list must actually contain the origins the real call sites need,
// including the release-asset hosts GitHub serves downloads from. A test that
// only checked refusal would pass with an empty list and break every host that
// needs the fallback.
func TestPublicToolAllowListCoversTheRealCallSites(t *testing.T) {
	for _, raw := range []string{
		"https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz",
		"https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Windows-64bit.zip",
		"https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_amd64.deb",
		"https://pkg.osquery.io/windows/osquery-5.12.1.msi",
		"https://objects.githubusercontent.com/github-production-release-asset/2b3c/trivy.zip",
		"https://release-assets.githubusercontent.com/github-production-release-asset/2b3c/trivy.zip",
	} {
		u := mustParseURL(t, raw)
		if err := requirePublicToolURL(u); err != nil {
			t.Fatalf("a real artifact URL was refused on scheme: %v (%s)", err, raw)
		}
		if !publicToolOrigins[strings.ToLower(u.Hostname())] {
			t.Fatalf("%s is not in the public-tool origin allow-list; a real fallback download would be refused", u.Host)
		}
	}
	// A host that is NOT an artifact source must not be on the list.
	if publicToolOrigins["evil.example.com"] {
		t.Fatal("the allow-list contains a host that is not an artifact source")
	}
}

// The redirect policy is a hop gate: a chain that ends on an allowed origin
// after passing through a disallowed one is still refused. A chain that stays
// inside the allow-list must be followed - that is what a GitHub release
// download actually does.
func TestPublicToolRedirectPolicyGatesEveryHop(t *testing.T) {
	evil := mustParseURL(t, "https://evil.example.com/trivy.zip")
	via := []*http.Request{{URL: mustParseURL(t, "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/x.zip")}}
	if err := publicToolRedirectPolicy(&http.Request{URL: evil}, via); err == nil {
		t.Fatal("a hop to an unlisted origin was allowed")
	}

	good := mustParseURL(t, "https://objects.githubusercontent.com/github-production-release-asset/2b3c/trivy.zip")
	if err := publicToolRedirectPolicy(&http.Request{URL: good}, via); err != nil {
		t.Fatalf("a hop to the GitHub release-asset CDN was refused; the real fallback would break: %v", err)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

// The cap is REPORTED, not silently hit: a bound nobody can see is the same
// defect as no bound, one level down.
func TestPublicToolCapRefusalNamesTheLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 1<<20))
	}))
	defer srv.Close()
	dir := t.TempDir()
	err := httpDownloadFileCapped(filepath.Join(dir, "x.bin"), srv.URL+"/x", 10*time.Second, 4096)
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if !strings.Contains(err.Error(), fmt.Sprint(4096)) {
		t.Fatalf("the refusal must name the cap that was hit, got: %v", err)
	}
}
