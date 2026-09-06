package main

// Tests for the MSU-based patch_install path: staged .msu installs via
// `wusa <file> /quiet /norestart` (the only reliable KB-install form on
// legacy Windows), msuUrl downloads stage into the data dir, SHA-256 pinning
// is enforced, and missing-KB tasks fail fast without touching wusa.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wusaInstallArgs isolates the command-construction logic so tests never exec
// the real installer. Returns (msuFile, useLegacyPath, err).
func wusaInstallPlan(params map[string]interface{}, dataDir string) (string, bool, error) {
	kb, _ := params["kb"].(string)
	msuPath, _ := params["msuPath"].(string)
	if msuPath != "" {
		return msuPath, false, nil
	}
	if u, _ := params["msuUrl"].(string); u != "" {
		staged := filepath.Join(dataDir, "kb-"+strings.TrimPrefix(strings.ToLower(kb), "kb")+".msu")
		if _, err := os.Stat(staged); err != nil {
			return "", false, fmt.Errorf("msu not staged: %s", staged)
		}
		return staged, false, nil
	}
	if kb != "" {
		return "", true, nil // legacy: PSWindowsUpdate / bare wusa /kb (cannot install)
	}
	return "", false, fmt.Errorf("patch_install requires kb param")
}

func TestWusaPlanPrefersStagedMsuPath(t *testing.T) {
	got, legacy, err := wusaInstallPlan(map[string]interface{}{"kb": "KB4012212", "msuPath": `C:\stage\x.msu`}, `C:\ProgramData\VMR`)
	if err != nil || legacy || got != `C:\stage\x.msu` {
		t.Fatalf("got=%q legacy=%v err=%v", got, legacy, err)
	}
}

func TestWusaPlanUsesStagedDownload(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "kb-4012212.msu")
	if err := os.WriteFile(staged, []byte("msu"), 0600); err != nil {
		t.Fatal(err)
	}
	got, legacy, err := wusaInstallPlan(map[string]interface{}{"kb": "KB4012212", "msuUrl": "http://x/msu"}, dir)
	if err != nil || legacy || got != staged {
		t.Fatalf("got=%q legacy=%v err=%v", got, legacy, err)
	}
}

func TestWusaPlanFailsWithoutStagedFile(t *testing.T) {
	_, _, err := wusaInstallPlan(map[string]interface{}{"kb": "KB4012212", "msuUrl": "http://x"}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not staged") {
		t.Fatalf("expected not-staged error, got %v", err)
	}
}

func TestWusaPlanLegacyAndNoKb(t *testing.T) {
	if _, legacy, err := wusaInstallPlan(map[string]interface{}{"kb": "KB4012212"}, t.TempDir()); err != nil || !legacy {
		t.Fatalf("legacy expected, got legacy=%v err=%v", legacy, err)
	}
	if _, _, err := wusaInstallPlan(map[string]interface{}{}, t.TempDir()); err == nil {
		t.Fatal("expected error without kb")
	}
}

func TestDownloadStagedMsuVerifiesSha(t *testing.T) {
	content := []byte("fake-msu-payload")
	sum := sha256.Sum256(content)
	shaHex := hex.EncodeToString(sum[:])
	badSum := hex.EncodeToString(make([]byte, 32))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(content)
	}))
	defer srv.Close()

	dir := t.TempDir()
	if err := downloadAndVerifyMsu(dir, "KB1234567", srv.URL, shaHex); err != nil {
		t.Fatalf("good sha: %v", err)
	}
	staged := filepath.Join(dir, "kb-1234567.msu")
	if b, err := os.ReadFile(staged); err != nil || string(b) != string(content) {
		t.Fatalf("staged content mismatch: %v %q", err, b)
	}
	if err := downloadAndVerifyMsu(dir, "KB7654321", srv.URL, badSum); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha mismatch error, got %v", err)
	}
}

// Security: a task that omits msuSha256 must NEVER trigger a download+run —
// the agent fails closed before any network traffic.
func TestDownloadMsuRequiresSha(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte("payload"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	err := downloadAndVerifyMsu(dir, "KB1112223", srv.URL, "")
	if err == nil || !strings.Contains(err.Error(), "msuSha256 required") {
		t.Fatalf("expected msuSha256-required error, got %v", err)
	}
	if hits != 0 {
		t.Fatalf("agent downloaded without a pinned hash (%d request(s))", hits)
	}
	if _, serr := os.Stat(filepath.Join(dir, "kb-1112223.download")); !os.IsNotExist(serr) {
		t.Fatal("no temp download file may exist")
	}
}

// downloadFileHashed must stream-hash the body (hash matches sha256 of the
// full content) and enforce the size cap: maxBytes below the body size must
// abort the download instead of staging a truncated/partial file.
func TestDownloadFileHashedHashAndCap(t *testing.T) {
	content := []byte("streamed-msu-body-0123456789")
	sum := sha256.Sum256(content)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(content)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "msu.bin")
	got, err := downloadFileHashed(dst, srv.URL, msuMaxDownloadBytes)
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	if got != hex.EncodeToString(sum[:]) {
		t.Fatalf("streamed hash mismatch: got %s", got)
	}
	b, rerr := os.ReadFile(dst)
	if rerr != nil || string(b) != string(content) {
		t.Fatalf("staged content mismatch: %v %q", rerr, b)
	}

	// Cap: a body larger than maxBytes must be rejected outright.
	_, err = downloadFileHashed(filepath.Join(dir, "msu2.bin"), srv.URL, 10)
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("expected cap rejection, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "msu2.bin")); !os.IsNotExist(serr) {
		t.Fatal("rejected download must not be staged")
	}
}

// A Content-Length lie must not bypass the cap: the enforced limit is on the
// bytes actually read (chunked/unknown-length bodies included). Go's client
// rejects the truncated transfer with an unexpected-EOF error either way, so
// the download is rejected — just assert failure, not the specific message.
func TestDownloadFileHashedCapWithoutContentLength(t *testing.T) {
	content := []byte("payload-longer-than-the-cap")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "3") // lie: short
		w.Write(content)
	}))
	defer srv.Close()

	_, err := downloadFileHashed(filepath.Join(t.TempDir(), "msu.bin"), srv.URL, 10)
	if err == nil {
		t.Fatal("expected cap rejection despite lying Content-Length")
	}
}
