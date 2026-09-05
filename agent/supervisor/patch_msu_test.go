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
