package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Pure-Go download + unzip is what pre-1803 Windows hosts (no curl.exe/tar.exe)
// depend on for trivy/osquery — pin it with a real HTTP + zip round-trip.
func TestHttpDownloadAndUnzip(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	fw, err := w.Create("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(fw, "trivy-placeholder")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	zipBytes := buf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing.zip" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Write(zipBytes)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "dl.zip")
	if err := httpDownloadFile(dst, srv.URL+"/dl.zip", 10*time.Second); err != nil {
		t.Fatalf("download: %v", err)
	}
	names, err := unzipFile(dst, dir)
	if err != nil {
		t.Fatalf("unzip: %v", err)
	}
	if len(names) != 1 {
		t.Fatalf("entries: %v", names)
	}
	got, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil || string(got) != "trivy-placeholder" {
		t.Fatalf("content: %q err=%v", got, err)
	}
	if err := httpDownloadFile(filepath.Join(dir, "x.zip"), srv.URL+"/missing.zip", 10*time.Second); err == nil {
		t.Fatal("expected 404 error")
	}
}
