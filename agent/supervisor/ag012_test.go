package main

// AG-012 — a transport byte cap is not an expansion cap.
//
// Every archive this agent expands is fetched under a cap
// (downloadFileHashed*), and a 64MB nupkg is an ordinary payload. But the same
// nupkg can expand to hundreds of gigabytes, and all three extractors wrote an
// UNBOUNDED io.Copy straight into a live tool tree: the mirrored Trivy DB cache
// (extractTarGz), a posture tool tree (extractTarGz) and the public Trivy ZIP /
// mirrored chocolatey nupkg (unzipFile / the managers.go loop). A validly
// hashed but hostile archive therefore filled the boot volume on a host that
// had nothing to spare.
//
// These tests build REAL archives with REAL expansion ratios and run the REAL
// extractors against them. Nothing here is a source-text assertion.
//
// The negative claims ("this archive is refused") each carry a positive control
// in the same test: the identical extractor, on the identical code path, must
// still extract an ordinary archive - otherwise "always fail" would satisfy
// every assertion below and the suite would be green with the feature absent.

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writeTarGz builds a real .tar.gz whose entries total expandedBytes, using
// highly compressible content so the ARCHIVE stays small. That gap is the whole
// point: a transport cap sized on the compressed body cannot see it.
func writeTarGz(t *testing.T, path string, entries map[string]int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	// A 1MB zero block written repeatedly: 100:1+ expansion, cheap to generate.
	block := make([]byte, 1<<20)
	for name, expanded := range entries {
		// ONE header per name, written in 1MB blocks: a real archive's entry is
		// a single member, and a fixture that quietly emitted eight 1MB members
		// would test a different shape than the one the per-file bound exists for.
		size := int64(expanded)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: size, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		for remaining := size; remaining > 0; {
			chunk := int64(len(block))
			if remaining < chunk {
				chunk = remaining
			}
			if _, err := tw.Write(block[:chunk]); err != nil {
				t.Fatal(err)
			}
			remaining -= chunk
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

func dirSize(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	_ = filepath.Walk(root, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && fi != nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	return total
}

// A tar entry that expands past the total budget is refused, and the work stops
// AT the bound rather than after it.
func TestExtractTarGzRefusesAnOverBudgetArchive(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "bomb.tar.gz")
	const bomb = 64 << 20 // 64MB expanded from a few hundred KB
	writeTarGz(t, archive, map[string]int{"db/trivy.db": bomb})

	dest := filepath.Join(dir, "cache")
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	err := extractTarGzBounded(archive, dest, archiveBudget{MaxFileBytes: 1 << 20, MaxTotalBytes: 4 << 20, MaxFiles: 100})
	if err == nil {
		t.Fatal("a 64MB expansion under a 4MB budget was accepted; the extractor is unbounded")
	}
	// The bound must be REPORTED with what tripped it, not just fail: a
	// rejection that does not name the limit is indistinguishable from a corrupt
	// download to whoever reads the agent log.
	if !strings.Contains(err.Error(), "4") || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("the refusal must name the limit it hit, got: %v", err)
	}
	// Bounded WORK: extraction stopped near the bound instead of writing the
	// whole 64MB. A post-hoc check would have written 64MB first.
	if got := dirSize(t, dest); got > 8<<20 {
		t.Fatalf("expansion wrote %d bytes, well past the 4MB budget - the cap is not being enforced while streaming", got)
	}
	// And no truncated entry is left looking like a complete one: extractTarGz
	// writes into the LIVE Trivy DB cache, where a partial blob reads as a
	// corrupt scanner rather than as a refusal.
	if _, err := os.Stat(filepath.Join(dest, "db", "trivy.db")); err == nil {
		t.Fatal("a refused entry was left on disk; a truncated DB blob is the failure this row describes")
	}
}

// POSITIVE CONTROL for the test above: the same extractor on the same code path
// expands an ordinary archive, byte for byte.
func TestExtractTarGzStillExpandsAnOrdinaryArchive(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "tools.tar.gz")
	const expanded = 3 << 20
	writeTarGz(t, archive, map[string]int{"lynis-3.1.7/lynis": expanded / 3, "lynis-3.1.7/db.txt": 1024})

	dest := filepath.Join(dir, "tools")
	if err := extractTarGz(archive, dest); err != nil {
		t.Fatalf("the production extractor refused an ordinary archive: %v", err)
	}
	got, err := os.Stat(filepath.Join(dest, "lynis-3.1.7", "lynis"))
	if err != nil {
		t.Fatalf("extracted file missing: %v", err)
	}
	if got.Size() != expanded/3 {
		t.Fatalf("extracted %d bytes, want %d - the budget must not truncate a legitimate archive", got.Size(), expanded/3)
	}
	if total := dirSize(t, dest); total != expanded/3+1024 {
		t.Fatalf("tree holds %d bytes, want %d", total, expanded/3+1024)
	}
}

// The per-FILE bound is separate from the total: one enormous entry must be
// refused even when the total budget has room.
func TestExtractTarGzRefusesOneOversizedEntry(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "one-big.tar.gz")
	writeTarGz(t, archive, map[string]int{"trivy": 8 << 20})
	dest := filepath.Join(dir, "bin")
	err := extractTarGzBounded(archive, dest, archiveBudget{MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 30, MaxFiles: 10})
	if err == nil {
		t.Fatal("a single 8MB entry under a 1MB per-file limit was accepted")
	}
	if !strings.Contains(err.Error(), "one entry") {
		t.Fatalf("the refusal must say WHICH bound tripped, got: %v", err)
	}
}

// The entry-COUNT bound is separate again: thousands of tiny entries are an
// inode bomb that no byte budget sees.
func TestExtractTarGzRefusesTooManyEntries(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "many.tar.gz")
	entries := map[string]int{}
	for i := 0; i < 40; i++ {
		entries[string(rune('a'+i%26))+strings.Repeat("x", i)+".txt"] = 16
	}
	writeTarGz(t, archive, entries)
	dest := filepath.Join(dir, "many")
	err := extractTarGzBounded(archive, dest, archiveBudget{MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 30, MaxFiles: 5})
	if err == nil {
		t.Fatal("a 40-entry archive under a 5-entry limit was accepted")
	}
	if !strings.Contains(err.Error(), "entry") || !strings.Contains(err.Error(), "5") {
		t.Fatalf("the refusal must name the entry limit, got: %v", err)
	}
}

// The same bound on the zip path, driven through a real zip file.
func writeZip(t *testing.T, path string, name string, expanded int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1<<20)
	for remaining := expanded; remaining > 0; {
		chunk := len(block)
		if remaining < chunk {
			chunk = remaining
		}
		if _, err := w.Write(block[:chunk]); err != nil {
			t.Fatal(err)
		}
		remaining -= chunk
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnzipFileRefusesAnOverBudgetArchive(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "trivy.zip")
	writeZip(t, archive, "trivy.exe", 32<<20)
	dest := filepath.Join(dir, "out")
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	names, err := unzipFileBounded(archive, dest, archiveBudget{MaxFileBytes: 1 << 20, MaxTotalBytes: 4 << 20, MaxFiles: 10})
	if err == nil {
		t.Fatalf("a 32MB expansion under a 4MB budget was accepted and returned %d names", len(names))
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Fatalf("the refusal must be explicit, got: %v", err)
	}
	if got := dirSize(t, dest); got > 8<<20 {
		t.Fatalf("expansion wrote %d bytes, past the budget", got)
	}
	if _, err := os.Stat(filepath.Join(dest, "trivy.exe")); err == nil {
		t.Fatal("a refused zip entry was left on disk looking complete")
	}

	// POSITIVE CONTROL, same extractor: an ordinary archive still extracts.
	small := filepath.Join(dir, "small.zip")
	writeZip(t, small, "trivy.exe", 1024)
	names, err = unzipFile(small, dest)
	if err != nil {
		t.Fatalf("the production extractor refused an ordinary zip: %v", err)
	}
	if len(names) != 1 {
		t.Fatalf("expected 1 extracted entry, got %v", names)
	}
	if fi, err := os.Stat(names[0]); err != nil || fi.Size() != 1024 {
		t.Fatalf("ordinary entry not extracted intact: %v", err)
	}
}

// The zip path has a cheap early reject on the DECLARED per-entry size, so a
// test that only exceeds the per-file cap proves nothing about the streaming
// cap - the declared check fires first and the test passes even with the
// streaming accounting removed. (That is exactly what the first version of this
// test did: it stayed green with the cap deleted. Reverted once, fixed here.)
//
// What only the CUMULATIVE streaming cap can catch is many entries that are each
// individually fine. Every entry below is exactly at the per-file limit, so no
// single entry is refusable; the archive is over budget only in aggregate.
func TestUnzipFileEnforcesTheTotalBudgetAcrossEntries(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "many.zip")
	writeZipEntries(t, archive, 12, 1<<20)
	dest := filepath.Join(dir, "out")
	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	// Each 1MB entry sits exactly ON the per-file cap (allowed - a body of
	// exactly maxBytes is legal), 12 of them are 12MB against a 4MB archive
	// budget.
	if _, err := unzipFileBounded(archive, dest, archiveBudget{MaxFileBytes: 1 << 20, MaxTotalBytes: 4 << 20, MaxFiles: 1000}); err == nil {
		t.Fatal("a 12MB aggregate expansion under a 4MB archive budget was accepted; the zip path's streaming cap is not enforced")
	}
}

// writeZipEntries builds a real zip holding count entries of expanded bytes
// each.
func writeZipEntries(t *testing.T, path string, count, expanded int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	block := make([]byte, 1<<20)
	for i := 0; i < count; i++ {
		w, err := zw.Create(strings.Repeat("p", i%5) + itoa(i) + ".bin")
		if err != nil {
			t.Fatal(err)
		}
		for remaining := expanded; remaining > 0; {
			chunk := len(block)
			if remaining < chunk {
				chunk = remaining
			}
			if _, err := w.Write(block[:chunk]); err != nil {
				t.Fatal(err)
			}
			remaining -= chunk
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
