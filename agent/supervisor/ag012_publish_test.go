package main

// AG-012, second half: "archive publication is not a bounded staging
// transaction".
//
// Wave 1 bounded the EXPANSION (archiveBudget, enforced while streaming). That
// closed "one archive can fill the disk". It did not close the second claim: the
// two Trivy-DB call sites still called `extractTarGz(seed, trivyCacheDir())`,
// writing a hash-verified archive DIRECTLY into the LIVE scanner cache.
//
// A budget bounds how much an archive may write. It cannot make the write
// ATOMIC, and every one of these remained reachable with a perfectly VALID
// archive - no hostile input required, only a crash or a full disk:
//
//   - the process dies between entry 3 and entry 4, and the cache holds a mix
//     of the old DB and the new one;
//   - the budget refuses entry N and entries 1..N-1 are already in the live
//     cache, producing exactly the same mixed state;
//   - a concurrent scan starts while the extraction is half done.
//
// Trivy reads a mixed DB as a CORRUPT database and reports, so a host that had a
// working scanner loses vulnerability coverage - the row's "Trivy DB corruption
// can make later scans fail or misreport coverage".
//
// So the test drives the REAL publisher and measures the LIVE TREE, because the
// claim is about the state of that tree at the moment the call returns.

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeSmallTarGz builds a real .tar.gz from a name->content map.
func writeSmallTarGz(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

// The POSITIVE CONTROL, and it is the control for every negative claim in this
// file: publication SUCCEEDS and the new tree is live. Without it, "the old tree
// survived" is satisfied by a publisher that never publishes anything.
func TestAG012PublishTarGzPublishesTheNewTree(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "cache")
	if err := os.MkdirAll(filepath.Join(live, "db"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "db", "old.trivy"), []byte("OLD-DB"), 0644); err != nil {
		t.Fatal(err)
	}
	arch := filepath.Join(root, "db.tar.gz")
	writeSmallTarGz(t, arch, map[string]string{
		"db/trivy.db":      "NEW-DB-CONTENT",
		"db/metadata.json": `{"NextUpdate":"2026-10-01"}`,
	})

	if err := publishTarGz(arch, live, defaultArchiveBudget); err != nil {
		t.Fatalf("publishTarGz refused a valid archive: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(live, "db", "trivy.db"))
	if err != nil {
		t.Fatalf("the new tree is not live: %v", err)
	}
	if string(got) != "NEW-DB-CONTENT" {
		t.Fatalf("live db content = %q, want the published content", got)
	}
	// The superseded copy must be gone - an accumulation of old DB trees is the
	// same class of defect as a silently reached bound.
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if strings.Contains(e.Name(), "superseded") || strings.Contains(e.Name(), "staging") {
			t.Fatalf("publication left %s behind in %s - every refresh would accumulate "+
				"another full-size copy of the database", e.Name(), root)
		}
	}
}

// THE DEFECT: a bounded expansion that fails part-way must leave the LIVE tree
// exactly as it was. The pre-fix shape wrote entries into the live cache as it
// went, so a refusal on the second entry left the first one in place - a mixed
// tree that trivy reads as corrupt.
func TestAG012AFailedExpansionLeavesTheLiveCacheUntouched(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "cache")
	if err := os.MkdirAll(filepath.Join(live, "db"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "db", "trivy.db"), []byte("OLD-DB"), 0644); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(live, "db", "trivy.db"))
	if err != nil {
		t.Fatal(err)
	}

	// An archive whose FIRST entry is fine and whose SECOND exceeds the budget:
	// exactly the shape that used to leave a half-written cache.
	arch := filepath.Join(root, "db.tar.gz")
	writeSmallTarGz(t, arch, map[string]string{
		"db/trivy.db":      "NEW-AND-THIS-ONE-FITS",
		"db/oversized.db":  strings.Repeat("A", 4096),
		"db/metadata.json": `{}`,
	})
	tight := archiveBudget{MaxFileBytes: 1024, MaxTotalBytes: 1 << 20, MaxFiles: 100}

	err = publishTarGz(arch, live, tight)
	if err == nil {
		t.Fatalf("the publisher accepted an archive over a 1KB per-entry budget - the " +
			"bound that wave 1 added is not being enforced by this path")
	}
	// The message must REPORT hitting the bound, with the limit and the amount.
	// A limit that is silently reached is the same defect one level down.
	if !strings.Contains(err.Error(), "1024") {
		t.Fatalf("the refusal does not name the limit it enforced: %v", err)
	}

	after, readErr := os.ReadFile(filepath.Join(live, "db", "trivy.db"))
	if readErr != nil {
		t.Fatalf("the live cache was DAMAGED by a failed publication: %v", readErr)
	}
	if string(after) != string(before) {
		t.Fatalf("the live cache changed during a FAILED publication: was %q, now %q.\n"+
			"This is AG-012: the pre-fix code wrote entries into the live cache as it "+
			"streamed, so a refusal on a later entry left the earlier ones behind and "+
			"trivy reads the result as a corrupt database.", before, after)
	}
	// And no entry from the rejected archive may have landed in the live tree.
	if _, err := os.Stat(filepath.Join(live, "db", "metadata.json")); err == nil {
		t.Fatalf("an entry from the REJECTED archive is present in the live cache")
	}
	// The staging tree must not survive: it is a full-size copy of the database.
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if strings.Contains(e.Name(), "staging") || strings.Contains(e.Name(), "superseded") {
			t.Fatalf("a failed publication left %s behind", e.Name())
		}
	}
}

// An archive that expands to NOTHING must not be published. Publishing it would
// replace a working cache with an empty directory, which is strictly worse than
// keeping the old DB - and an empty expansion is a shape a truncated or hostile
// mirror can produce while still hashing correctly.
func TestAG012AnEmptyArchiveIsNotPublishedOverAWorkingCache(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "cache")
	if err := os.MkdirAll(filepath.Join(live, "db"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "db", "trivy.db"), []byte("OLD-DB"), 0644); err != nil {
		t.Fatal(err)
	}

	arch := filepath.Join(root, "empty.tar.gz")
	writeSmallTarGz(t, arch, map[string]string{"placeholder": "x"})
	// A placeholder-only archive is not empty, so build the real empty case.
	writeEmptyTarGz(t, arch)

	if err := publishTarGz(arch, live, defaultArchiveBudget); err == nil {
		t.Fatalf("an archive that expanded to nothing was PUBLISHED over a working " +
			"scanner cache - a host with an empty DB reports zero vulnerabilities, " +
			"which is indistinguishable from a clean host")
	}
	if _, err := os.Stat(filepath.Join(live, "db", "trivy.db")); err != nil {
		t.Fatalf("the live cache lost its database to an empty archive: %v", err)
	}
}

// writeEmptyTarGz writes a valid gzip stream containing no entries.
func writeEmptyTarGz(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

// WHAT THIS MEASURES, AND WHAT IT DELIBERATELY DOES NOT CLAIM.
//
// The AG-012 defect is a PARTIALLY WRITTEN file: the pre-fix code streamed
// entries straight into the live cache, so a crash, a full disk, or a refused
// entry left a truncated DB blob on disk - and a truncated blob is what trivy
// reports as a corrupt database. So the invariant asserted here is PER FILE:
// every individual read, taken at any moment during a publication, must return
// one COMPLETE file, entirely from the old tree or entirely from the new.
//
// It is NOT a claim that a reader gets a single-generation DIRECTORY LISTING
// across the swap, and it must not be written as one. Publication is two
// renames (move the old tree aside, move the new one in), so a reader that lists
// the directory and then opens files one at a time can straddle the swap and see
// the old listing with new contents. Asserting otherwise would be asserting
// something no rename-based scheme provides on any OS, and the test would then
// be measuring an implementation that does not exist.
//
// The reader is a real concurrent goroutine, and it is required to have
// completed several full passes - a run where it never overlapped the
// publication proves nothing and says so rather than passing.
func TestAG012NoReaderEverSeesAPartiallyWrittenFile(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "cache")
	if err := os.MkdirAll(filepath.Join(live, "db"), 0755); err != nil {
		t.Fatal(err)
	}
	const nBlobs = 60
	for i := 0; i < nBlobs; i++ {
		if err := os.WriteFile(filepath.Join(live, "db", blobName(i)), []byte(oldBody(i)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	newEntries := map[string]string{}
	for i := 0; i < nBlobs; i++ {
		newEntries["db/"+blobName(i)] = newBody(i)
	}
	newEntries["db/brand-new.bin"] = "NEW-ONLY"
	arch := filepath.Join(root, "db.tar.gz")
	writeSmallTarGz(t, arch, newEntries)

	stop := make(chan struct{})
	stats := make(chan readerStats, 1)
	done := make(chan struct{})
	warm := make(chan struct{})
	sawNew := make(chan struct{})
	var warmOnce sync.Once
	var newOnce sync.Once
	go func() {
		defer close(done)
		var s readerStats
		for {
			select {
			case <-stop:
				stats <- s
				return
			default:
			}
			// Every blob is a fixed-length, self-identifying body, so a
			// truncated read is detectable by LENGTH as well as by content -
			// a reader that caught a half-written file would see a short one.
			for i := 0; i < nBlobs; i++ {
				b, err := os.ReadFile(filepath.Join(live, "db", blobName(i)))
				if err != nil {
					// The two-rename window: the path is momentarily absent.
					// trivy treats a missing DB as "download one" - a
					// recoverable state, and a different one from corruption.
					s.absent++
					continue
				}
				s.reads++
				switch {
				case string(b) == oldBody(i):
					s.oldComplete++
				case string(b) == newBody(i):
					s.newComplete++
				default:
					// THE DEFECT: a file that is neither the complete old
					// content nor the complete new content.
					s.torn = append(s.torn, blobName(i)+" len="+itoaTest(len(b))+
						" content="+shorten(string(b)))
				}
			}
			s.walks++
			if s.walks >= 5 {
				warmOnce.Do(func() { close(warm) })
			}
			if s.newComplete > 0 {
				newOnce.Do(func() { close(sawNew) })
			}
		}
	}()

	// Start only after the reader has completed several full passes. Without
	// this barrier a loaded scheduler can finish publication before the reader
	// is meaningfully running; the old guard correctly rejected that vacuous
	// run, but the fix is deterministic overlap rather than a weaker claim.
	select {
	case <-warm:
	case <-time.After(10 * time.Second):
		close(stop)
		<-done
		t.Fatal("reader did not complete its warm-up passes")
	}
	publishErr := publishTarGz(arch, live, defaultArchiveBudget)
	if publishErr == nil {
		select {
		case <-sawNew:
		case <-time.After(10 * time.Second):
			close(stop)
			<-done
			t.Fatal("reader did not observe the published tree")
		}
	}
	close(stop)
	<-done
	s := <-stats

	if s.walks < 5 || s.reads < 20 {
		t.Fatalf("the reader completed %d walks and %d reads, too few to have overlapped "+
			"the publication - this test proved nothing and is reporting that rather than "+
			"passing", s.walks, s.reads)
	}
	if len(s.torn) > 0 {
		t.Fatalf("a concurrent reader saw %d TORN file(s) during publication: %v.\n"+
			"  Each is a file that was neither the complete old content nor the complete "+
			"new content, which is exactly what the pre-fix streaming extraction "+
			"produced on a crash, a full disk, or a refused entry - and a torn DB blob "+
			"is what trivy reports as a corrupt database.", len(s.torn), s.torn)
	}
	// The publication window is reported rather than hidden. It is inherent to a
	// two-rename swap, and a missing DB is recoverable where a torn one is not,
	// but it must stay vanishing next to a scan.
	if s.absent > 0 && s.absent*4 > s.reads {
		t.Logf("NOTE: the cache path was momentarily absent for %d of %d reads (%.1f%%) "+
			"during publication. That is the two-rename window: recoverable, but a "+
			"concurrent scan in it sees no database and re-downloads one.",
			s.absent, s.reads, 100*float64(s.absent)/float64(s.reads))
	}
	// A publication REFUSED under concurrent read is a legitimate outcome, and
	// an important one to pin: on Windows a reader holding a file open makes the
	// move-aside rename fail with ACCESS DENIED. The correct response is to keep
	// the old tree and say so - the refresh is skipped, nothing is corrupted.
	// What is NOT acceptable is a refusal that leaves a damaged tree, so that is
	// what is asserted.
	if publishErr != nil {
		t.Logf("publication was REFUSED while a reader was active (%v) - the correct "+
			"outcome on Windows, where an open file blocks the directory rename. "+
			"Asserting the live tree survived it intact.", publishErr)
		allOld := true
		for i := 0; i < nBlobs; i++ {
			b, err := os.ReadFile(filepath.Join(live, "db", blobName(i)))
			if err != nil {
				allOld = false
				t.Errorf("after a REFUSED publication, %s is unreadable: %v - a refusal "+
					"must leave the working cache completely intact", blobName(i), err)
				continue
			}
			if string(b) != oldBody(i) {
				allOld = false
				t.Errorf("after a REFUSED publication, %s changed (len %d) - a refusal "+
					"that still damaged the tree is worse than no publication at all",
					blobName(i), len(b))
			}
		}
		if !allOld {
			t.Fatalf("publication failed AND the live tree is not intact")
		}
		return
	}
	// And when it DID publish, the new tree must be complete and live.
	for i := 0; i < nBlobs; i++ {
		b, err := os.ReadFile(filepath.Join(live, "db", blobName(i)))
		if err != nil {
			t.Fatalf("after a successful publication, %s is unreadable: %v", blobName(i), err)
		}
		if string(b) != newBody(i) {
			t.Fatalf("after a successful publication, %s = %d bytes, want the new body",
				blobName(i), len(b))
		}
	}
	// The straddle check lives HERE, after the refusal branch, because a refusal
	// on Windows means the reader legitimately saw only the old tree and that is
	// the correct outcome - demanding a straddle there would be demanding a
	// failure.
	if s.newComplete == 0 {
		t.Fatalf("the publication succeeded but the reader never observed the NEW tree "+
			"in %d reads across %d walks - it did not overlap the swap, so the torn-file "+
			"assertion above was never exercised", s.reads, s.walks)
	}
}

// THE CALLER. `publishTrivyDBSeed` is the single production path by which a
// mirrored database reaches the live cache, so driving IT is driving the real
// call site - and that is what makes this closure revert-provable, which the
// first version of it was not.
//
// The first version left two call sites on `extractTarGz(seed, trivyCacheDir())`
// and tested `publishTarGz` in isolation. Reverting those two lines left the
// suite GREEN: the tests exercised the primitive and said nothing about whether
// production used it. Collapsing the call sites into one function is the
// structural cure - there is no second path left to be inactive.
func TestAG012TheProductionSeedPathPublishesAndLeavesNoStagingBehind(t *testing.T) {
	// The live cache is a per-OS location derived from the environment, so it is
	// redirected rather than assumed. On Windows it is %LocalAppData%\trivy.
	root := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("LocalAppData", root)
	} else {
		t.Setenv("HOME", root)
	}
	live := trivyCacheDir()

	// A working cache the publication must be able to move aside.
	if err := os.MkdirAll(filepath.Join(live, "db"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "db", "trivy.db"), []byte(oldBody(0)), 0644); err != nil {
		t.Fatal(err)
	}
	// A blob that exists ONLY in the old database. A staging swap removes it,
	// because the whole old tree goes aside; extraction in place leaves it.
	//
	// That distinction is the point of this test, and getting it wrong was the
	// second wrong instrument in this row: the first version asserted only that
	// the new bytes are live and that no staging directory is left beside the
	// cache - and BOTH of those are equally true of `extractTarGz`, so the
	// revert came back GREEN. A test that passes against the pre-fix code is
	// not a weak test, it is no test. The property that actually differs is
	// REPLACEMENT rather than overlay.
	staleBlob := filepath.Join(live, "db", "stale-from-old-db.bin")
	if err := os.WriteFile(staleBlob, []byte("STALE"), 0644); err != nil {
		t.Fatal(err)
	}

	arch := filepath.Join(root, "seed.tar.gz")
	writeSmallTarGz(t, arch, map[string]string{
		"db/trivy.db":      newBody(0),
		"db/metadata.json": `{"NextUpdate":"2026-10-01"}`,
	})

	if err := publishTrivyDBSeed(Config{DataDir: root}, arch); err != nil {
		t.Fatalf("the production seed path refused a valid archive: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(live, "db", "trivy.db"))
	if err != nil {
		t.Fatalf("the new tree is not live at %s: %v", live, err)
	}
	if string(got) != newBody(0) {
		t.Fatalf("live db = %d bytes, want the published body", len(got))
	}
	if _, err := os.Stat(staleBlob); err == nil {
		t.Fatalf("a blob belonging ONLY to the previous database survived the publication "+
			"at %s.\n"+
			"  This is AG-012's publication half: extraction in place OVERLAYS the new "+
			"database on the old one instead of replacing it, so a chunk upstream "+
			"removed survives and trivy reads a database that is neither version. Only a "+
			"staging swap removes it.", staleBlob)
	}
	// Nothing beside the live tree: no staging dir, no superseded copy. Both
	// accumulate a full-size database per refresh if they survive.
	siblings, _ := os.ReadDir(root)
	for _, e := range siblings {
		if strings.Contains(e.Name(), "staging") || strings.Contains(e.Name(), "superseded") {
			t.Fatalf("the production seed path left %s beside the live cache; every "+
				"refresh would accumulate another copy of the database", e.Name())
		}
	}
}

type readerStats struct {
	walks       int
	reads       int
	absent      int
	oldComplete int
	newComplete int
	torn        []string
}

func blobName(i int) string { return "blob-" + itoaTest(i) + ".bin" }

// oldBody/newBody are fixed length and self-identifying, so a torn read is
// visible both by content and by length.
func oldBody(i int) string { return "OLD-" + itoaTest(i) + "-" + strings.Repeat("o", 64) }
func newBody(i int) string { return "NEW-" + itoaTest(i) + "-" + strings.Repeat("n", 64) }

func shorten(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// itoaTest is a local decimal formatter so this file does not depend on strconv
// being imported for one call.
func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
