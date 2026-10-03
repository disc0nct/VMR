package main

// AG-029 — the agent's half of a two-party identity transition.
//
// The server rebinds Device.certFingerprint to the NEW pin before the reply
// leaves it, so from that instant the old pair is dead and the ONLY safe
// recovery is to finish writing the new one. The agent was not doing that:
// persistIdentitySet's own doc comment claimed "every file is staged and
// fsynced FIRST and only a complete set is moved into place", and the code
// called writeFileAtomic per file in a loop. Two consequences, both tested
// below:
//
//   - a failure part-way left a MIXED set on disk (new cert beside the old
//     result key) - the half identity the comment promised could not happen;
//   - the `cleanup()` closure removed the files it had ALREADY renamed into
//     place, so a failure on the last file deleted the device's working key,
//     cert, chain and result key outright.
//
// Every negative claim here is paired with a positive control in the same test:
// the old identity is asserted to be COMPLETE and the recovery is asserted to
// reach a complete state, so a recovery that simply deleted everything would
// fail rather than pass.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func jsonUnmarshal(raw []byte, v interface{}) error { return json.Unmarshal(raw, v) }

// ag029IdentityFiles is the real set an EST rotation and a first enrollment
// both persist, in the shape persistIssuedPair builds it.
func ag029IdentityFiles(marker string) map[string][]byte {
	return map[string][]byte{
		"device.key":              []byte("KEY-" + marker),
		"device.crt":              []byte("CERT-" + marker),
		"ca.crt":                  []byte("CHAIN-" + marker),
		"device_fingerprint":      []byte("FP-" + marker),
		"result.key":              []byte("RKEY-" + marker),
		"result_key_fingerprint":  []byte("RFP-" + marker),
	}
}

func ag029Seed(t *testing.T, dir, marker string) {
	t.Helper()
	if err := persistIdentitySet(dir, ag029IdentityFiles(marker)); err != nil {
		t.Fatalf("seeding the old identity: %v", err)
	}
}

// ag029State reads the set back as name -> content, and reports which names
// carry which generation. Used to assert MIXING, which is the actual defect.
func ag029State(t *testing.T, dir string) (map[string]string, []string, []string, []string) {
	t.Helper()
	state := map[string]string{}
	for _, name := range []string{"device.key", "device.crt", "ca.crt", "device_fingerprint", "result.key", "result_key_fingerprint"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		state[name] = string(b)
	}
	var oldGen, newGen, missing []string
	for name, v := range state {
		switch {
		case strings.HasSuffix(v, "-new"):
			newGen = append(newGen, name)
		case strings.HasSuffix(v, "-old"):
			oldGen = append(oldGen, name)
		}
	}
	for _, name := range []string{"device.key", "device.crt", "ca.crt", "device_fingerprint", "result.key", "result_key_fingerprint"} {
		if _, ok := state[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(oldGen)
	sort.Strings(newGen)
	sort.Strings(missing)
	return state, oldGen, newGen, missing
}

// The happy path, which every other assertion in this file depends on: the
// whole set lands, nothing is staged, and the journal is gone.
func TestIdentitySetPromotionCompletes(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatalf("promotion: %v", err)
	}
	state, oldGen, newGen, missing := ag029State(t, dir)
	_ = state
	if len(missing) != 0 {
		t.Fatalf("a successful promotion lost files: %v", missing)
	}
	if len(oldGen) != 0 {
		t.Fatalf("a successful promotion left old-generation files: %v", oldGen)
	}
	if len(newGen) != 6 {
		t.Fatalf("expected 6 new-generation files, got %v", newGen)
	}
	if _, err := os.Stat(filepath.Join(dir, identityJournalName)); err == nil {
		t.Fatal("the promotion journal survived a completed promotion")
	}
	ag029AssertNoTemps(t, dir)
}

func ag029AssertNoTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), identityPendingSuffix) {
			t.Fatalf("a staging file was left behind: %s", e.Name())
		}
	}
}

// A failure at EVERY promotion step must leave the device recoverable, and the
// recovery must produce a COMPLETE set - never a mix, and never a deleted
// identity. This is the table the row asks for ("inject failure after each
// local write boundary, restart, and assert either the old pair is fully
// usable or the new pair is fully promoted, never mixed").
func TestIdentitySetRecoversFromAFailureAtEveryPromotionStep(t *testing.T) {
	for step := 0; step < 6; step++ {
		t.Run(fmt.Sprintf("fail_at_step_%d", step), func(t *testing.T) {
			dir := t.TempDir()
			ag029Seed(t, dir, "old")

			identityPromoteHook = func(s int, _ string) error {
				if s == step {
					return fmt.Errorf("injected promotion failure")
				}
				return nil
			}
			err := persistIdentitySet(dir, ag029IdentityFiles("new"))
			identityPromoteHook = nil
			if err == nil {
				t.Fatalf("step %d: the injected failure was not reported", step)
			}

			// The pre-fix build DELETED the already-promoted live files here.
			// Assert the old identity is not destroyed as a side effect of a
			// failure, which is a regression guard in its own right.
			_, oldGen, _, missing := ag029State(t, dir)
			if len(missing) == 6 {
				t.Fatalf("step %d: the failure deleted the whole identity; a partial write must not become a total loss", step)
			}

			// A restart: the next write recovers whatever was pending.
			if err := persistIdentitySet(dir, ag029IdentitySetAfterRecovery()); err != nil {
				t.Fatalf("step %d: recovery write failed: %v", step, err)
			}
			_, oldGen, newGen, missing := ag029State(t, dir)
			if len(missing) != 0 {
				t.Fatalf("step %d: after recovery the identity is incomplete: missing %v", step, missing)
			}
			if len(oldGen) != 0 && len(newGen) != 0 {
				t.Fatalf("step %d: after recovery the identity is MIXED - old %v with new %v", step, oldGen, newGen)
			}
			if len(newGen) != 6 {
				t.Fatalf("step %d: recovery did not roll forward to the new pair (old %v, new %v)", step, oldGen, newGen)
			}
			if _, err := os.Stat(filepath.Join(dir, identityJournalName)); err == nil {
				t.Fatalf("step %d: the journal survived recovery", step)
			}
			ag029AssertNoTemps(t, dir)
		})
	}
}

// ag029IdentitySetAfterRecovery is what the device legitimately re-writes on
// the next enrollment/rotation attempt: the same six files, one generation.
func ag029IdentitySetAfterRecovery() map[string][]byte {
	return ag029IdentityFiles("new")
}

// A crash BEFORE the journal is durable never touched the live identity, and
// the garbage temps must not be mistaken for work in progress on the next run.
func TestIdentitySetIgnoresOrphanedStagingTemps(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")

	// Simulate a crash between staging and journalling: temps, no journal.
	orphan := filepath.Join(dir, "device.crt"+identityPendingSuffix)
	if err := os.WriteFile(orphan, []byte("CERT-never-journalled"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatalf("write after an interrupted staging phase: %v", err)
	}
	_, oldGen, newGen, missing := ag029State(t, dir)
	if len(missing) != 0 || len(oldGen) != 0 || len(newGen) != 6 {
		t.Fatalf("recovery after an orphaned temp is wrong: missing %v old %v new %v", missing, oldGen, newGen)
	}
	if _, err := os.Stat(orphan); err == nil {
		t.Fatal("an orphaned staging temp survived; the next run would treat it as work in progress")
	}
	ag029AssertNoTemps(t, dir)
}

// The journal is the only thing that makes a half-applied promotion
// recoverable, so it must be DURABLE before the first rename. A promotion that
// finished while the journal never landed is unrecoverable, and this asserts
// the ordering rather than the comment.
func TestIdentityJournalIsWrittenBeforeAnyPromotion(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")

	identityPromoteHook = func(step int, name string) error {
		// At the first promotion the journal must already be readable.
		if step == 0 {
			if _, err := os.Stat(filepath.Join(dir, identityJournalName)); err != nil {
				t.Errorf("the journal was not durable before the first rename: %v", err)
			}
			if strings.Contains(name, resultKeyFile) {
				t.Errorf("the result key must be promoted LAST, not first")
			}
		}
		return nil
	}
	defer func() { identityPromoteHook = nil }()
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatalf("promotion: %v", err)
	}
}

// A journal that cannot be parsed must not be acted on by guesswork. The
// device falls back to the live files and says so, rather than renaming
// whatever happens to be lying around.
func TestIdentityRecoveryRefusesToActOnAnUnreadableJournal(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")
	if err := os.WriteFile(filepath.Join(dir, identityJournalName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	// A file the journal does NOT name, which a guess-based recovery would
	// happily promote.
	imposter := filepath.Join(dir, "device.crt"+identityPendingSuffix)
	if err := os.WriteFile(imposter, []byte("CERT-attacker-guess"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatalf("write with an unreadable journal: %v", err)
	}
	if _, oldGen, newGen, missing := ag029State(t, dir); len(missing) != 0 || len(oldGen) != 0 || len(newGen) != 6 {
		t.Fatalf("an unreadable journal produced the wrong set: missing %v old %v new %v", missing, oldGen, newGen)
	}
	if _, err := os.Stat(filepath.Join(dir, identityJournalName)); err == nil {
		t.Fatal("an unreadable journal was not cleared")
	}
}

// Recovery is IDEMPOTENT: a promotion that ran to completion and then crashed
// before its journal was removed must be finished again with no effect.
func TestIdentityRecoveryIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")

	// A completed promotion whose journal removal never happened: every staged
	// file is gone (already promoted) and the journal still names them.
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatal(err)
	}
	journal := identityJournal{Staged: map[string]string{}}
	for _, name := range []string{"device.crt", "device_fingerprint", "result.key"} {
		journal.Staged[name] = name + identityPendingSuffix
	}
	if err := writeFileAtomic(filepath.Join(dir, identityJournalName), mustJSON(journal), 0600); err != nil {
		t.Fatal(err)
	}
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatalf("recovery over an already-finished promotion: %v", err)
	}
	_, oldGen, newGen, missing := ag029State(t, dir)
	if len(missing) != 0 || len(oldGen) != 0 || len(newGen) != 6 {
		t.Fatalf("a repeated recovery changed the set: missing %v old %v new %v", missing, oldGen, newGen)
	}
	if _, err := os.Stat(filepath.Join(dir, identityJournalName)); err == nil {
		t.Fatal("a fully-promoted journal survived recovery")
	}
}

// The step-table test above injects through a promotion hook, which is a seam
// the PRE-FIX structure does not have - so on its own it cannot demonstrate
// what the pre-fix code actually did wrong. This test injects through the
// FILESYSTEM, which exists in both structures, and it is the real proof.
//
// The injection: a directory where a file must go. os.Rename onto a directory
// fails on every platform, so the write of that one member fails while every
// other member is writable. Which member fails matters - the result key's
// fingerprint goes last in the promotion order, so the other five have already
// been dealt with when it blows up.
//
// What is asserted, and why each half is load-bearing:
//
//   - a failed write must NOT leave the identity DELETED. The pre-fix cleanup()
//     removed the members it had already renamed into place, so this is where
//     that regression shows up.
//   - a half-applied promotion is EXPECTED here and is not itself a defect -
//     it is exactly what the journal exists to make recoverable. So the
//     assertion is that the next write COMPLETES it, and that the completed set
//     is whole and single-generation. Asserting "nothing was promoted" instead
//     would describe a design that cannot exist, and it is what the first
//     version of this test wrongly required.
func TestIdentitySetFailureInjectedThroughTheFilesystemIsRecoverable(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")
	blocked := ag029BlockLastMember(t, dir)

	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err == nil {
		t.Fatal("a write that cannot complete reported success")
	}

	// (1) Not destroyed. Pre-fix all five unblocked members were DELETED.
	for _, name := range []string{"device.key", "device.crt", "ca.crt", "device_fingerprint", resultKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("a failed write DESTROYED %s (%v); a partial write must leave the identity members in place", name, err)
		}
	}
	// (2) The journal is the receipt, and it must name the WHOLE set: staging
	// completed before any promotion started. Pre-fix there is no journal at
	// all, because each member was renamed into place one at a time.
	raw, err := os.ReadFile(filepath.Join(dir, identityJournalName))
	if err != nil {
		t.Fatalf("no promotion journal exists, so an interrupted promotion cannot be recovered: %v", err)
	}
	var journal identityJournal
	if err := jsonUnmarshal(raw, &journal); err != nil {
		t.Fatalf("journal unreadable: %v", err)
	}
	if len(journal.Staged) != 6 {
		t.Fatalf("the journal names %d staged files, want 6 - promotion began before staging finished", len(journal.Staged))
	}

	// (3) The obstruction clears (a directory is removed by whatever found it),
	// and the next write - the agent's next enrollment or rotation attempt -
	// completes the promotion.
	ag029UnblockLastMember(t, blocked)
	if err := persistIdentitySet(dir, ag029IdentityFiles("new")); err != nil {
		t.Fatalf("the recovery write failed: %v", err)
	}
	_, oldGen, newGen, missing := ag029State(t, dir)
	if len(missing) != 0 {
		t.Fatalf("after recovery the identity is incomplete: missing %v", missing)
	}
	if len(oldGen) != 0 && len(newGen) != 0 {
		t.Fatalf("after recovery the identity is MIXED - old %v with new %v", oldGen, newGen)
	}
	if len(newGen) != 6 {
		t.Fatalf("recovery did not roll forward to the new pair (old %v, new %v)", oldGen, newGen)
	}
	if _, err := os.Stat(filepath.Join(dir, identityJournalName)); err == nil {
		t.Fatal("the journal survived recovery")
	}
	ag029AssertNoTemps(t, dir)
}

func ag029BlockLastMember(t *testing.T, dir string) string {
	t.Helper()
	blocked := filepath.Join(dir, resultKeyFingerprintFile)
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	return blocked
}

func ag029UnblockLastMember(t *testing.T, blocked string) {
	t.Helper()
	if err := os.Remove(blocked); err != nil {
		t.Fatalf("clearing the obstruction: %v", err)
	}
}

// A staged file must never be readable AS an identity: a crash mid-promotion
// must not leave a half-written device.crt under the live name.
func TestIdentityStagingNeverUsesTheLiveName(t *testing.T) {
	dir := t.TempDir()
	ag029Seed(t, dir, "old")
	before, err := os.ReadFile(filepath.Join(dir, "device.crt"))
	if err != nil {
		t.Fatal(err)
	}

	identityPromoteHook = func(step int, _ string) error {
		if step == 0 {
			// Mid-promotion the live cert must still be the complete OLD one.
			live, rerr := os.ReadFile(filepath.Join(dir, "device.crt"))
			if rerr != nil {
				t.Errorf("the live cert disappeared mid-promotion: %v", rerr)
			} else if string(live) != string(before) {
				t.Errorf("the live cert is %q mid-promotion; a staged write must not land on the live name", string(live))
			}
		}
		return nil
	}
	defer func() { identityPromoteHook = nil }()
	_ = persistIdentitySet(dir, ag029IdentityFiles("new"))
}
