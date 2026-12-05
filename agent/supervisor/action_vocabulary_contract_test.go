package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// THE CROSS-LANGUAGE ACTION VOCABULARY CONTRACT.
//
// `AGENTS.md` requires that a cross-language agreement be guarded in the language that can
// execute both sides, and `redaction_contract_test.go` is the precedent: a `go test` can read any
// file in the repository and can call the Go implementation, while a vitest process cannot execute
// Go at all. So the whole comparison lives here.
//
// WHAT IT GUARDS, and what it found the first time it ran:
//
//   - `reboot` was in the SERVER's createSchema enum and in NO agent gate. A POST to
//     /remediations with action "reboot" passed validation, created a task, dispatched it, and
//     the agent could not execute it - a task that silently never completes. Nothing dispatched
//     it, no handler existed for it, and the literal string appeared in exactly ONE place in the
//     repository: that enum.
//   - `offline_pkg_install` was in the agent gate and in the server enum but NOT in
//     `shared/types.ts`, so the type that calls itself the canonical union cannot express an
//     action the system actually dispatches.
//   - AND, measured while extending it (AG-015, wave 6): the third direction was MISSING. The file
//     compared server-enum -> gate and gate -> union, but nothing compared union -> gate, so a name
//     added to `shared/types.ts` with no gate entry behind it left the contract GREEN. The decision
//     record already described that check as failing, which made it a box a reviewer could tick. See
//     `declaredUnionGaps` and `TestActionVocabularyUnionNamesAreAllExecutable` below.
//
// A NOTE ON `allowList`, because it is the trap that made my first measurement WRONG. `main.go`
// declares a map called `allowList` with 21 actions, and it is TEST-ONLY - `dry_run_test.go`
// says so and pins it as a subset of the real gate. Reading it and reporting drift from it
// produced a finding that was half invention: `self_update_windows` and `self_update_linux` looked
// missing from "the agent" when in fact the real gate has `self_update_windows`. The gate that
// matters is `commandAllowedActions` in command_envelope.go, and that is what this file compares.
//
// WHAT IT DOES NOT COVER, stated here because an undeclared blind spot is the defect this
// repository keeps paying for. It covers three producers of an action name: the canonical
// union in `shared/types.ts`, the /remediations admission enum, and - since the posture
// extension below - the signed command envelopes in the posture module. It does NOT
// cover the FRONTEND, and the reason is measured rather than assumed: the frontend's
// occurrences of action names are test fixtures and operator-authored policy config
// (`policies/page.tsx` shows `allowActions: ["pkg_update"]` as an example payload), not a
// fourth declaration of the vocabulary. A guard that claimed to cover the UI would be
// asserting against strings in test files, which is the source-text trap this campaign has
// already paid for once. If the frontend ever grows a real action dispatch table, THIS file
// is where it must be added - and the reason it is named here is so that decision is made
// deliberately rather than by omission.
//
// DECLARED ASYMMETRIES, because a test that forbids every difference is replaced by one that
// permits every difference. Each entry below states the asymmetry AND why it is legitimate, so a
// future reader can tell an intended gap from an accidental one.
var declaredAsymmetries = map[string]string{
	// The server's /remediations endpoint refuses posture audits BY DESIGN: an audit is a
	// measurement, not a remediation, and flows through PostureAuditRequest instead. So the
	// server enum is a SUBSET here, and that is the point of the check rather than a failure.
	"posture_audit": "in shared and in both agent gates, deliberately ABSENT from the server's " +
		"createSchema enum: audits flow through /posture/*, not /remediations",
}

// ASYMMETRIES IN THE THIRD DIRECTION, and this map is EMPTY on purpose.
//
// A name in the canonical union that is in NO agent gate is the row's own blast radius in one
// sentence - "type-level promises can have no executable route" - and the decision record
// (docs/decisions/2026-09-28-action-vocabulary-enforcement-point.md) states the rule as binding:
// "Adding an action to the union without adding it to the gate is allowed only if the gate is
// expected to follow; the contract fails, so it must be done in the same change."
//
// IT DID NOT FAIL, AND THAT WAS MEASURED rather than inferred. Before the check below existed,
// adding `| "w6_vocab_probe_only"` to `shared/types.ts` left this file GREEN while the gate stayed
// at 23 and the union went to 24 (`action vocabulary: shared=24 server createSchema=20 agent
// gate=23`). A decision record that describes a check the guard does not perform is worse than no
// record: a reviewer checks the box.
//
// So the map is here to be FILLED, never to be a silence. An entry must state its reason, and
// `TestActionVocabularyUnionNamesAreAllExecutable` fails if an entry names a gap that has since
// been closed - a stale exemption is a permanent one. There are no entries because the two sets
// are EQUAL today (both 23), not because nobody looked.
var declaredUnionGaps = map[string]string{}

// unexecutableUnionNames returns the action names the canonical union declares that the agent's
// real gate neither admits nor has a declared reason for.
//
// It is a PURE function on purpose. Every assertion in this file is a claim about a DIFFERENCE, and
// a difference claim with no fixture to prove the comparison can produce one is the vacuous-guard
// shape this repository keeps paying for: `len(x) != 0` is satisfied by a comparison that can never
// find anything. The fixture in TestActionVocabularyUnionNamesAreAllExecutable drives this exact
// function with a union that DOES carry an ungated name, so the live assertion below it is known to
// be able to fail.
func unexecutableUnionNames(union, gate map[string]bool, declared map[string]string) []string {
	out := []string{}
	for name := range union {
		if _, inGate := gate[name]; inGate {
			continue
		}
		if _, hasReason := declared[name]; hasReason {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TestActionVocabularyUnionNamesAreAllExecutable enforces the THIRD direction, shared/types.ts ->
// commandAllowedActions.
//
// The other two directions were already here: server enum -> gate, and gate -> union. This one was
// missing, and it is the direction the row is actually about: the union is the type every caller is
// checked against, so a name in it with no gate is a promise the host cannot keep. The sets are
// equal today, so there is no exemption to declare.
//
// POSITIVE CONTROL FIRST, in the same test. Without it, `len(got) != 0` is a claim about an
// ABSENCE and an absence claim needs a positive control: the fixture below proves this comparison
// reports a name when there is one, using the live vocabulary plus one invented action, so the live
// assertion cannot be passing because the comparison is blind.
func TestActionVocabularyUnionNamesAreAllExecutable(t *testing.T) {
	shared := mustActionSet(t, sharedUnionRe, "shared/types.ts", "shared action union")
	if len(shared) < 15 {
		t.Fatalf("extracted only %d action(s) from the canonical union - the comparison below would "+
			"prove nothing", len(shared))
	}
	gate := map[string]bool{}
	for a := range commandAllowedActions {
		gate[a] = true
	}

	// (1) THE POSITIVE CONTROLS, on a SYNTHETIC pair rather than on a copy of the live
	// sources. Building the control from the live union was the first version, and it was wrong in
	// a way the revert proof exposed: with a real ungated name present in shared/types.ts, the
	// control reported THAT name as well as the invented one, failed on its own strict equality, and
	// the live assertion never ran - so the revert proved the control was strict, not that the
	// guard bites. A control that can be pre-empted by the defect it exists to detect is not a
	// control. The live extraction is proved non-vacuous separately, by the count above.
	const probe = "w6_vocab_gate_probe"
	syntheticUnion := map[string]bool{"alpha": true, probe: true, "gamma": true}
	syntheticGate := map[string]bool{"alpha": true, "gamma": true}
	caught := unexecutableUnionNames(syntheticUnion, syntheticGate, map[string]string{})
	if len(caught) != 1 || caught[0] != probe {
		t.Fatalf("the comparison did not report the ungated union name %q, so it cannot see one and "+
			"every assertion below would pass for the wrong reason (got %v)", probe, caught)
	}
	// The inverse, on the same fixture: a union whose every name IS gated must report nothing, or
	// the control above could have been satisfied by a function that reports indiscriminately.
	if got := unexecutableUnionNames(syntheticUnion,
		map[string]bool{"alpha": true, probe: true, "gamma": true}, map[string]string{}); len(got) != 0 {
		t.Fatalf("a union whose every name is gated was still reported as unexecutable (got %v) - "+
			"the comparison reports indiscriminately, so the control above proves nothing", got)
	}
	// A DECLARED reason must suppress it, or the exemption list is decoration.
	if got := unexecutableUnionNames(syntheticUnion, syntheticGate, map[string]string{probe: "declared"}); len(got) != 0 {
		t.Fatalf("a declared gap for %q did not suppress the report (got %v) - the exemption "+
			"mechanism does not work, so an entry added later would not silence anything", probe, got)
	}

	// (2) THE LIVE CLAIM.
	if got := unexecutableUnionNames(shared, gate, declaredUnionGaps); len(got) > 0 {
		t.Fatalf("action(s) declared in shared/types.ts that the agent's gate cannot execute: %v\n"+
			"  The canonical union is the type every caller is checked against, so a name in it is a\n"+
			"  promise. With no gate entry behind it, a caller that uses that spelling gets a task the\n"+
			"  host refuses at decodeCommandEnvelope - the task then leaves `dispatched` only via the\n"+
			"  terminal refusal report, and this file is the only thing that would have named the gap at\n"+
			"  the moment it was typed.\n"+
			"  Add the action to commandAllowedActions (command_envelope.go) in the SAME change, with a\n"+
			"  real handler - or, if it is deliberately not executable yet, declare it in\n"+
			"  declaredUnionGaps with its reason. Do NOT add an entry to make this green without saying\n"+
			"  why: a declared gap is a decision, a missing gate entry is an accident.", got)
	}

	// (3) A DECLARED GAP MUST STILL BE REAL, in both directions. An entry whose action has since
	// reached the gate is a permanent exemption that nothing will ever challenge.
	for action, why := range declaredUnionGaps {
		if !shared[action] {
			t.Errorf("declaredUnionGaps names %q but shared/types.ts no longer declares it (%s) - "+
				"delete the entry", action, why)
		}
		if gate[action] {
			t.Errorf("declaredUnionGaps says %q is deliberately absent from the agent's gate, but it "+
				"is present now (%s) - delete the entry; a declared gap that no longer exists is a "+
				"permanent exemption", action, why)
		}
	}
	t.Logf("union->gate: union=%d gate=%d declaredUnionGaps=%d (the two sets are meant to be equal)",
		len(shared), len(gate), len(declaredUnionGaps))
}

// The shared union and the agent gate also differ in the OTHER direction, and those entries are
// asserted below rather than merely permitted, so that the asymmetry is a claim with a test.
var sharedOnlyActions = map[string]string{
	"self_update_windows": "an alias the server never sends and the agent's gate nonetheless " +
		"accepts, so an operator or a future caller is not rejected on a spelling",
	"self_update_linux": "the same, for the linux artifact",
}

// THE CHARACTER CLASSES BELOW INCLUDE DIGITS, and that is not decoration.
//
// The first version of this file used a `[a-z_]` class for every action literal. Measured
// against a probe action named `posture_audit_v2`, that pattern matched NOTHING: the class
// excludes the digit, the closing quote could never follow it, and the guard reported a clean
// pass over an action it had never seen. Every action name in the repository today happens to
// be letters and underscores, so the omission was invisible - which is what makes it the
// dangerous kind. A guard that silently ignores the value it is looking for is not a weak
// guard; it is a guard that certifies whatever it was not shown.
//
// A companion defect, found in the same breath and arguably worse: `go test` CACHES results,
// and its cache only tracks files opened inside the module. This test reads shared/types.ts and
// the backend routes from two levels up, which is outside agent/supervisor, so mutating either
// file left the cached PASS in place and the run reported `ok vmr-agent (cached)` - a green
// verdict for a check that had not executed. The cache is defeated by `-count=1`, which is what
// AGENTS.md, .github/workflows/ci.yml and every gate in this campaign already pass, so the
// shipped commands are safe. A developer running a bare `go test` would get a stale pass, and
// the honest thing is to say so where the reader of this file meets it rather than leave it as
// folklore.
var (
	sharedUnionRe = regexp.MustCompile(`(?s)action:\s*\n((?:\s*\|[^;]+;)+)`)
	serverEnumRe  = regexp.MustCompile(`action:\s*z\.enum\(\[([^\]]*)\]\)`)
	// createSchema moved with the F-18 remediation split. It lives in
	// task-helpers.ts (imported by task-routes.ts), and the path here used to
	// point at routes.ts, where the regex matched NOTHING and the test indexed a
	// nil match. mustActionSet below makes a zero match a named failure.
	serverCreateSchemaFile = "backend/src/modules/remediation/task-helpers.ts"
	// `[a-z0-9_]`, not `[a-z_]`: an action name containing a digit must still be seen.
	quotedRe = regexp.MustCompile(`["']([a-z0-9_]+)["']`)
	// An action name written into a signed posture command. Both quote styles, because a
	// single-quote-only pattern goes to zero on a reformatted line and zero is a vacuous pass.
	postureActionRe = regexp.MustCompile(`action:\s*["']([a-z0-9_]+)["']`)
)

// mustActionSet extracts one regex capture group and treats a zero match as a
// failure. The previous call sites did `re.FindStringSubmatch(src)[1]`, which
// PANICS on a nil match; a path rename therefore produced an unhelpful index
// panic instead of "this extractor no longer sees the file". It also refuses an
// empty capture, because a vocabulary comparison against zero names passes
// every assertion below vacuously.
func mustActionSet(t *testing.T, re *regexp.Regexp, rel, what string) map[string]bool {
	t.Helper()
	src := readRepoFile(t, rel)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("%s: %s did not match in %s.\n  Either the file moved or the pattern is stale; a regex-scan that "+
			"finds nothing certifies whatever it was not shown.", what, re.String(), rel)
	}
	set := setOf(m[1])
	if len(set) == 0 {
		t.Fatalf("%s: %s matched in %s but captured no action names", what, re.String(), rel)
	}
	return set
}

// repoRoot walks up from the package directory to the repository root, matching how
// rpmCasesPath in rpm_dialect_contract_test.go does it. `go test` runs with the working
// directory set to the package directory (agent/supervisor), so two levels up is the root.
//
// The comment this replaced claimed an "import.meta-equivalent" resolution, which is a
// JavaScript mechanism and does not exist in Go. That was not a harmless slip: this file
// exists because AG-034 was filed after reading main.go's TEST-ONLY `allowList` instead of
// the real gate, and a Go comment that reaches for a JavaScript idea of where a file lives
// is the same wrong-tool move in miniature. The mechanism that actually holds this together
// is the working directory, and it is now stated as such.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("cannot resolve the repository root from the package directory: %v", err)
	}
	return root
}

// readRepoFile reads a file addressed RELATIVE TO THE REPOSITORY ROOT - callers pass
// "shared/types.ts", not "../shared/types.ts". An earlier version of this helper prepended
// "../" itself while its callers ALSO passed a "../" prefix, so the effective path was
// "../../shared/types.ts" and happened to be right; a caller who read the signature
// literally would have written "../shared/types.ts" and got agent/shared/types.ts. That
// fails loudly rather than silently, which is the only reason it was survivable, and a
// signature whose correct argument is a path that looks wrong is exactly the double-answer
// WK-034 was filed about.
func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	p := filepath.Join(repoRoot(t), filepath.FromSlash(rel))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("cannot read %s: %v\n"+
			"  This test compares the agent's gate against the real TypeScript sources, so it "+
			"MUST read them - a skip here would be a green run proving nothing.", p, err)
	}
	return string(b)
}

func setOf(s string) map[string]bool {
	out := map[string]bool{}
	for _, m := range quotedRe.FindAllStringSubmatch(s, -1) {
		out[m[1]] = true
	}
	return out
}

func TestActionVocabularyIsConsistentAcrossLanguages(t *testing.T) {
	agent := map[string]bool{}
	for a := range commandAllowedActions {
		agent[a] = true
	}

	// POSITIVE CONTROL FIRST. Every assertion below is a claim about differences, so a test whose
	// extraction returned nothing would pass every one of them vacuously.
	if len(agent) < 15 {
		t.Fatalf("extracted only %d action(s) from the agent gate - the comparison below would "+
			"prove nothing", len(agent))
	}

	shared := mustActionSet(t, sharedUnionRe, "shared/types.ts", "shared action union")
	server := mustActionSet(t, serverEnumRe, serverCreateSchemaFile, "server createSchema enum")
	if len(shared) < 15 || len(server) < 15 {
		t.Fatalf("extracted shared=%d server=%d - too few to compare", len(shared), len(server))
	}

	// (1) THE LIVE DEFECT: anything the SERVER accepts must be executable by the agent. This is
	// the direction that silently strands a task.
	var stranded []string
	for a := range server {
		if !agent[a] {
			if _, declared := declaredAsymmetries[a]; declared {
				continue
			}
			stranded = append(stranded, a)
		}
	}
	if len(stranded) > 0 {
		sort.Strings(stranded)
		t.Fatalf("the server's createSchema enum accepts action(s) the agent cannot execute: %v\n"+
			"  A POST /remediations carrying one of these passes validation, creates a task, and "+
			"dispatches it to a host that will never run it - a task that silently never completes.\n"+
			"  Either remove it from the enum, or teach the agent's gate (commandAllowedActions in\n"+
			"  command_envelope.go) to execute it. Do NOT add it to declaredAsymmetries to make this\n"+
			"  green: that list is for gaps that are INTENDED.", stranded)
	}

	// (2) Anything the AGENT can execute must be expressible in the canonical union, or the type
	// that claims to be the protocol is wrong about the domain.
	var undeclared []string
	for a := range agent {
		if !shared[a] {
			undeclared = append(undeclared, a)
		}
	}
	if len(undeclared) > 0 {
		sort.Strings(undeclared)
		t.Fatalf("action(s) the agent can execute are absent from shared/types.ts: %v\n"+
			"  The canonical union is the type every caller is checked against, so an action the "+
			"  system really dispatches must appear in it - otherwise any code typed against the "+
			"  union is wrong about the domain.", undeclared)
	}

	// (2b) THE POSTURE MODULE IS A SECOND PRODUCER, and the first version of this guard did not
	// look at it. That is an UNDECLARED blind spot, and it is worse than a missing check would
	// be: the file claimed to compare "the canonical union" against the gate, so a reader would
	// reasonably take it as covering every place the vocabulary is written down. It does not.
	//
	// The posture module signs its OWN command envelopes. It was split (F-18),
	// so the literals now live in the focused modules, not routes.ts: reading
	// only routes.ts found zero and the guard below now fails loudly instead of
	// passing over a vocabulary it never saw. Both producers are read.
	postureFiles := []string{
		"backend/src/modules/posture/audit-request.ts",
		"backend/src/modules/posture/commands.ts",
	}
	posture := map[string]bool{}
	for _, rel := range postureFiles {
		for _, m := range postureActionRe.FindAllStringSubmatch(readRepoFile(t, rel), -1) {
			posture[m[1]] = true
		}
	}
	// POSITIVE CONTROL: an extraction that found nothing would make the loop below vacuous.
	if len(posture) == 0 {
		t.Fatalf("no action literal found in %v - either the posture module stopped "+
			"dispatching signed commands, or postureActionRe no longer matches its source. "+
			"Either way the check below would prove nothing.", postureFiles)
	}
	var ungatedPosture, undeclaredPosture []string
	for a := range posture {
		if !agent[a] {
			ungatedPosture = append(ungatedPosture, a)
		}
		if !shared[a] {
			undeclaredPosture = append(undeclaredPosture, a)
		}
	}
	if len(ungatedPosture) > 0 {
		sort.Strings(ungatedPosture)
		t.Fatalf("the posture module signs command(s) carrying action(s) the agent's gate does "+
			"not admit: %v\n  issuePostureCommand would build and sign an envelope the host "+
			"refuses at decodeCommandEnvelope, so the audit never runs and the request is left "+
			"in `running` with no outcome - the same shape AG-037 was, reached by another route.",
			ungatedPosture)
	}
	if len(undeclaredPosture) > 0 {
		sort.Strings(undeclaredPosture)
		t.Fatalf("the posture module dispatches action(s) absent from shared/types.ts: %v\n"+
			"  These are dispatched today, so the canonical union cannot describe them.", undeclaredPosture)
	}

	// (3) The declared asymmetries must still be REAL. An entry that names a gap which has since
	// been closed is a stale claim, and leaving it would let a future change through unchallenged.
	for action, why := range declaredAsymmetries {
		if server[action] {
			t.Fatalf("declaredAsymmetries says %q is deliberately absent from the server enum, "+
				"but it is present now (%s). Delete the entry - a declared gap that no longer "+
				"exists is a permanent exemption.", action, why)
		}
	}

	// (4) And the shared-only aliases are asserted, not merely tolerated: the agent's gate has to
	// accept them, or the "alias" is a rejection.
	for action, why := range sharedOnlyActions {
		if !shared[action] {
			t.Fatalf("sharedOnlyActions names %q but shared/types.ts no longer declares it (%s)", action, why)
		}
		if !agent[action] {
			t.Fatalf("shared/types.ts declares %q as an accepted alias (%s) but the agent's gate "+
				"refuses it, so a caller using that spelling gets a task that never runs", action, why)
		}
	}
}

// The counts, so a reviewer can see the shape at a glance and a change in the vocabulary shows up
// as a diff to a NUMBER rather than as a silent drift. Deliberately not asserted against literals
// - the derivation above is the assertion, and a hardcoded count here would be a second answer.
func TestActionVocabularyCountsAreReported(t *testing.T) {
	agent := len(commandAllowedActions)
	shared := len(mustActionSet(t, sharedUnionRe, "shared/types.ts", "shared action union"))
	server := len(mustActionSet(t, serverEnumRe, serverCreateSchemaFile, "server createSchema enum"))
	t.Logf("action vocabulary: shared=%d server createSchema=%d agent gate=%d", shared, server, agent)
	if agent == 0 {
		t.Fatal("the agent gate is empty, which would make every comparison above vacuous")
	}
}

// Guards against the specific mistake this file's header records: reading the TEST-ONLY `allowList`
// and reporting drift from it. If a future change makes the two agree, this test says so; if they
// are still different, the reason is re-stated where a reader will meet it.
func TestAllowListIsNotTheGateThisFileCompares(t *testing.T) {
	t.Logf("main.go's allowList has %d entries; commandAllowedActions (the real gate) has %d",
		len(allowList), len(commandAllowedActions))
	if len(allowList) == len(commandAllowedActions) {
		t.Log("allowList and the gate now agree; the distinction may be removable, but do not " +
			"assume it from the counts alone - check what each is used for")
	}
	var onlyInGate []string
	for a := range commandAllowedActions {
		if !allowList[a] {
			onlyInGate = append(onlyInGate, a)
		}
	}
	sort.Strings(onlyInGate)
	if len(onlyInGate) > 0 {
		t.Logf("in the gate but not the test-only allowList: %v\n"+
			"  This asymmetry is why the vocabulary must be compared against commandAllowedActions "+
			"  and not against allowList.", strings.Join(onlyInGate, ", "))
	}
}
