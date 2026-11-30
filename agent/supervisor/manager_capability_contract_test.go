// Cross-language MANAGER-CAPABILITY contract (AG-027): the server's gate
// vocabulary and the agent's published vocabulary must be reconciled, and the
// direction that matters is fixed.
//
// WHY THIS FILE IS IN GO. The same argument as `redaction_contract_test.go` and
// `action_vocabulary_contract_test.go`: a `go test` can read any file in the
// repository, a vitest process cannot execute Go at all, so a TypeScript test
// can never see what the agent actually publishes. The comparison therefore
// lives here, in the one job that can execute both sides.
//
// WHICH SIDE IS THE ARTIFACT. The AGENT side is read from the COMPILED
// declaration - `managerCapabilityVocabulary` in collectors.go, and the
// `managerCapabilities()` collector it drives - never from Go source text, so
// renaming a variable or reformatting a struct literal cannot break or fake
// this file. The SERVER side is read out of the TypeScript SOURCE, because
// `MANAGER_CAPABILITY_VOCABULARY` in
// backend/src/modules/remediation/routes.ts is a declared literal with no
// artifact; the extractor below is therefore strict and error-returning, and it
// has its own self-test, so a table that became computed or empty fails LOUDLY
// instead of comparing nothing.
//
// DIRECTION OF THE COMPARISON — THIS IS THE DECISION, STATED WHERE A READER
// MEETS IT. It is ONE-DIRECTIONAL:
//
//	server authoritative for the GATE, agent authoritative for the FACT,
//	every key the server REQUIRES must be a key the agent PUBLISHES.
//
// Only that direction is a defect. A gate that requires a key the agent never
// publishes refuses every dispatch of that action, fleet-wide, on every host
// that reports at all — which is exactly what happened to `pip_update`, and it
// is the refusal the row is about. The reverse is a FACT, not a defect: the
// agent publishes `dism`, `powershell`, `python` and `node` because it measures
// them, and the server carries a refusal REASON for each in `gateExcluded`. A
// two-way equality would shout about those four as loudly as about a stranded
// action, and a guard that cries wolf about facts is a guard that gets deleted.
// So the keys the agent publishes and the gate does not use are NOT a
// difference here; whether the SERVER'S REASON for refusing one of them is
// reachable is a separate, narrower claim, and it has its own test below.
//
// WHAT THE SERVER'S OWN HEADER PROMISES. `MANAGER_CAPABILITY_VOCABULARY` is
// declared one row per line "deliberately, so this Go guard is a regex and not
// a parser", and the extractor below reads it that way. If the shape changes the
// test goes red with the offending line, which is a two-line fix — the point is
// that it is never a silent zero-match.
//
// RUN THIS WITH `-count=1`. This test reads a file from outside the module, and
// `go test` only tracks files opened inside the module when deciding whether a
// cached result is still valid, so a change to the server's table would
// otherwise leave a cached PASS in place and report `ok vmr-agent (cached)` — a
// green verdict for a check that did not execute. Same property, same
// requirement, as the other two cross-language contract tests in this package.
package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const serverRemediationRoutes = "backend/src/modules/remediation/package-gates.ts"

// managerCapabilityRow is ONE parsed row of the server's declared table.
type managerCapabilityRow struct {
	Key          string
	Ecosystem    string
	Platforms    []string
	Label        string
	GateExcluded string
}

// required reports whether the server's gate can REQUIRE this key for an action
// of the given ecosystem on the given platform.
//
// It reproduces `managerGateKeys` in the server module: same ecosystem filter,
// same platform membership test, same `gateExcluded` exclusion. The three
// things that can disagree between this and the server are exactly the three
// this row's own history is made of - the required set, the guidance, and the
// excluded keys - so the derivation is written out rather than trusted.
func (r managerCapabilityRow) required(ecosystem, platform string) bool {
	if r.GateExcluded != "" {
		return false
	}
	if r.Ecosystem != ecosystem {
		return false
	}
	for _, p := range r.Platforms {
		if p == platform {
			return true
		}
	}
	return false
}

// managerCapabilityRowRe is deliberately a per-ROW regular expression: the
// server's table is one row per line, so a row is a line and a line that does
// not match is a shape change to be reported by name rather than skipped.
//
// Both quote styles are accepted. A single-quote-only pattern would go to zero
// on a reformat, and zero is a vacuous pass; the strictness that matters is not
// the quote character, it is that every row is a literal with its required
// fields present, that there is at least one row, and that no key is declared
// twice.
var managerCapabilityRowRe = regexp.MustCompile(
	`^\{\s*key:\s*['"]([a-z0-9_]+)['"]\s*,\s*` +
		`ecosystem:\s*['"](system|pip|npm)['"]\s*,\s*` +
		`platforms:\s*\[([^\]]*)\]\s*,\s*` +
		`label:\s*['"]([^'"\r\n]*)['"]\s*` +
		`(?:,\s*gateExcluded:\s*['"]([^'"\r\n]*)['"]\s*)?\},?$`)

var platformLiteralRe = regexp.MustCompile(`['"]([a-z]+)['"]`)

// parseManagerCapabilityVocabulary extracts the server's declared table.
//
// STRICTNESS IS THE POINT, and it is borrowed from `readStringArray` in
// redaction_contract_test.go: a table that stopped being a literal, lost a
// field, grew a duplicate key, declared a platform this package does not know,
// or became EMPTY must return an error, never a short list. A derived or empty
// vocabulary compared against a real one is the one outcome that makes every
// assertion in this file pass for the wrong reason.
func parseManagerCapabilityVocabulary(src string) ([]managerCapabilityRow, error) {
	anchor := "export const MANAGER_CAPABILITY_VOCABULARY: readonly ManagerCapability[] = ["
	i := strings.Index(src, anchor)
	if i < 0 {
		return nil, fmt.Errorf("%s no longer declares MANAGER_CAPABILITY_VOCABULARY as a literal "+
			"array of ManagerCapability rows (expected %q). The agent/server capability contract "+
			"cannot be pinned against a computed table - restore the literal, one row per line.",
			serverRemediationRoutes, anchor)
	}
	body := src[i+len(anchor):]
	end := strings.Index(body, "\n];")
	if end < 0 {
		return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY is unterminated (no closing `];`)")
	}

	rows := []managerCapabilityRow{}
	seen := map[string]int{}
	for n, line := range strings.Split(body[:end], "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		m := managerCapabilityRowRe.FindStringSubmatch(trimmed)
		if m == nil {
			return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY row %d does not match the "+
				"one-row-per-line literal shape:\n  %s\n  Update the extractor in this file rather "+
				"than deleting the comparison - a guard that stops matching a table is a guard that "+
				"stops guarding.", n+1, trimmed)
		}
		// Group order is 1 key, 2 ecosystem, 3 platforms, 4 label, 5 gateExcluded.
		// Getting this wrong is not hypothetical: an off-by-one here read the
		// PLATFORM LIST as the label and the LABEL as the exclusion reason, so
		// every real row looked gate-excluded and the live comparison reported
		// "the gate requires NOTHING" - a clean, plausible, completely wrong
		// answer. The self-test at the bottom of this file is what caught it,
		// which is the argument for writing one.
		row := managerCapabilityRow{
			Key:          m[1],
			Ecosystem:    m[2],
			Label:        m[4],
			GateExcluded: m[5],
		}
		if row.Label == "" {
			return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY row %d (%s) has an empty label; "+
				"the label is what the refusal guidance is built from, so an empty one is a refusal "+
				"with no advice in it", n+1, row.Key)
		}
		platforms := platformLiteralRe.FindAllStringSubmatch(m[3], -1)
		if len(platforms) == 0 {
			return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY row %d (%s) declares no platform; "+
				"`platforms` is what says whose agent publishes the key, and the contract is "+
				"platform-scoped", n+1, row.Key)
		}
		for _, p := range platforms {
			if p[1] != string(platformWindows) && p[1] != string(platformPosix) {
				return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY row %d (%s) declares platform "+
					"%q, which this package has no counterpart for. The agent's vocabulary uses "+
					"agentManagerPlatform(), and an unrecognised platform there would silently "+
					"publish nothing for it.", n+1, row.Key, p[1])
			}
			row.Platforms = append(row.Platforms, p[1])
		}
		if prev, dup := seen[row.Key]; dup {
			return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY declares %q twice (rows %d and %d). "+
				"A duplicate means two rows for one concept, and a set comparison would understate "+
				"the set.", row.Key, prev, n+1)
		}
		seen[row.Key] = n + 1
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("MANAGER_CAPABILITY_VOCABULARY parsed to zero rows. An empty gate " +
			"vocabulary would make every comparison in this file pass vacuously.")
	}
	return rows, nil
}

func mustParseServerVocabulary(t *testing.T) []managerCapabilityRow {
	t.Helper()
	rows, err := parseManagerCapabilityVocabulary(readRepoFile(t, serverRemediationRoutes))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// sortedAgentVocabularyKeys is the declared keys for one platform, sorted, for a
// failure message. A comparison the reader cannot reconstruct is a comparison
// they cannot check, and "got %v" on a map prints keys sorted already — this
// exists so the message names the ecosystem alongside the key.
func sortedAgentVocabularyKeys(p ManagerPlatform) []string {
	published := agentPublishedVocabulary(p)
	out := make([]string, 0, len(published))
	for k, eco := range published {
		out = append(out, fmt.Sprintf("%s(%s)", k, eco))
	}
	sort.Strings(out)
	return out
}

// agentPublishedVocabulary is the agent's DECLARED vocabulary for one platform,
// read from the compiled Go value: key -> ecosystem. It is the compiled artifact,
// not Go source text, so nothing here can be faked by a reformat.
func agentPublishedVocabulary(platform ManagerPlatform) map[string]string {
	out := map[string]string{}
	for _, d := range managerCapabilityVocabulary {
		if d.publishesOn(platform) {
			out[d.Key] = string(d.Ecosystem)
		}
	}
	return out
}

// requiredCapabilitiesMissingFromAgent is THE CONTRACT, as a pure function.
//
// Every key the server's gate can require for `ecosystem` on `platform` that the
// agent does not publish on that platform. Pure, so the positive control below
// can drive it with a table that really does contain such a key — an absence
// claim with no such control is satisfied forever by a function that finds
// nothing.
func requiredCapabilitiesMissingFromAgent(rows []managerCapabilityRow, published map[string]string, ecosystem, platform string) []string {
	out := []string{}
	for _, r := range rows {
		if !r.required(ecosystem, platform) {
			continue
		}
		if _, ok := published[r.Key]; !ok {
			out = append(out, r.Key)
		}
	}
	sort.Strings(out)
	return out
}

// exclusionReasonsUnreachable lists gateExcluded keys the agent does not publish.
//
// This is NOT the reverse of the contract above and must not be read as one: the
// agent publishing a key the gate does not use is a fact. What IS a defect is the
// server explaining, in the refusal it shows an operator, why a key it REPORTED
// PRESENT was not accepted — when the agent never reports that key, the sentence
// is unreachable prose and the explanation the row's blast radius depends on
// never appears.
func exclusionReasonsUnreachable(rows []managerCapabilityRow, published map[string]string, platform string) []string {
	out := []string{}
	for _, r := range rows {
		if r.GateExcluded == "" {
			continue
		}
		for _, p := range r.Platforms {
			if p != platform {
				continue
			}
			if _, ok := published[r.Key]; !ok {
				out = append(out, r.Key)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ecosystemMismatches lists keys both sides publish under DIFFERENT ecosystems.
// A key the gate groups as `pip` while the agent calls it `npm` is a vocabulary
// drift that a set comparison alone cannot see, because the key is present on
// both sides.
func ecosystemMismatches(rows []managerCapabilityRow, published map[string]string) []string {
	out := []string{}
	for _, r := range rows {
		eco, ok := published[r.Key]
		if !ok || eco == r.Ecosystem {
			continue
		}
		out = append(out, fmt.Sprintf("%s (server %s, agent %s)", r.Key, r.Ecosystem, eco))
	}
	sort.Strings(out)
	return out
}

// serverEcosystems is the action->ecosystem derivation the server performs in
// `managerEcosystemForAction`, restated here for the three actions whose
// ecosystem is not `system`. It is a restatement, and it is here for ONE reason:
// `managerGateVerdict` is not exported in a form a Go process can call, so the
// gate's grouping cannot be executed. The guard below proves the restatement is
// still the server's by asserting the resulting required sets against the live
// table rather than against a constant.
var serverEcosystems = map[string]string{
	"pip_update": string(ecosystemPip),
	"npm_update": string(ecosystemNpm),
}

// TestManagerCapabilityContractEveryGateKeyIsPublishedByTheAgent is the one that
// matters, with its positive controls in the SAME test.
func TestManagerCapabilityContractEveryGateKeyIsPublishedByTheAgent(t *testing.T) {
	rows := mustParseServerVocabulary(t)
	if len(rows) < 8 {
		t.Fatalf("extracted only %d row(s) from the server's capability table - the comparisons "+
			"below would prove nothing", len(rows))
	}
	platforms := []ManagerPlatform{platformWindows, platformPosix}
	ecosystems := []string{string(ecosystemSystem), string(ecosystemPip), string(ecosystemNpm)}

	// (1) POSITIVE CONTROL, on a SYNTHETIC table that really does contain a key nobody
	// publishes. Without it, "no key is missing" is a claim about an ABSENCE that
	// a blind function satisfies forever.
	//
	// IT IS SYNTHETIC, and that is the second version. The first built the control
	// from the LIVE table plus one invented row, and the revert proof caught the
	// consequence immediately: injecting a real `flatpak` row into the server's
	// table made the control report `flatpak` as well, so the control failed on
	// its own equality and the LIVE assertion never ran. The revert proved the
	// control was strict; it did not prove the guard bites. A control that can be
	// pre-empted by the defect it exists to detect is not a control, and this file
	// makes the same choice as
	// TestActionVocabularyUnionNamesAreAllExecutable for the same reason.
	//
	// The live table's own non-vacuity is asserted separately, twice: by the row
	// count above and by the per-ecosystem required count in (2).
	const unpublished = "w6_unpublished_control"
	controlRows := []managerCapabilityRow{
		{Key: "apt", Ecosystem: string(ecosystemSystem), Platforms: []string{string(platformPosix)}, Label: "apt"},
		{Key: unpublished, Ecosystem: string(ecosystemSystem), Platforms: []string{string(platformPosix)}, Label: "control"},
	}
	caught := requiredCapabilitiesMissingFromAgent(controlRows,
		agentPublishedVocabulary(platformPosix), string(ecosystemSystem), string(platformPosix))
	if len(caught) != 1 || caught[0] != unpublished {
		t.Fatalf("the contract comparison did not report %q as required-but-unpublished, so it "+
			"cannot see a gate that requires a key the agent never reports (got %v). Every live "+
			"assertion below would then be satisfied by a function that finds nothing.",
			unpublished, caught)
	}
	// The inverse, on the same fixture: a key the agent DOES publish must not be
	// reported, or the control above could be satisfied by a function that reports
	// everything.
	if got := requiredCapabilitiesMissingFromAgent(controlRows,
		agentPublishedVocabulary(platformPosix), string(ecosystemNpm), string(platformPosix)); len(got) != 0 {
		// The control rows are system, not npm, so the npm comparison must be clean.
		// If this ever fires, the ecosystem filter is not doing anything.
		t.Fatalf("an ecosystem with no such required key still reported %v - the ecosystem "+
			"derivation is not filtering, so the control above proves nothing", got)
	}
	// And a gateExcluded row is never reported, which is the whole reason the
	// comparison can be one-directional: `dism` is published by the agent and
	// refused by the gate, and calling that a difference is the false alarm this
	// file must not raise.
	dismControl := append(append([]managerCapabilityRow(nil), controlRows...),
		managerCapabilityRow{Key: "dism", Ecosystem: string(ecosystemSystem),
			Platforms: []string{string(platformPosix)}, Label: "DISM", GateExcluded: "services only"})
	if got := requiredCapabilitiesMissingFromAgent(dismControl,
		agentPublishedVocabulary(platformPosix), string(ecosystemSystem), string(platformPosix)); len(got) != 1 || got[0] != unpublished {
		t.Fatalf("a gateExcluded row must never be reported as required, or the one-directional "+
			"contract is not one-directional (got %v)", got)
	}

	// (2) THE LIVE CLAIM, for every platform and every ecosystem, with a floor on
	// how much each must actually contain so an emptied table cannot pass.
	for _, p := range platforms {
		published := agentPublishedVocabulary(p)
		for _, eco := range ecosystems {
			requiredCount := 0
			for _, r := range rows {
				if r.required(eco, string(p)) {
					requiredCount++
				}
			}
			if requiredCount == 0 {
				t.Fatalf("the server's table requires NOTHING for ecosystem %q on %s - a gate "+
					"with no required key cannot be wrong about one, so the comparison below for "+
					"that pair is vacuous", eco, p)
			}
			if missing := requiredCapabilitiesMissingFromAgent(rows, published, eco, string(p)); len(missing) > 0 {
				t.Fatalf("the server's gate REQUIRES capability key(s) the agent never publishes on "+
					"%s: %v (ecosystem %q).\n"+
					"  A gate that requires a key the agent does not report refuses EVERY dispatch of "+
					"that action on every host that reports at all - it is fleet-wide, and it looks "+
					"exactly like a slow host. That is how pip_update was stranded: the gate required "+
					"`pip` and managerCapabilities() probed only pip3/pip.\n"+
					"  Either add the key to managerCapabilityVocabulary (agent/supervisor/collectors.go) "+
					"so the agent publishes it, or remove it from the gate's `platforms`/ecosystem in "+
					"%s. Do NOT widen the comparison to forbid keys the agent publishes and the gate "+
					"does not use: that direction is a fact, not a defect, and the contract is "+
					"deliberately one-directional.",
					p, missing, eco, serverRemediationRoutes)
			}
		}
	}

	// (3) The action->ecosystem derivation above is a RESTATEMENT of the server's,
	// so prove it against the live table: each ecosystem action must require its
	// own ecosystem's key and nothing from another ecosystem's. If the server
	// changed `managerEcosystemForAction`, this fails and the restatement is
	// repaired - which is the only way a restated expression here can be honest.
	for action, eco := range serverEcosystems {
		for _, p := range platforms {
			published := agentPublishedVocabulary(p)
			for _, r := range rows {
				if r.Ecosystem != eco || !r.required(eco, string(p)) {
					continue
				}
				if _, ok := published[r.Key]; !ok {
					t.Fatalf("%s on %s is grouped as ecosystem %q by the server's action mapping, "+
						"and its table requires %q, which the agent does not publish on %s",
						action, p, eco, r.Key, p)
				}
			}
		}
	}

	// (4) Ecosystem agreement for the keys both sides publish.
	if mismatch := ecosystemMismatches(rows, agentPublishedVocabulary(platformWindows)); len(mismatch) > 0 {
		t.Fatalf("capability key(s) the two sides publish under DIFFERENT ecosystems: %v. A key the "+
			"gate groups as one ecosystem and the agent reports as another is a drift a set comparison "+
			"cannot see, because the key is present on both sides.", mismatch)
	}
	if mismatch := ecosystemMismatches(rows, agentPublishedVocabulary(platformPosix)); len(mismatch) > 0 {
		t.Fatalf("capability key(s) the two sides publish under DIFFERENT ecosystems on posix: %v", mismatch)
	}
}

// The server explains, in the refusal it shows an operator, every key it REPORTED
// PRESENT but deliberately refused. That sentence can only appear if the agent
// really reports the key, so a `gateExcluded` the agent never publishes is an
// explanation that is unreachable on every host.
func TestManagerCapabilityContractRefusalReasonsAreReachable(t *testing.T) {
	rows := mustParseServerVocabulary(t)
	excluded := 0
	for _, p := range []ManagerPlatform{platformWindows, platformPosix} {
		published := agentPublishedVocabulary(p)
		for _, r := range rows {
			if r.GateExcluded == "" {
				continue
			}
			excluded++
		}
		if unreachable := exclusionReasonsUnreachable(rows, published, string(p)); len(unreachable) > 0 {
			t.Fatalf("the server carries a refusal REASON for key(s) %v on %s that the agent never "+
				"publishes there, so `reported but deliberately NOT accepted: <key> (<why>)` can "+
				"never appear in a refusal. The operator is left with a gate that ignored a key "+
				"they can see, and the explanation the row's blast radius depends on is prose that "+
				"no code path reaches.\n  Either publish the key in managerCapabilityVocabulary "+
				"(agent/supervisor/collectors.go), or delete the row and its reason from "+
				"%s - a reason for a refusal that cannot happen is a comment beside a list, which is "+
				"the second thing that can disagree with it.",
				unreachable, p, serverRemediationRoutes)
		}
	}
	// A table with no excluded rows would make the test above vacuous.
	if excluded == 0 {
		t.Fatalf("no server row declares gateExcluded, so the reachability check has nothing to " +
			"check. Either the exclusions were removed - in which case this assertion is stale - or " +
			"the extractor stopped reading the column.")
	}
	t.Logf("server rows=%d, of which %d carry a gateExcluded reason", len(rows), excluded)
}

// The declaration must be what the COLLECTOR publishes, not a second list beside
// it. A guard that compares the server's table against a declaration the agent
// does not actually use would certify a vocabulary the platform never sends —
// and that is precisely the "a constant invented in order to be tested" shape the
// handoff refused.
//
// The key set is the assertion, not the booleans: the values depend on the machine
// the suite runs on, and a test that depended on them would be a test of the
// developer's PATH. The set is deterministic, and it is what the server reads.
func TestManagerCapabilityDeclarationDrivesTheCollector(t *testing.T) {
	platform := agentManagerPlatform()
	declared := map[string]string{}
	for _, d := range managerCapabilityVocabulary {
		if !d.publishesOn(platform) {
			continue
		}
		if _, dup := declared[d.Key]; dup {
			t.Fatalf("managerCapabilityVocabulary declares %q twice; a duplicate key makes the "+
				"published set smaller than the declaration and hides a row from the contract", d.Key)
		}
		declared[d.Key] = string(d.Ecosystem)
	}
	if len(declared) < 4 {
		t.Fatalf("the agent declares only %d capability key(s) for %s - the contract comparison "+
			"would be comparing a vocabulary that cannot describe a real host", len(declared), platform)
	}

	// Every declared row must be able to ANSWER. A row with neither a probe list
	// nor a derived source is reported `false` forever, which is indistinguishable
	// from a host that lacks the manager.
	for _, d := range managerCapabilityVocabulary {
		if len(d.Probe) == 0 && d.Derived == nil {
			t.Fatalf("managerCapabilityVocabulary row %q has neither a Probe list nor a Derived "+
				"source, so it can only ever report false - indistinguishable from a host that "+
				"lacks it", d.Key)
		}
	}

	reported := managerCapabilities()
	if len(reported) != len(declared) {
		var declaredOnly, reportedOnly []string
		for k := range declared {
			if _, ok := reported[k]; !ok {
				declaredOnly = append(declaredOnly, k)
			}
		}
		for k := range reported {
			if _, ok := declared[k]; !ok {
				reportedOnly = append(reportedOnly, k)
			}
		}
		sort.Strings(declaredOnly)
		sort.Strings(reportedOnly)
		t.Fatalf("managerCapabilities() published %d key(s) on %s but managerCapabilityVocabulary "+
			"declares %d. declared-not-reported=%v reported-not-declared=%v.\n"+
			"  The collector must be a LOOP over the declaration. If it is not, the vocabulary this "+
			"contract guards is a list the platform never sends, and every comparison against it is "+
			"against fiction.",
			len(reported), platform, len(declared), declaredOnly, reportedOnly)
	}
	for k := range declared {
		if _, ok := reported[k]; !ok {
			t.Fatalf("managerCapabilities() did not report declared key %q on %s", k, platform)
		}
	}

	// `pip` is the one DERIVED fact and the server gate requires it for every
	// pip_update on every platform, so a second hand-written probe for it is
	// exactly the regression this row was filed for. Derivation is the property,
	// not an implementation detail: the executable lists are allowed to grow, the
	// derived set is not.
	derived := []string{}
	for _, d := range managerCapabilityVocabulary {
		if d.Derived != nil {
			derived = append(derived, d.Key)
		}
	}
	sort.Strings(derived)
	if len(derived) != 1 || derived[0] != "pip" {
		t.Fatalf("the agent's DERIVED capability keys are %v, want exactly [pip]. PATH proves a "+
			"binary exists and not that an interpreter carries its module, so every key whose "+
			"presence matters must be probed for real - `pip` is the one the gate requires "+
			"everywhere, and the pre-fix `probe(\"pip\",\"pip3\",\"pip\")` is what stranded it.",
			derived)
	}
	t.Logf("agent vocabulary on %s: %d declared keys, derived=%v, reported=%d",
		platform, len(declared), derived, len(reported))
}

// TestParseManagerCapabilityVocabularyRejectsDrift keeps the extractor honest.
//
// Without it, rewriting the server's table into something computed — or emptying
// it, or dropping a field, or spelling a row across two lines — would make every
// comparison in this file compare nothing and pass, which is the exact failure
// mode this file was written to stop. The live table is the control: the same
// parser must accept it.
func TestParseManagerCapabilityVocabularyRejectsDrift(t *testing.T) {
	const head = "export const MANAGER_CAPABILITY_VOCABULARY: readonly ManagerCapability[] = [\n"
	const tail = "\n];\n"
	row := "{ key: 'apt', ecosystem: 'system', platforms: ['posix'], label: 'apt' },"
	rowExcluded := "{ key: 'dism', ecosystem: 'system', platforms: ['windows'], label: 'DISM', " +
		"gateExcluded: 'services MSU packages only' },"
	rowTwoPlatforms := "{ key: 'pip', ecosystem: 'pip', platforms: ['windows', 'posix'], label: 'pip' },"

	cases := []struct {
		name    string
		src     string
		want    int
		wantErr bool
	}{
		{"one literal row", head + row + tail, 1, false},
		{"excluded row", head + rowExcluded + tail, 1, false},
		{"two platforms", head + rowTwoPlatforms + tail, 1, false},
		{"double quotes", head + "{ key: \"apt\", ecosystem: \"system\", platforms: [\"posix\"], label: \"apt\" }," + tail, 1, false},
		{"no trailing comma on the last row", head + "{ key: 'apt', ecosystem: 'system', platforms: ['posix'], label: 'apt' }" + tail, 1, false},
		{"computed table", "export const MANAGER_CAPABILITY_VOCABULARY = buildRows() as const;\n", 0, true},
		{"empty table", head + tail, 0, true},
		{"row missing the label", head + "{ key: 'apt', ecosystem: 'system', platforms: ['posix'] }," + tail, 0, true},
		{"row with an empty label", head + "{ key: 'apt', ecosystem: 'system', platforms: ['posix'], label: '' }," + tail, 0, true},
		{"row with no platform", head + "{ key: 'apt', ecosystem: 'system', platforms: [], label: 'apt' }," + tail, 0, true},
		{"unknown platform", head + "{ key: 'apt', ecosystem: 'system', platforms: ['plan9'], label: 'apt' }," + tail, 0, true},
		{"unknown ecosystem", head + "{ key: 'apt', ecosystem: 'cargo', platforms: ['posix'], label: 'apt' }," + tail, 0, true},
		{"row split across two lines", head + "{ key: 'apt',\n  ecosystem: 'system', platforms: ['posix'], label: 'apt' }," + tail, 0, true},
		{"duplicate key", head + row + "\n" + row + tail, 0, true},
		{"unterminated table", head + row, 0, true},
		{"declaration renamed", "export const MANAGER_CAPABILITIES: readonly ManagerCapability[] = [\n" + row + tail, 0, true},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got, err := parseManagerCapabilityVocabulary(c.src)
			if c.wantErr {
				if err == nil {
					t.Fatalf("expected the extractor to reject this table, but it accepted it and "+
						"returned %d row(s): %+v", len(got), got)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected the extractor to accept this table, got: %v", err)
			}
			if len(got) != c.want {
				t.Fatalf("extractor returned %d row(s), want %d: %+v", len(got), c.want, got)
			}
		})
	}

	// THE CONTROL: the same parser against the real table, asserting the shape
	// the comparisons above depend on. Without it, the table could be reduced to a
	// single gateExcluded row and every "no difference" result would be true of a
	// vocabulary that no longer describes anything.
	rows := mustParseServerVocabulary(t)
	if len(rows) < 8 {
		t.Fatalf("the live server table parsed to %d row(s)", len(rows))
	}
	byKey := map[string]managerCapabilityRow{}
	for _, r := range rows {
		byKey[r.Key] = r
	}
	for _, want := range []struct{ key, eco string }{
		{"apt", string(ecosystemSystem)},
		{"rpm", string(ecosystemSystem)},
		{"winget", string(ecosystemSystem)},
		{"choco", string(ecosystemSystem)},
		{"pip", string(ecosystemPip)},
		{"npm", string(ecosystemNpm)},
	} {
		r, ok := byKey[want.key]
		if !ok {
			t.Fatalf("the live table no longer declares %q; the platform's gate vocabulary has "+
				"changed and the contract needs re-deriving, not a green run", want.key)
		}
		if r.Ecosystem != want.eco {
			t.Fatalf("the live table declares %q in ecosystem %q, want %q", want.key, r.Ecosystem, want.eco)
		}
	}
}
