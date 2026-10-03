package main

// AG-016 — reboot-required semantics must be a STRUCTURED, machine-readable
// result, not prose the agent flattens away.
//
// The defect being pinned here is an ABSENCE, and specifically the kind this
// repo has been bitten by repeatedly: a verdict derived from something that
// could not happen. `execute()` computed the signed field as
// `rebootRequired := exitCode == 3010`, while `wusaExitCode()` mapped 3010 to 0
// one layer up, and the WUA PowerShell program printed a reboot line and then
// exited 0. So for every WUSA and every WUA install the field was structurally
// FALSE — not "wrong on some hosts" but unreachable — and the server
// (`rebootRequired = exitCode === 3010`) recorded "no pending reboot" for a
// patch that had not taken effect yet.
//
// Every negative claim below is paired with a positive control in the SAME
// test: the marker is only honoured when a real WUA run actually produced it,
// and the structured field is only asserted true after proving that a plain
// success is still reported as NOT needing a reboot.

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// wusaSuccessWithReboot and wusaSuccessWithoutReboot are the exit codes a real
// `wusa /quiet /norestart` returns. 3010 is documented by Microsoft as
// ERROR_SUCCESS_REBOOT_REQUIRED: the package installed, the change is not live
// until the host restarts.
func TestWusaExitCodePreservesRebootRequired(t *testing.T) {
	// THE CLAIM. Pre-fix this returned 0, which is what made the signed
	// rebootRequired field unreachable.
	code, note := wusaExitCode(3010)
	if code != 3010 {
		t.Fatalf("a reboot-required install must stay machine-readable 3010, got %d (the pre-fix build returned 0 and the signed rebootRequired field could never be true)", code)
	}
	if !strings.Contains(note, "REBOOT REQUIRED") {
		t.Fatalf("the human note must survive alongside the code, got %q", note)
	}

	// POSITIVE CONTROL: the function still discriminates. A clean success and a
	// genuine failure must both pass through untouched, or the assertion above
	// would also be satisfied by a function that returns 3010 for everything.
	if got, gotNote := wusaExitCode(0); got != 0 || gotNote != "" {
		t.Fatalf("exit 0 must stay 0 with no reboot note, got (%d, %q)", got, gotNote)
	}
	if got, gotNote := wusaExitCode(1); got != 1 || gotNote != "" {
		t.Fatalf("a genuine failure must pass through unchanged, got (%d, %q)", got, gotNote)
	}
	if got, gotNote := wusaExitCode(2359300); got != 2359300 || gotNote != "" {
		t.Fatalf("an unrelated installer failure must pass through unchanged, got (%d, %q)", got, gotNote)
	}
}

// The 3010 contract is a SUCCESS, and the arms that gate on "did it install"
// must agree with the arm that reports it. Pre-fix these were two independent
// spellings of the same predicate, which is how the msi cleanup and the DISM
// retry gate drifted from the result contract.
func TestRebootRequiredIsASuccessNotAFailure(t *testing.T) {
	if !isRebootSuccess(3010) {
		t.Fatal("3010 must count as an install that succeeded (rebooting fleet hosts is the operator's call)")
	}
	if !isRebootSuccess(0) {
		t.Fatal("0 must count as a success")
	}
	if isRebootSuccess(1) || isRebootSuccess(7) || isRebootSuccess(2359300) {
		t.Fatal("a real failure must never be read as a success")
	}
	if !rebootRequiredFor(3010) || rebootRequiredFor(0) {
		t.Fatalf("rebootRequired must be true for exactly one code: got 3010=%v 0=%v", rebootRequiredFor(3010), rebootRequiredFor(0))
	}
}

// wuaOutcome is the promotion of the COM installer's RebootRequired fact into
// the exit code the platform already understands. The pre-fix build printed the
// line and exited 0, so the fact existed only in prose.
func TestWuaOutcomePromotesRebootMarkerToExitCode(t *testing.T) {
	// Real shape of the PowerShell output: a successful WUA install
	// (ResultCode 2 = succeeded) that reports RebootRequired.
	rebootOut := strings.Join([]string{
		"found: 1",
		"queued: Security Update for Windows (KB5031356)",
		"queued count: 1",
		"wua_result: 2 rebootRequired: True",
		"item[0]: rc=2 hresult=0x00000000 title=Security Update for Windows (KB5031356)",
		"wua_reboot_required",
		"wua_install_ok",
	}, "\r\n")

	code, note := wuaOutcome(rebootOut, 0)
	if code != 3010 {
		t.Fatalf("a WUA install that reports RebootRequired must exit 3010, got %d (pre-fix: the marker was printed and the code stayed 0)", code)
	}
	if !strings.Contains(note, "REBOOT REQUIRED") {
		t.Fatalf("the reboot note must be derived from the one wording, got %q", note)
	}

	// POSITIVE CONTROL 1: the same run WITHOUT the marker stays a plain
	// success. Without this, "always return 3010" would pass the test above.
	cleanOut := strings.Join([]string{
		"queued count: 1",
		"wua_result: 2 rebootRequired: False",
		"wua_install_ok",
	}, "\r\n")
	if got, _ := wuaOutcome(cleanOut, 0); got != 0 {
		t.Fatalf("a WUA install with no pending reboot must stay 0, got %d", got)
	}

	// POSITIVE CONTROL 2: prose NEVER upgrades a real failure. A title or an
	// installer message that merely contains the marker word must not turn a
	// failed install into a success.
	failedOut := strings.Join([]string{
		"wua_result: 4 rebootRequired: True",
		"wua_reboot_required",
	}, "\r\n")
	if got, _ := wuaOutcome(failedOut, 1); got != 1 {
		t.Fatalf("a failed WUA install must stay failed whatever its output says, got %d", got)
	}
	// ...and the marker must be a WHOLE LINE, not a substring: an update titled
	// "Fix wua_reboot_required handling" is not a pending reboot.
	titleOut := "queued: Fix wua_reboot_required handling in the agent\nwua_install_ok"
	if got, _ := wuaOutcome(titleOut, 0); got != 0 {
		t.Fatalf("the marker must match a whole line, not a substring of an update title; got %d", got)
	}

	// The no-applicable path is a distinct refusal (exit 7) and must survive.
	if got, _ := wuaOutcome("wua_no_applicable", 7); got != 7 {
		t.Fatalf("wua_no_applicable must stay exit 7, got %d", got)
	}
}

// The whole point of preserving the code is that it reaches the platform as a
// SIGNED field. This drives the real signing path with a real Ed25519 key and
// reads the canonical bytes a device signs and the server re-derives, so the
// assertion is about the bytes on the wire rather than about a variable in a
// function body.
func TestRebootRequiredReachesTheSignedProof(t *testing.T) {
	// A wusa 3010 result, as execute() derives it: the installer code survives
	// normalization and then becomes the signed flag.
	installerCode, _ := wusaExitCode(rebootRequiredExitCode)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)

	command := CommandEnvelopeV1{
		TaskID:   "task-ag016",
		DeviceID: "device-ag016",
		TenantID: "tenant-ag016",
		Action:   "patch_install",
		Nonce:    "nonce-ag016",
	}
	proof := ResultProofV1{
		TaskID:         command.TaskID,
		DeviceID:       command.DeviceID,
		TenantID:       command.TenantID,
		Action:         command.Action,
		Nonce:          command.Nonce,
		ResultKind:     ResultKindExecution,
		Simulated:      false,
		ExitCode:       installerCode,
		RawExitCode:    installerCode,
		RebootRequired: rebootRequiredFor(installerCode),
		CompletedAt:    "2026-09-28T00:00:00.000Z",
	}
	canonical := string(canonicalResultProofBytes(proof, command.Nonce))
	if !strings.Contains(canonical, "rebootRequired=true\n") {
		t.Fatalf("a 3010 install must sign rebootRequired=true; canonical bytes were:\n%s", canonical)
	}
	// exitCode AND rawExitCode carry the installer code, so the platform can
	// still read the raw installer result the row asks to be kept separately.
	if !strings.Contains(canonical, "exitCode=3010\n") || !strings.Contains(canonical, "rawExitCode=3010\n") {
		t.Fatalf("the installer code must survive into the signed proof; canonical bytes were:\n%s", canonical)
	}
	signed := signResultProof(proof, command.Nonce, privateKey)
	if err := verifyResultProof(signed, command, publicKey); err != nil {
		t.Fatalf("the signed reboot-required proof must verify: %v", err)
	}

	// POSITIVE CONTROL: a clean success signs rebootRequired=false, so the
	// assertion above is not satisfied by a proof that always claims a reboot.
	clean := proof
	clean.ExitCode = 0
	clean.RawExitCode = 0
	clean.RebootRequired = rebootRequiredFor(0)
	if got := string(canonicalResultProofBytes(clean, command.Nonce)); !strings.Contains(got, "rebootRequired=false\n") {
		t.Fatalf("a clean install must sign rebootRequired=false; canonical bytes were:\n%s", got)
	}
}
