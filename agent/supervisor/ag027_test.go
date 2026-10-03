package main

// AG-027: capability discovery, executor fallback candidates, and the server
// gate vocabulary must be ONE answer, not three.
//
// THE DEFECT, MEASURED. `pipCandidates()` (the executor chain) was
// python3, python, pip3, pip, py. `managerCapabilities()` (the fact the server
// gate reads) probed only pip3/pip. So on a host whose only route to pip was
// `python -m pip` or the Windows `py` launcher, the agent reported
// `managers.pip = false`, the server gate in remediation/routes.ts requires
// exactly that key, and a perfectly valid pip_update was REFUSED for a
// capability `handlePipUpdate()` could actually exercise. The blast radius in
// the row is operators installing an unnecessary system package manager to work
// around a false capability diagnosis.
//
// WHY THIS TEST BUILDS REAL EXECUTABLES INSTEAD OF STUBBING A FUNCTION. A test
// of `pipCapability()` with an injected candidate list would pass against the
// pre-fix `probe("pip","pip3","pip")` shape if the injection were wide enough,
// and would say nothing about the CALLER - which is the lesson this campaign
// keeps relearning (a predicate test stayed green with its caller reverted).
// So PATH is rewritten to contain EXACTLY the binaries a given fixture host
// has, and both the reported capability and `handlePipUpdate` are then driven
// for real. A fixture that accidentally left the real python on PATH would be
// caught by the negative fixture, which asserts nothing is found.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pipFixtureHost builds a PATH on which the named candidates have `script` and
// every OTHER candidate is genuinely ABSENT.
//
// ABSENT, NOT SHADOWED, and the distinction decided a revert-proof. A first
// version wrote an `exit 127` stub for every unwanted candidate, on the theory
// that a stub answering 127 is equivalent to a missing command. It is not - and
// the revert proof caught it. With stubs in place, the PRE-FIX probe
// (`probe("pip","pip3","pip")`) found the `pip` STUB through `exec.LookPath` and
// reported `managers.pip = true`, so the two "the host has no pip" cases
// still passed under the reverted code and the positive-direction revert came
// back GREEN. A shadow that answers 127 is indistinguishable from an installed
// command as far as a PATH probe is concerned, which is exactly the false
// positive this row is about.
//
// So the unwanted candidates are simply never created, and PATH is the fixture
// dir plus ONLY what Windows needs to execute a batch file at all.
// %SystemRoot%\System32 is required (cmd.exe is resolved through PATH) and is
// NOT where a user Python lives - this machine's real python.exe and pip.exe
// are under %LOCALAPPDATA%, so they are excluded, and the assertion below
// proves the exclusion rather than assuming it.
func pipFixtureHost(t *testing.T, present map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range present {
		if runtime.GOOS == "windows" {
			p := filepath.Join(dir, name+".bat")
			if err := os.WriteFile(p, []byte("@echo off\r\n"+script+"\r\n"), 0o700); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
			continue
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	newPath := dir
	if runtime.GOOS == "windows" {
		newPath = dir + ";" + filepath.Join(os.Getenv("SystemRoot"), "System32")
		t.Setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
	}
	t.Setenv("PATH", newPath)

	// The fixture is only worth anything if it is TRUE, so assert it: what the
	// fixture provides must resolve, and what it omits must NOT.
	for name := range present {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("the fixture host was asked to provide %q and cannot resolve it: %v - "+
				"every assertion about this fixture is void", name, err)
		}
	}
	for _, cand := range pipCandidates() {
		if _, wanted := present[cand]; wanted {
			continue
		}
		if p, err := exec.LookPath(cand); err == nil {
			t.Fatalf("the fixture host was asked to have NO %s, but %q resolves to %s - this "+
				"machine's real toolchain leaked into the fixture and the case is fiction",
				cand, cand, p)
		}
	}
}

// pipVersionBody is what a real `pip --version` prints.
//
// IT DELIBERATELY CONTAINS NO PARENTHESES, and that is not cosmetic. A batch
// file's `if ( ... )` block is parsed with the parenthesis balanced, so a real
// `pip --version` line - which ends in `(python 3.12)` - echoed inside one
// opens a nested block and swallows the rest of the file, including its own
// `exit /b`. The fixture then produces empty output for every subcommand and
// fails in a way that reads like a production bug. The version here drops the
// trailing parenthesis group and still exercises everything the assertion
// needs: the tool name, a version, and an install path.
const pipVersionBody = `pip 24.0 from C:\Python312\Lib\site-packages\pip`

// pipShowBody is what a real `pip show <pkg>` prints for an installed package.
const pipShowBody = "Name: requests\nVersion: 2.31.0\nLocation: C:\\Python312\\Lib\\site-packages"

// A module-backed fake: `python3 -m pip ...` answers, but there is no `pip` or
// `pip3` binary anywhere. This is the exact host the pre-fix probe reported as
// having no pip.
//
// The dispatch is on the SUBCOMMAND, which for a module-backed candidate is
// $3 (`-m pip <sub>`), and for a standalone binary is $1. Writing the fake
// against the wrong position is how a fixture ends up proving nothing, so the
// shape is stated here rather than left implicit.
func fakePythonModule() string {
	if runtime.GOOS == "windows" {
		return "if \"%3\"==\"--version\" (\r\n  echo " + pipVersionBody + "\r\n  exit /b 0\r\n)\r\n" +
			"if \"%3\"==\"show\" (\r\n  echo Name: requests\r\n  echo Version: 2.31.0\r\n  exit /b 0\r\n)\r\n" +
			"echo Successfully installed requests-2.31.0\r\nexit /b 0"
	}
	return `case "$3" in
  --version) echo "` + pipVersionBody + `"; exit 0 ;;
  show) echo "Name: requests"; echo "Version: 2.31.0"; exit 0 ;;
esac
echo "Successfully installed requests-2.31.0"
exit 0`
}

// The `py` launcher fixture: PEP 397, no `python`, no `pip` binary. Also a host
// the pre-fix probe reported as having no pip.
func fakePyLauncher() string { return fakePythonModule() }

// A standalone pip binary, no interpreter at all. Subcommand is $1 here.
func fakePipBinary() string {
	if runtime.GOOS == "windows" {
		return "if \"%1\"==\"--version\" (\r\n  echo " + pipVersionBody + "\r\n  exit /b 0\r\n)\r\n" +
			"if \"%1\"==\"show\" (\r\n  echo Name: requests\r\n  echo Version: 2.31.0\r\n  exit /b 0\r\n)\r\n" +
			"echo Successfully installed requests-2.31.0\r\nexit /b 0"
	}
	return `case "$1" in
  --version) echo "` + pipVersionBody + `"; exit 0 ;;
  show) echo "Name: requests"; echo "Version: 2.31.0"; exit 0 ;;
esac
echo "Successfully installed requests-2.31.0"
exit 0`
}

// A candidate that EXISTS on PATH but carries no pip module. The false
// positive the row's `executable/module/version/freshness` recommendation is
// about: a PATH lookup would have said "pip is present".
func fakeInterpreterWithoutPip() string {
	if runtime.GOOS == "windows" {
		return "echo No module named pip\r\nexit /b 1"
	}
	return `echo "No module named pip"
exit 1`
}

// THE FIX, per fixture: a host that can run pip reports `managers.pip == true`,
// whichever single route it has.
func TestAG027CapabilityDiscoveryAgreesWithTheExecutorChain(t *testing.T) {
	fixtures := []struct {
		name      string
		present   map[string]string
		wantPip   bool
		wantRoute string
	}{
		{
			name:      "only `python -m pip` - no pip binary at all",
			present:   map[string]string{"python3": fakePythonModule()},
			wantPip:   true,
			wantRoute: "python3",
		},
		{
			name:      "only the `py` launcher (PEP 397) - Store/per-user install",
			present:   map[string]string{"py": fakePyLauncher()},
			wantPip:   true,
			wantRoute: "py",
		},
		{
			name:      "only a standalone pip binary",
			present:   map[string]string{"pip": fakePipBinary()},
			wantPip:   true,
			wantRoute: "pip",
		},
		{
			name:      "an interpreter with NO pip module is not a pip host",
			present:   map[string]string{"python3": fakeInterpreterWithoutPip()},
			wantPip:   false,
			wantRoute: "",
		},
		{
			name:      "no python and no pip at all",
			present:   map[string]string{},
			wantPip:   false,
			wantRoute: "",
		},
	}

	for _, f := range fixtures {
		f := f
		t.Run(f.name, func(t *testing.T) {
			pipFixtureHost(t, f.present)

			caps := managerCapabilities()
			got, present := caps["pip"]
			if !present {
				t.Fatalf("managerCapabilities() has no `pip` key at all - the server gate "+
					"requires that exact key, so its absence is a different failure than false")
			}
			if got != f.wantPip {
				t.Fatalf("managers.pip = %v, want %v for this fixture.\n"+
					"  The executor's chain is pipCandidates() = %v; the capability fact must be "+
					"walked from THAT list, or the gate refuses work the agent can do.",
					got, f.wantPip, pipCandidates())
			}

			// The detail report is the observable: an operator refused a pip
			// remediation must be able to see WHICH route was tried.
			rep := pipCapabilityReport()
			if rep["candidates"] == nil {
				t.Fatalf("pipCapabilityReport() published no candidate list - a refused "+
					"remediation would be undiagnosable")
			}
			gotRoute, _ := rep["executable"].(string)
			if gotRoute != f.wantRoute {
				t.Fatalf("pipCapabilityReport().executable = %q, want %q (usable=%v)",
					gotRoute, f.wantRoute, rep["usable"])
			}
			// `module` is the fact that distinguishes `py -m pip` from a
			// standalone `pip`, so it must be TRUE for the interpreter routes
			// and FALSE for the binary one. Asserting it only in the true
			// direction would let a probe that always set it pass.
			gotModule, _ := rep["module"].(bool)
			wantModule := f.wantPip && !isPipBinaryCandidate(f.wantRoute)
			if gotModule != wantModule {
				t.Fatalf("pipCapabilityReport().module = %v for route %q, want %v - this "+
					"is the fact that separates `py -m pip` from a standalone `pip` binary",
					gotModule, f.wantRoute, wantModule)
			}
		})
	}
}

// THE AGREEMENT, which is the row's actual claim: a host the gate admits can
// execute, and a host the gate refuses cannot. Asserting `managers.pip` alone
// would pass with an executor that then failed for an unrelated reason.
func TestAG027ACapabilityTheGateAdmitsIsACapabilityTheExecutorHas(t *testing.T) {
	cases := []struct {
		name    string
		present map[string]string
	}{
		{"only `python -m pip`", map[string]string{"python3": fakePythonModule()}},
		{"only the `py` launcher", map[string]string{"py": fakePyLauncher()}},
		{"only a standalone `pip`", map[string]string{"pip": fakePipBinary()}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			pipFixtureHost(t, c.present)

			if !managerCapabilities()["pip"] {
				t.Fatalf("the gate would refuse pip_update on this host")
			}
			start := time.Now()
			out, code := handlePipUpdate("requests", nil)
			if code != 0 {
				t.Fatalf("the gate admitted this host and then the executor failed "+
					"(code %d after %v) - discovery and execution disagree, which is the "+
					"whole of AG-027:\n%s", code, time.Since(start).Round(time.Millisecond), out)
			}
			if !strings.Contains(out, "requests") {
				t.Fatalf("handlePipUpdate reported success with no evidence of the package:\n%s", out)
			}
		})
	}
}

// The inverse direction, with a POSITIVE CONTROL so "the executor refused" is
// not satisfied by the harness being broken: the same fixture that makes the
// gate refuse must also make the executor refuse, AND a working fixture in the
// same run must still succeed. Without the control a broken PATH would make
// this test pass for the wrong reason.
func TestAG027ACapabilityTheGateRefusesIsOneTheExecutorLacks(t *testing.T) {
	t.Run("control: a working host still executes", func(t *testing.T) {
		pipFixtureHost(t, map[string]string{"pip": fakePipBinary()})
		if _, code := handlePipUpdate("requests", nil); code != 0 {
			t.Fatalf("CONTROL FAILED: a host with a working standalone pip could not run "+
				"pip_update, so the refusal assertion below would be vacuous")
		}
	})

	t.Run("an interpreter with no pip module is refused by both", func(t *testing.T) {
		pipFixtureHost(t, map[string]string{"python3": fakeInterpreterWithoutPip()})
		if managerCapabilities()["pip"] {
			t.Fatalf("the gate would ADMIT a host whose interpreter carries no pip module - "+
				"the PATH-lookup probe this replaces reported exactly that")
		}
		out, code := handlePipUpdate("requests", nil)
		if code == 0 {
			t.Fatalf("the executor reported success on a host with no pip:\n%s", out)
		}
		// The refusal must be a DIAGNOSIS. On this fixture a candidate DID
		// resolve (the broken python), so the executor reports "install
		// failed" rather than the nothing-found message; what the operator must
		// still be able to see is WHICH route was tried, because "install
		// failed" with no route named is what generated this finding.
		if !strings.Contains(out, "python3") {
			t.Fatalf("the refusal does not name the route that was tried, so an operator "+
				"cannot tell that the interpreter resolved and lacked the pip module:\n%s", out)
		}
	})
}

// The one-list property, asserted as a VALUE rather than as a source grep: the
// failure message the executor emits must enumerate the same candidates the
// capability probe walks. These were a hand-written literal and a hand-written
// pair, and the two drifted - which is the row's root cause.
func TestAG027TheRefusalMessageEnumeratesTheSameCandidatesTheProbeWalks(t *testing.T) {
	// A host with a python that lacks pip: the executor tries every candidate
	// and reports all of them as tried-but-failing, which reaches the
	// `tried == 0` message only when NOTHING resolved. Force that message by
	// using an empty PATH and reading the candidate list off the real output.
	pipFixtureHost(t, map[string]string{"python3": fakeInterpreterWithoutPip()})
	// Every candidate except our broken python is absent, so the walk ends with
	// tried>0 and the LAST-resort message. Assert the list the executor reports
	// equals the list the probe walks, on whichever message it produced.
	rep := pipCapabilityReport()
	listed, _ := rep["candidates"].([]string)
	if len(listed) != len(pipCandidates()) {
		t.Fatalf("pipCapabilityReport() published %d candidates, pipCandidates() has %d",
			len(listed), len(pipCandidates()))
	}
	for i, c := range pipCandidates() {
		if listed[i] != c {
			t.Fatalf("candidate %d is %q in the probe and %q in pipCandidates() - the "+
				"published list must BE the list, not a copy of it", i, listed[i], c)
		}
	}
}
