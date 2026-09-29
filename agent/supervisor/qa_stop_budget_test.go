package main

// QA review of the AG-028 stop budget. This file is a REVIEW artefact, not a
// closure: it exists because the guard the lane shipped could not fail for the
// failure it names.
//
// WHAT IT MEASURES, AND WHY THE EXISTING GUARD IS NOT ENOUGH.
// `TestAG028SystemdStopBudgetIsDerivedFromTheDrain` asserts
// `strings.Contains(unit, "TimeoutStopSec="+svcStopGrace.String())` - that the
// unit's stop budget EQUALS the agent's own drain grace. Its own failure text
// says "systemd SIGKILLs the process when it expires, so a shorter budget kills
// the agent mid-drain". Equality satisfies that text while being worse in the
// only case the protocol exists for:
//
//	drain(grace) is bounded at `grace` and, on the timeout path, CONSUMES all
//	of it. Only then does abandonInFlight post the `agent_stopping` result.
//	So with TimeoutStopSec == grace, the abandonment report begins at the exact
//	second the budget expires, and a single abandonment POST is budgeted at
//	120s for the first server URL (tryPost -> tryDoTimeout) plus a 15s short
//	client per rotated URL.
//
// The result the whole row exists to deliver is therefore never delivered, and
// nothing observes that it was not. That is the dominant defect class of this
// repository wearing a green tick, so the arithmetic is measured here rather
// than asserted from a comment.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// postedAt records when an abandonment result reached the platform.
type postedAt struct {
	mu      sync.Mutex
	delays  []time.Duration
	started time.Time
}

func (p *postedAt) add(d time.Duration) {
	p.mu.Lock()
	p.delays = append(p.delays, d)
	p.mu.Unlock()
}

func (p *postedAt) snapshot() []time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Duration(nil), p.delays...)
}

// abandonmentProbe is a loopback platform that timestamps every result POST and
// CAN be made to swallow them, so a report that was never delivered is
// distinguishable from a report that was delivered late.
func abandonmentProbe(t *testing.T, p *postedAt) Config {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result") {
			var body struct {
				ErrorClass string `json:"errorClass"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			p.add(time.Since(p.started))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	oldPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = oldPool })
	return Config{ServerURL: srv.URL, ServerURLs: []string{srv.URL}, DataDir: t.TempDir()}
}

// The property. A drain that CANNOT finish consumes its whole grace period, so
// the abandonment report the row exists to deliver is posted AFTER that period
// - and the service manager's stop budget has to contain both, not one.
//
// POSITIVE CONTROL, FIRST AND IN THE SAME TEST: case 1 proves this harness can
// see an abandonment report at all. Without it, the "case 2 produced no report"
// assertion below would be satisfied by a loopback server nothing ever posted
// to, which is the negative-claim-without-a-control failure this repository
// keeps paying for.
func TestQATheStopBudgetMustCoverTheDrainAndTheAbandonmentReport(t *testing.T) {
	// 400ms, not svcStopGrace: the arithmetic under test is "drain, THEN post",
	// and the property does not depend on the size of the grace. The shipped
	// svcStopGrace is asserted separately, in production constants.
	const grace = 400 * time.Millisecond

	probe := &postedAt{}

	// --- CASE 1 (POSITIVE CONTROL): a command the drain cannot finish --------
	scope := swapStopScope(t)
	reg := swapInflightRegistry(t, scope)
	cfg := abandonmentProbe(t, probe)

	const stuck = "task-qa-stop-budget-stuck"
	if err := reg.begin(stuck, "wusa_update"); err != nil {
		t.Fatal(err)
	}
	probe.started = time.Now()
	abandoned := runStopProtocol(cfg, "dev-qa-stop-budget", grace)
	if len(abandoned) != 1 {
		t.Fatalf("runStopProtocol reported %v abandoned, want the one stuck command - the "+
			"platform observation below would be VACUOUS", abandoned)
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(probe.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	delays := probe.snapshot()
	if len(delays) == 0 {
		t.Fatalf("POSITIVE CONTROL FAILED: the abandonment report for %s never reached the "+
			"platform, so every absence asserted below is measuring a harness that sees "+
			"nothing at all", stuck)
	}
	if got := delays[0]; got < grace {
		t.Fatalf("the abandonment report was delivered %v after the stop began, BEFORE the "+
			"%v drain budget had elapsed. The claim under test is that the drain consumes its "+
			"whole budget first; if this ever stops being true the budget arithmetic changes "+
			"and this guard is measuring the wrong thing", got, grace)
	}
	reg.end(stuck)

	// --- CASE 2 (the negative claim, now non-vacuous) -----------------------
	// A command that finishes inside the grace period drains CLEANLY and must
	// produce no abandonment report. Case 1 is what makes this meaningful.
	scope2 := swapStopScope(t)
	reg2 := swapInflightRegistry(t, scope2)
	if err := reg2.begin("task-qa-stop-budget-clean", "pkg_update"); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		reg2.end("task-qa-stop-budget-clean")
	}()
	if abandoned := runStopProtocol(cfg, "dev-qa-stop-budget-clean", grace); len(abandoned) != 0 {
		t.Fatalf("a stop that drained cleanly reported %v abandoned", abandoned)
	}
	// Past the drain, so a reporter that posts late would also be caught.
	time.Sleep(750 * time.Millisecond)
	if delays := probe.snapshot(); len(delays) != 1 {
		t.Fatalf("the platform received %d result(s), want exactly the 1 abandonment from "+
			"case 1. A clean drain must produce NO report: an agent_stopping result about a "+
			"command that completed tells an operator to re-run a fix that already landed",
			len(delays))
	}

	// --- THE ARITHMETIC ------------------------------------------------------
	// Not a string comparison, and not a restatement: the parse fails loudly and
	// the inequality is the claim.
	unit := systemdUnitText("/usr/local/bin/vmr-agent", "/etc/vmr-agent/config.json")
	budget, ok := parseTimeoutStopSec(unit)
	if !ok {
		t.Fatalf("the unit has no parseable TimeoutStopSec, so the stop budget is now a "+
			"literal nobody checks:\n%s", unit)
	}
	if budget <= svcStopGrace {
		t.Fatalf("the unit's stop budget is %v and the agent's own drain budget is %v, so the "+
			"stop budget is EXHAUSTED BY THE DRAIN ITSELF and the abandonment report that "+
			"follows it has nothing left. Measured above: a drain that cannot finish consumes "+
			"all of its grace period before abandonInFlight posts anything, and one abandonment "+
			"POST is budgeted at 120s for the first server URL plus a 15s short client per "+
			"rotated URL. systemd SIGKILLs the agent when TimeoutStopSec expires, so the "+
			"agent_stopping result is never delivered and nothing observes that it was not.\n%s",
			budget, svcStopGrace, unit)
	}
	if want := svcStopGrace + svcStopReportBudget; budget != want {
		t.Fatalf("the unit's stop budget is %v, want the single derivation %v (%v drain + %v "+
			"delivery). A second answer to 'how long may a stop take' is the defect this "+
			"derivation exists to prevent.\n%s", budget, want, svcStopGrace, svcStopReportBudget, unit)
	}
}

// parseTimeoutStopSec extracts the unit's stop budget. It reports failure rather
// than defaulting, because a guard that cannot find the number must not fall
// through to "the derivation looks fine".
func parseTimeoutStopSec(unit string) (time.Duration, bool) {
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "TimeoutStopSec=") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "TimeoutStopSec="))
		// systemd accepts a bare number of SECONDS as well as a Go-style
		// duration, and a guard that only understood one of them would be a
		// silent gap the day the other is used.
		if d, err := time.ParseDuration(v); err == nil {
			return d, true
		}
		var secs float64
		if _, err := strconv.ParseFloat(v, 64); err == nil && secs > 0 {
			return time.Duration(secs * float64(time.Second)), true
		}
		return 0, false
	}
	return 0, false
}
