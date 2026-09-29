package main

// AG-014, the remaining clause: ONE end-to-end budget.
//
// WAVE 2'S NOTE ON THIS ROW IS PARTLY STALE, and the code is what says so.
// The row's open item was "the server's duplicated per-action budget constants
// in `remediation/timeouts.ts` and `worker/task-timeouts.ts`". Those are no
// longer duplicated: `worker/task-timeouts.ts:20` IMPORTS `actionTimeoutMs` from
// `../modules/remediation/timeouts.js` and calls it (`:172`), so there is one
// table on the server. That half of the root cause is closed and the row did not
// record it.
//
// WHAT IS STILL EXACTLY TRUE, AND WAS LIVE. The budget is duplicated ACROSS THE
// LANGUAGE BOUNDARY instead, and nothing reconciles the two copies. The agent
// gave a signed script 15 minutes (`scriptRunTimeout`, main.go) while the
// platform's sweeper failed the same task at 10 (`script_run_sandboxed` in
// timeouts.ts). The row's own affected flow describes the consequence verbatim:
// "A legitimate slow package/patch/rollback or tool installer exceeds the server
// budget" - here it is a script, the sweeper fails it, a retry is auto-created,
// the retry collides with the still-running original, and the late result
// resurrects a task the platform already failed. The agent's constant is now 9
// minutes and this test is what keeps the two copies from drifting apart again.
//
// WHY IT IS IN GO. A vitest process cannot execute Go, so a cross-language
// budget comparison is only possible in this direction - the same reasoning
// `action_vocabulary_contract_test.go` records, and the reason that guard is Go.
//
// THE PARSER FAILS LOUDLY. It accepts only the two literal shapes the table
// actually uses (`N * 60 * 1000` and a bare `N`), and an entry it cannot parse
// is a REPORTED FAILURE, never a skip. A guard that quietly stops comparing one
// action is the dominant defect class of this repository wearing a green tick:
// it would report "every budget fits" while measuring fewer budgets each time
// the server's table grows a new shape.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serverBudgetFile is the contract, relative to this module. The repository is
// located from the TEST FILE, never from the process working directory: the root
// vitest config and the per-workspace config both collect this file, so a
// cwd-derived path has two answers for one test and the suite is green in the
// lane CI runs and red in the other.
const serverBudgetFile = "backend/src/modules/remediation/timeouts.ts"

// budgetEntryShape matches one `name: <number expression>,` line of the table.
// The value group is captured whole so an unrecognised shape is visible.
var budgetEntryShape = regexp.MustCompile(`(?m)^\s{2}([a-z_]+):\s*([^,\n]+),`)

var budgetValueShape = regexp.MustCompile(`^\s*(\d+)\s*(?:\*\s*(\d+)\s*(?:\*\s*(\d+))?)?\s*$`)

// serverActionBudgets parses ACTION_TIMEOUTS_MS out of the server's table.
//
// It returns the budgets in milliseconds and a list of every entry it could NOT
// interpret. The caller fails on a non-empty second return value: an unreadable
// entry is a gap in the guard, and a gap that reports itself is a much smaller
// problem than one that looks like coverage.
func serverActionBudgets(t *testing.T) (map[string]time.Duration, []string) {
	t.Helper()
	path := filepath.Join(repoRootFromThisFile(t), filepath.FromSlash(serverBudgetFile))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read the server budget contract %s: %v. Without it there is no "+
			"end-to-end budget to compare against, and a guard that cannot read the contract "+
			"must not report that every budget fits", path, err)
	}
	text := string(raw)
	if !strings.Contains(text, "ACTION_TIMEOUTS_MS") {
		t.Fatalf("%s does not contain ACTION_TIMEOUTS_MS. The table was renamed or moved; this "+
			"guard is now comparing nothing and saying so would be a false green", path)
	}
	budgets := map[string]time.Duration{}
	var unreadable []string
	for _, m := range budgetEntryShape.FindAllStringSubmatch(text, -1) {
		name, expr := m[1], strings.TrimSpace(m[2])
		v := budgetValueShape.FindStringSubmatch(expr)
		if v == nil {
			unreadable = append(unreadable, fmt.Sprintf("%s = %q", name, expr))
			continue
		}
		n, _ := strconv.ParseInt(v[1], 10, 64)
		var total int64
		switch {
		case v[3] != "":
			mid, _ := strconv.ParseInt(v[2], 10, 64)
			total = n * mid * mustParseInt(t, v[3])
		case v[2] != "":
			total = n * mustParseInt(t, v[2])
		default:
			total = n
		}
		budgets[name] = time.Duration(total) * time.Millisecond
	}
	if len(budgets) == 0 {
		t.Fatalf("no budget entries were parsed out of %s; the extraction is broken, and a "+
			"broken extraction that reports an empty PASS set is the failure this test exists "+
			"to prevent", path)
	}
	return budgets, unreadable
}

func mustParseInt(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatalf("budget factor %q is not an integer: %v", s, err)
	}
	return n
}

// repoRootFromThisFile walks up from this file to the directory that contains
// `agent/supervisor`, so the path is derived from the TEST and not the cwd.
func repoRootFromThisFile(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate this test file; every path in this guard would be a guess")
	}
	dir := filepath.Dir(self)
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "agent", "supervisor", "main.go")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("walked up from %s without finding agent/supervisor/main.go; the repository "+
		"layout this guard depends on has changed", self)
	return ""
}

// THE FIX. The agent's own budget for the same action must fit inside the
// platform's, with room for the result post.
func TestAG014TheAgentScriptBudgetFitsInsideTheServerContract(t *testing.T) {
	budgets, unreadable := serverActionBudgets(t)
	if len(unreadable) > 0 {
		t.Fatalf("these server budget entries could not be interpreted, so they are NOT "+
			"being compared and this guard is quietly covering less than it appears to: %v.\n"+
			"Teach the parser the new shape rather than letting it skip the entry",
			unreadable)
	}
	contract, ok := budgets["script_run_sandboxed"]
	if !ok {
		t.Fatalf("the server's table has no script_run_sandboxed budget (it has %v), so there "+
			"is no contract for the agent's scriptRunTimeout to fit inside", keysOf(budgets))
	}

	// POSITIVE CONTROL, and it is a control rather than decoration: the parser
	// must actually have produced a plausible budget. Without it, a parser that
	// returned 1 nanosecond for every action would satisfy the comparison below
	// and the guard would be green while comparing nonsense.
	if contract < time.Minute || contract > time.Hour {
		t.Fatalf("the parsed script_run_sandboxed budget is %v, which is not a plausible "+
			"budget for a signed script. The extraction is wrong, so the comparison below "+
			"would be meaningless", contract)
	}
	if s := budgets["patch_install"]; s < 30*time.Minute {
		t.Fatalf("the parsed patch_install budget is %v; that is not what the shipped table "+
			"says, so the parser is mis-reading it", s)
	}

	if scriptRunTimeout >= contract {
		t.Fatalf("AG-014: the agent gives a signed script %v but the platform fails the "+
			"task at %v (script_run_sandboxed in %s). A legitimate script that runs longer "+
			"than the server's budget is failed while it is still working, auto-retried "+
			"into a collision with itself, and its late result then resurrects a task the "+
			"platform already failed. The agent's budget must be strictly inside the "+
			"server's, with room for the result post.",
			scriptRunTimeout, contract, serverBudgetFile)
	}
	// The margin has to exist, not merely be positive. A budget one nanosecond
	// inside the contract satisfies the comparison above and loses every result
	// to the post that follows it.
	margin := contract - scriptRunTimeout
	if margin < time.Minute {
		t.Fatalf("the agent's script budget leaves only %v inside the server's %v contract. "+
			"The agent still has to hash, sign and POST the result after the child exits; a "+
			"margin thinner than that turns every finished script into a lost result",
			margin, contract)
	}
}

// The OTHER direction: the server must have a budget for every action the agent
// can take, or the sweeper's default (15 minutes) silently becomes the contract
// for an action nobody budgeted. That default is a number in a file nobody reads
// next to the table.
func TestAG014EveryAgentScriptBudgetHasAServerContract(t *testing.T) {
	budgets, unreadable := serverActionBudgets(t)
	if len(unreadable) > 0 {
		t.Fatalf("unreadable server budget entries: %v", unreadable)
	}
	if _, ok := budgets["script_run_sandboxed"]; !ok {
		t.Fatalf("no server budget for script_run_sandboxed (server has %v)", keysOf(budgets))
	}
	// And the agent's value is a POSITIVE duration - a zero or negative constant
	// would make every comparison above pass and every script unbounded.
	if scriptRunTimeout <= 0 {
		t.Fatalf("scriptRunTimeout is %v: a non-positive budget means runCmdEnv's "+
			"`timeout <= 0` default path takes over and the script is unbounded", scriptRunTimeout)
	}
}

func keysOf(m map[string]time.Duration) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
