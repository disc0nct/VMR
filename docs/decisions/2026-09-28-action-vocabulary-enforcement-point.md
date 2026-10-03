# The agent's `commandAllowedActions` is the enforcement point for the action vocabulary

```json
{
  "decision": "action-vocabulary-enforcement-point",
  "date": "2026-09-28",
  "supersedes": null,
  "authoritative": "agent/supervisor/command_envelope.go :: commandAllowedActions",
  "canonicalDeclaration": "shared/types.ts :: RemediationTask.action",
  "serverAdmission": "backend/src/modules/remediation/routes.ts :: createSchema.action",
  "testOnlyAndNeverEnforced": "agent/supervisor/main.go :: allowList",
  "gateIsCaseInsensitive": true,
  "serverIsASubsetOfTheGate": true,
  "declaredAsymmetries": {
    "posture_audit": "in the union and in the gate; deliberately ABSENT from the server's createSchema enum, because an audit is a measurement that flows through /posture/* and PostureAuditRequest, not a remediation"
  },
  "assertedAliases": ["self_update_windows", "self_update_linux"]
}
```

Implemented by: `agent/supervisor/command_envelope.go`, `shared/types.ts`, `backend/src/modules/remediation/routes.ts`

Pinned by: `agent/supervisor/action_vocabulary_contract_test.go`, `backend/src/modules/remediation/action-vocabulary-refusal.test.ts`

## What was chosen

The set of actions an enrolled agent will actually execute is
`commandAllowedActions` in `command_envelope.go`. That map is the
**enforcement point**, and it was verified rather than assumed: it is
consulted at two non-test sites, `decodeCommandEnvelope` and
`validateCommandEnvelopeShape`, and an action outside it is rejected at
both. (The lookup normalises with `ToLower(TrimSpace(...))`, so the gate
is case-insensitive — the server's validation is not, and that asymmetry
is deliberate: the gate is the thing that must not be spoofable by
casing.)

`shared/types.ts` holds the **canonical union** — the declaration every
caller is typed against. It is a superset of the gate in one direction
only: it also carries `posture_audit` (for the posture module's typing)
and the two `self_update_*` aliases, which the gate accepts but no server
caller sends.

The server's `createSchema.action` enum is an **admission list**: a subset
of the gate. Everything it accepts must be executable by the agent,
because a value it accepts becomes a task that is dispatched to a host.

The **posture module is a second producer**. `modules/posture/routes.ts`
signs its own command envelopes (`issuePostureCommand`), so it writes an
action name onto the wire by a different route and past a different
validator. Its names are held to the same rule: anything it signs must be
in the gate and in the union.

## What was rejected, and why

**Making `shared/types.ts` the enforcement point.** Rejected: a TypeScript
type cannot refuse anything at runtime. It is a compile-time declaration,
and the process that actually decides is the Go envelope verifier.

**Making `main.go`'s `allowList` the gate.** This is the trap, recorded
here because it was fallen into while fixing `AG-034`. That row reported
that the agent "would refuse" `self_update_windows` and
`self_update_linux`. That was **false**: it was measured against
`allowList` (21 actions, **test-only**) instead of the real gate (23),
which does contain `self_update_windows`. `allowList` is a subset pinned
by `dry_run_test.go`; it is not consulted at dispatch time. It is kept
because a narrow allowlist is a useful test fixture, not because it
authorises anything. The row's proposed remedy — "add the aliases to the
agent, or drop them from the union" — would have been the wrong repair
for a problem that did not exist.

**Teaching the agent a second spelling of a reboot.** When `reboot` was
found in the server's enum with no gate behind it (`AG-037`), the fix
could have added `reboot` to the gate. Rejected: `system_reboot` already
does that work, and two names for one action is how the vocabulary drifted
in the first place. The value is refused at creation instead, with a 400
whose message names the working spelling.

**A guard that forbids every difference between the three lists.**
Rejected explicitly: such a test is replaced by one that permits every
difference. The contract therefore declares each asymmetry with its
reason, and asserts that the declared asymmetries are still real — a
declared gap that has since been closed fails the test, because a stale
exemption is a permanent one.

## Boundaries

- Adding an action to the **gate** is a behaviour change: it means an
  agent will execute it. It requires an executable implementation, not
  just a name.
- Adding an action to the **server enum** without adding it to the gate
  is a defect, always. It creates a task that can be dispatched and
  never run.
- Adding an action to the **union** without adding it to the gate is
  allowed only if the gate is expected to follow; the contract fails, so
  it must be done in the same change.

## Explicitly out of scope

- The parameter validation each action performs. This decision is about
  which action *names* are legal, not what arguments they accept.
- `posture_audit`'s exclusion from `/remediations` is a routing decision
  about where a measurement travels, not a statement that the action is
  unsupported.
- Whether every gated action has a handler. That is **not** mechanically
  checkable today: the agent dispatches through a mix of `case` forms (59)
  and `if action == "…"` forms (18), so a single-mechanism scan reports
  false positives. Asserting on that source text would be decorative, so
  this decision does not claim it.

## Check a change against this

Answer each with yes or no, from the diff alone:

1. Does any action name appear in `createSchema.action`, or in a command
   the posture module signs, that is absent from `commandAllowedActions`
   and absent from `declaredAsymmetries` above? **Yes means the change is
   wrong.**
2. Does any action name appear in `commandAllowedActions` that is absent
   from the `action` union in `shared/types.ts`? **Yes means the canonical
   declaration is wrong about the domain.**
3. Does the change add an entry to `declaredAsymmetries` in
   `action_vocabulary_contract_test.go` without a reason, or in order to
   silence a failure? **Yes means the guard was weakened, not the code
   fixed.**
4. Does the change rely on `allowList` to decide what an agent may
   execute? **Yes means it is reading the wrong map.**
5. Does the change add a producer of action names — a new module that
   signs a command, or a new admission list — and leave it out of the Go
   contract? **Yes means the guard has become a partial one wearing a
   total one's name.**

## How we would know this stopped being true

`agent/supervisor/action_vocabulary_contract_test.go` fails on (1) and
(2), and fails if a declared asymmetry is no longer real. It must run in
Go, because a vitest process cannot execute Go and therefore cannot see
the agent at all.

**Run it with `-count=1`.** `go test` caches results and only tracks files
opened inside the module, and this test reads `shared/types.ts` and the
backend routes from outside it. Without `-count=1` a mutation to either
leaves the cached pass in place and the run reports `ok vmr-agent
(cached)` — a green verdict for a check that did not execute. `AGENTS.md`,
`.github/workflows/ci.yml` and every gate in this campaign already pass
`-count=1`, so the shipped commands are safe; a bare `go test` is not.

`backend/src/modules/remediation/action-vocabulary-refusal.test.ts` is
the observable half: it asserts over HTTP that `reboot` is refused with a
400, that **no task row is written**, and — as a positive control in the
same file — that `system_reboot` is accepted, so a broken endpoint cannot
make the refusal assertions pass for the wrong reason.
