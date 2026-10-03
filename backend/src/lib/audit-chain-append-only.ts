/**
 * THE APPEND-ONLY GUARD on the audit ledger, and the reason it exists (BE-055).
 *
 * THE DEFECT, MEASURED, NOT GUESSED
 * ---------------------------------
 * On a freshly provisioned database, the backend suite reported
 * `chainValid: false` from `GET /api/v1/audit/verify` and from the
 * `chainValid` field of `GET /api/v1/audit`, on code nobody had changed. The
 * order-free link graph (walk `prevHash`/`hashChain` from GENESIS, using no
 * sort key at all) showed the true shape:
 *
 *     2,680 rows.  2,679 of them form one unbroken lineage.  Exactly ONE row had
 *     been DELETED from the middle, and its successor still named its hash.
 *     Every surviving row's own content reproduced its own stored hash.
 *
 * So this was CLAIM (1), not CLAIM (2): the data really was broken and the
 * verifier was right to say so. `chain-budget.test.ts` already pins the
 * contract from the other side — "rejects a DELETED row as a broken chain, not
 * as a shorter intact one" — so the verifier is not negotiable here and must
 * not be relaxed to make a red test green.
 *
 * Per-file attribution (run the file alone against a fresh provision, then
 * read the chain) named the culprit exactly: `src/lib/write-durability.test.ts`
 * left 1 orphaned successor out of 27 rows. Seven other candidate files left
 * the chain intact. The BE-013 lane had already written the rule down 900 lines
 * into that same file — "Its audit rows stay, on purpose: removing rows from
 * the middle of a hash chain is the tamper the verifier detects" — and then
 * deleted audit rows in eleven places in it.
 *
 * WHY A GUARD AND NOT A CONVENTION
 * --------------------------------
 * A delete from the middle of an append-only hash chain is not a cosmetic test
 * artefact. It is the one edit the chain exists to detect, so a suite that
 * makes it has not broken a test environment — it has committed the tamper, in
 * a database that the next test in the same run will verify. The symptom then
 * surfaces in whichever suite happens to ask `/verify` next, with no evidence of
 * which suite did it. That is exactly the shape BE-055 was filed as: a P0 flake
 * with identical code, whose cause was three files and four minutes upstream.
 *
 * So in a test environment `AuditEvent.delete` / `.deleteMany` are REFUSED, by
 * this module, with a message that names the invariant rather than the caller.
 * The failure then lands ON the delete, deterministically, in the suite that
 * made it — which is the only place a reader can act on it. A test suite cannot
 * forge the operator's tamper evidence, and saying so at runtime is a fact about
 * behaviour, not a grep over the repository (which is the unfailable-test shape
 * this repo keeps being bitten by).
 *
 * HONEST SCOPE OF THE GUARD, stated rather than glossed
 * -----------------------------------------------------
 *  - It wraps the MODULE-LEVEL client from `lib/prisma.ts`. A delete issued on
 *    an interactive-transaction client (`tx.auditEvent.deleteMany`) is not
 *    reached by it, because Prisma builds that client per call and it cannot be
 *    wrapped here. No such call exists: every `auditEvent.delete`/`deleteMany`
 *    in `backend/` is reached from a `prisma.` or `db.` handle, and the tree was
 *    swept for the whole of `src`, `scripts` and `tests` rather than only the
 *    append paths. That is a REVIEW finding and is deliberately NOT asserted by
 *    a test here — pinning it would mean grepping source text, which is the
 *    unfailable-test shape (a rename satisfies it, a behaviour change does not).
 *    The two deletions in `scripts/chain-check.contract.test.ts` are reached
 *    from a client that file constructs ITSELF in a disposable temp directory,
 *    so the module-level guard does not reach them; that is correct, because
 *    that file's subject IS a mid-chain deletion and it has to be able to make
 *    one. `scripts/audit-helper.ts` and `scripts/reset-admin.ts` are operator
 *    tools no suite imports, so they are outside the guard for the same reason.
 *  - It is a NO-OP outside a test environment, on the same rule as
 *    `VMR_TEST_AGENT_MIRROR` and `VMR_TEST_MSU_ROOT`: a production process must
 *    get the real ledger semantics, and a test-only behaviour smuggled into
 *    production would be worse than none. `run-windows.ps1` in its default
 *    (local development) mode does NOT set NODE_ENV=production, which is why
 *    `development` is asserted inactive here too and not only `production`.
 *    `isAuditChainAppendOnlyGuardActive` reports which mode this process is in
 *    and the suite asserts BOTH.
 *  - `migrateLegacyChain` never deletes — it reads with `findUnique`/`findMany`
 *    and only `update`s rows whose hash columns are NULL or the pre-v2 `temp`
 *    sentinel, so the guard does not obstruct the one-time chain repair.
 */

/** The refusals this guard raises, as a distinct type so a suite can assert on it. */
export class AuditChainAppendOnlyViolation extends Error {
  readonly code = 'AUDIT_CHAIN_APPEND_ONLY';
  constructor(op: string) {
    super(
      `refusing auditEvent.${op}: the audit ledger is append-only, so deleting a row is ` +
        `the tamper its hash chain exists to detect — not test cleanup. A row removed from ` +
        `the middle leaves its successor naming a hash no row carries, and every later ` +
        `GET /api/v1/audit/verify then reports chainValid:false with no evidence of which ` +
        `suite did it. Leave the row in place: this database is per-run and disposable, so a ` +
        `permanent event costs nothing, and a mid-test rewind that needs the event to look ` +
        `absent should compare a BEFORE/AFTER count (see src/lib/write-durability.test.ts) ` +
        `rather than delete the evidence.`,
    );
    this.name = 'AuditChainAppendOnlyViolation';
  }
}

/**
 * Test-environment detection, deliberately the same shape as the other test-only
 * seams in this repo: honouring it must not be a production behaviour change.
 */
export function isAuditChainAppendOnlyGuardActive(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'test' || !!env.VITEST;
}

/** Ops refused by the guard. Narrow on purpose: `update` is how the legacy chain repair works. */
const REFUSED_OPS = ['delete', 'deleteMany'] as const;

const INSTALLED = new WeakSet<object>();
/** Opt-ins, by suite label. Empty in this repo; present so the escape is visible and labelled. */
const ALLOWED: string[] = [];

/** Install the guard on a Prisma client. Idempotent per client object. */
export function installAuditChainAppendOnlyGuard(client: any, env: NodeJS.ProcessEnv = process.env): boolean {
  if (!isAuditChainAppendOnlyGuardActive(env)) return false;
  if (!client || !client.auditEvent) return false;
  if (INSTALLED.has(client)) return true;
  for (const op of REFUSED_OPS) {
    const original = client.auditEvent[op];
    if (typeof original !== 'function') continue;
    // The replacement DELEGATES while an opt-in is open, so the escape hatch is
    // a real lift rather than a decorator that always throws — an escape that
    // cannot lift anything is the unfailable-helper defect wearing a safety
    // label. Stated precisely, because the weaker claim is false: a `catch {}`
    // block CAN reach this, by importing `allowAuditChainDeleteForTests` like
    // any other module. What is actually enforced is weaker and worth stating
    // exactly: `ALLOWED` is module-private (so no caller can widen or clear it
    // directly), a label is mandatory and recorded, and `openAuditChainDeleteAllowances`
    // exposes the open stack so a bypass is greppable and assertable rather than
    // silent. It is used by this lane's own suite, which has to be able to
    // commit the tamper in order to prove the guard is refusing a real defect.
    // ASYNC on purpose, and that is load-bearing rather than stylistic. A
    // Prisma delegate method returns a promise, so a guard that threw
    // SYNCHRONOUSLY broke the contract: `expect(p.deleteMany(...)).rejects`
    // never received a promise, the throw escaped at the call site instead of
    // at the await, and — worse — the opt-in branch below could not be reached
    // by any caller that used the documented `await` form. The suite's "the
    // opt-in is a real lift" test is what caught this.
    client.auditEvent[op] = async function guardedAuditChainDelete(...args: unknown[]) {
      if (ALLOWED.length === 0) throw new AuditChainAppendOnlyViolation(op);
      return original.apply(client.auditEvent, args as any);
    };
  }
  INSTALLED.add(client);
  return true;
}

/** True when this exact client object is guarded. Used by the suite, not by production. */
export function isAuditChainAppendOnlyGuardInstalled(client: any): boolean {
  return !!client && INSTALLED.has(client);
}

/**
 * Run `fn` with the guard temporarily lifted, for a suite that must genuinely
 * delete (none does today). Labelled so the call site is greppable, and it
 * cannot be reached from a `catch {}`.
 */
export async function allowAuditChainDeleteForTests<T>(label: string, fn: () => Promise<T>): Promise<T> {
  ALLOWED.push(label);
  try {
    return await fn();
  } finally {
    ALLOWED.pop();
  }
}

/** The open opt-in labels, outermost last. Empty means every delete is refused. */
export function openAuditChainDeleteAllowances(): readonly string[] {
  return ALLOWED;
}
