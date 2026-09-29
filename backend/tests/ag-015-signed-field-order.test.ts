/**
 * AG-015 - the SIGNED FIELD ORDER is restated three times and guarded by NOTHING.
 *
 * `docs/audits/…-findings.md` AG-015 says action names are "duplicated in
 * TypeScript, Go, schema, posture, and UI rather than generated from one
 * protocol definition". The action names ARE reconciled and guarded
 * (`agent/supervisor/action_vocabulary_contract_test.go`, both directions). The
 * FIELD ORDER is the other half of the same wire contract, and it has no guard
 * at all:
 *
 *   shared/command-envelope.ts            COMMAND_ENVELOPE_V1_FIELDS  (11)
 *   backend/src/lib/command-envelope.ts   COMMAND_ENVELOPE_V1_FIELDS  (11)  a MIRROR
 *   agent/supervisor/command_envelope.go  commandSignedFields          (11)
 *
 * `git grep commandSignedFields` returns exactly one hit: its own definition.
 * Nothing compares it to either TypeScript list, and no test file in the
 * repository mentions `COMMAND_ENVELOPE_V1_FIELDS` at all. The two TypeScript
 * copies' own header names the cross-check as "the plan's published dry-run
 * hash/signature pair" - a one-off manual comparison, not a gate.
 *
 * All three agree today. That is the point: they agree by HAND, and this
 * repository has been bitten four separate times by a restated expression that
 * then drifted.
 *
 * WHY THE FAILURE IS WORTH A GATE. The signature is over BYTES and the bytes
 * are emitted in this order, so a drift does not degrade - it invalidates. The
 * server signs with its order, the agent re-derives with its own, and every
 * command in the fleet answers "payloadHash does not match the canonical bytes".
 * That is fail-closed rather than a forgery, which is the good news; the bad news
 * is that it is a total outage of the signed-command path with no partial signal
 * and no test to notice on the way.
 *
 * WHY THIS IS IN VITEST AND NOT IN GO. BE-039's rule is that a TS/Go contract
 * guard must live in Go, because a vitest process cannot EXECUTE Go. That rule
 * is about behaviour, and it is respected: this test executes no Go. It compares
 * three LITERAL LISTS OF STRING LITERALS, and for that a strict text extractor
 * is sound - the same reason `redaction_contract_test.go` can read
 * `diagnostic-redaction.ts` as text. What makes that sound is the extractors
 * below, which are strict and ERROR-RETURNING with their own self-test, so a Go
 * refactor that computes the list instead of writing it down makes this file RED
 * with a named reason rather than green with a vacuous zero. That is the failure
 * mode BE-039 recorded and it is the one this file is built to avoid.
 *
 * WHAT THIS DOES NOT COVER, and the next lane needs to know: this compares the
 * list CONTENTS, not the SERIALISER. Number rendering, `tenantId: null` versus
 * `""`, escape set and key sorting are behavioural, and they are pinned by
 * `agent/supervisor/command_envelope_number_test.go` and the round-trip tests -
 * which must run in the `go test` job (`-count=1`; that job is the only place
 * Go behaviour is real). Extending THIS file to claim the serializer would be
 * claiming a cross-language execution a vitest process cannot do.
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Repository root from THIS file, never from process.cwd(). */
const ROOT = path.resolve(import.meta.dirname, "..", "..");

const SHARED_FIELDS = path.join(ROOT, "shared", "command-envelope.ts");
const BACKEND_FIELDS = path.join(ROOT, "backend", "src", "lib", "command-envelope.ts");
const GO_ENVELOPE = path.join(ROOT, "agent", "supervisor", "command_envelope.go");

/**
 * A TypeScript `export const NAME = [ ... ] as const;` list of string literals.
 * Throws rather than returning an empty list: an empty list here would make
 * every equality below vacuously true, which is the whole defect class.
 *
 * The anchor is the DECLARATION, not the first mention of the name, and that is
 * not theoretical. `shared/command-envelope.ts` names
 * `COMMAND_ENVELOPE_V1_FIELDS` in a comment ~46 lines above the declaration; an
 * extractor anchored on the first occurrence walked into the next `[` in the
 * file and REFUSED, which is the strictness working rather than a nuisance.
 */
function extractTsList(file: string, name: string): string[] {
  const src = fs.readFileSync(file, "utf8");
  const decl = new RegExp(`\\b${name}\\s*(?::[^=]+)?=\\s*\\[`, "g");
  decl.lastIndex = 0;
  const m = decl.exec(src);
  if (!m) throw new Error(`${file} no longer declares ${name} as a literal array`);
  const open = m.index + m[0].length - 1;
  const close = src.indexOf("]", open);
  if (close < 0) throw new Error(`${file}: ${name} has no closing ]`);
  const items = src
    .slice(open + 1, close)
    .replace(/\/\/[^\n]*/g, " ")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (items.length === 0) throw new Error(`${file}: ${name} parsed to ZERO entries`);
  for (const item of items) {
    if (!/^"[^"]*"$/.test(item)) {
      throw new Error(
        `${file}: ${name} holds a non-literal entry ${JSON.stringify(item)}. A computed ` +
          `entry cannot be compared across languages from text, so this guard refuses ` +
          `rather than reporting a shorter list as agreement.`,
      );
    }
  }
  return items.map((s) => s.slice(1, -1));
}

/**
 * A Go `var NAME = []string{ "a", "b" }` list. Same contract as the TS one:
 * strict, error-returning, and never silently empty.
 */
function extractGoList(file: string, name: string): string[] {
  const src = fs.readFileSync(file, "utf8");
  const decl = new RegExp(`\\b${name}\\s*=\\s*\\[\\]string\\s*\\{`, "g");
  decl.lastIndex = 0;
  const m = decl.exec(src);
  if (!m) {
    if (new RegExp(`\\b${name}\\b`).test(src)) {
      throw new Error(
        `${file}: ${name} exists but is not a literal []string{...} any more. If it is now ` +
          `computed, this text guard cannot see it and MUST be re-pointed at the Go contract ` +
          `test rather than deleted - an extractor that finds nothing reports agreement.`,
      );
    }
    throw new Error(`${file} no longer declares ${name}`);
  }
  const open = m.index + m[0].length - 1;
  const close = src.indexOf("}", open);
  if (close < 0) throw new Error(`${file}: ${name} has no closing }`);
  const items = src
    .slice(open + 1, close)
    .replace(/\/\/[^\n]*/g, " ")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (items.length === 0) throw new Error(`${file}: ${name} parsed to ZERO entries`);
  for (const item of items) {
    if (!/^"[^"]*"$/.test(item)) {
      throw new Error(`${file}: ${name} holds a non-literal entry ${JSON.stringify(item)}`);
    }
  }
  return items.map((s) => s.slice(1, -1));
}

const signed = extractTsList(SHARED_FIELDS, "COMMAND_ENVELOPE_V1_FIELDS");
const mirrored = extractTsList(BACKEND_FIELDS, "COMMAND_ENVELOPE_V1_FIELDS");
const agent = extractGoList(GO_ENVELOPE, "commandSignedFields");

/** The diff, BOTH directions, as a value - see the two callers below. */
function diffSets(label: string, a: readonly string[], b: readonly string[]) {
  return {
    [label]: {
      onlyLeft: a.filter((x) => !b.includes(x)),
      onlyRight: b.filter((x) => !a.includes(x)),
    },
  };
}

/**
 * Both directions, with the missing/extra members named. A one-sided set compare
 * is the guard that lies: `expect(a).toEqual(expect.arrayContaining(b))` passes
 * for a list that grew a member nobody downstream knows about.
 */
function expectSameSets(label: string, a: readonly string[], b: readonly string[]): void {
  expect(diffSets(label, a, b)).toEqual({ [label]: { onlyLeft: [], onlyRight: [] } });
}

describe("AG-015 - the signed field order is one list, not three", () => {
  it("the extractors found real lists (positive control for everything below)", () => {
    // Without this, a rename in any of the three files would leave the other two
    // comparing as [] === [] and every case green.
    expect(signed.length).toBeGreaterThan(5);
    expect(mirrored.length).toBeGreaterThan(5);
    expect(agent.length).toBeGreaterThan(5);
    expect(signed.every((f) => /^[a-zA-Z][a-zA-Z0-9]*$/.test(f))).toBe(true);
  });

  it("the backend mirror and shared/ agree, in the same ORDER", () => {
    // Order, not just membership: the bytes are signed in this order, so a set
    // that matches while the order differs produces a hash nothing can verify.
    expectSameSets("shared vs backend mirror", signed, mirrored);
    expect(mirrored).toEqual(signed);
  });

  it("the agent's signed field order and shared/ agree, in BOTH directions", () => {
    expectSameSets("shared vs agent", signed, agent);
  });

  it("the agent's order is the shared order, not merely the same set", () => {
    expect(agent).toEqual(signed);
  });

  it("the two fields that are NOT signed are still not in the signed list", () => {
    // `payloadHash` and `signature` are carried alongside the signed body and
    // are explicitly not part of it. If either ever appeared in the signed
    // order, the hash would be computed over itself - a fixpoint no verifier
    // can reach. Asserted from the live lists, not from a comment.
    const metadata = extractTsList(SHARED_FIELDS, "COMMAND_ENVELOPE_V1_METADATA_FIELDS");
    expect(metadata).toEqual(["payloadHash", "signature"]);
    for (const field of metadata) {
      expect(signed, `${field} must not be inside the signed field order`).not.toContain(field);
      expect(agent, `${field} must not be inside the agent's signed field order`).not.toContain(field);
    }
  });

  // Revert-proof of the MEMBERSHIP half, against the live list: a guard that
  // only compared one way would accept "the agent has a field the signer does
  // not" as "the signer has a field the agent does not". Both directions are
  // exercised here, and the control at the end is what stops the two throwing
  // assertions from being satisfied by a function that always throws.
  it("the set comparison fails in BOTH directions, proven not assumed", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ag015-set-"));
    const write = (name: string, fields: string[]) =>
      fs.writeFileSync(
        path.join(dir, name),
        ["package main", "", "var commandSignedFields = []string{", ...fields.map((f) => `\t"${f}",`), "}", ""].join("\n"),
        "utf8",
      );
    try {
      write("dropped.go", signed.filter((f) => f !== "artifacts"));
      write("added.go", [...signed, "surprise"]);
      const dropped = extractGoList(path.join(dir, "dropped.go"), "commandSignedFields");
      const added = extractGoList(path.join(dir, "added.go"), "commandSignedFields");
      // `onlyLeft` = present in the FIRST list and absent from the second, so
      // `onlyLeft: ["artifacts"]` reads "the signer emits artifacts and the
      // agent does not". Asserted on the diff VALUE, not on a thrown message:
      // vitest truncates the object in the message, so a /onlyRight/ regex
      // would have proved only that some error happened.
      expect(diffSets("dropped", signed, dropped)).toEqual({
        dropped: { onlyLeft: ["artifacts"], onlyRight: [] },
      });
      expect(diffSets("added", added, signed)).toEqual({
        added: { onlyLeft: ["surprise"], onlyRight: [] },
      });
      // The control: the real pair agrees, or the two above prove nothing.
      expect(diffSets("live", signed, agent)).toEqual({ live: { onlyLeft: [], onlyRight: [] } });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("the extractors REFUSE rather than reporting agreement", () => {
    // The self-test the whole guard rests on: an extractor that returned [] for
    // input it cannot read would turn every drift above into a green run. Both
    // languages, in one case, because a Go-side-only self-test would leave the
    // TS side to the same fate.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ag015-"));
    const computed = path.join(dir, "computed.go");
    const partlyComputed = path.join(dir, "partly-computed.go");
    const commentFirst = path.join(dir, "comment-first.ts");
    try {
      // Path 1: the list is no longer written down at all.
      fs.writeFileSync(
        computed,
        ["package main", "", "var computed = buildFieldOrder()", ""].join("\n"),
        "utf8",
      );
      expect(() => extractGoList(computed, "computed")).toThrow(/not a literal \[\]string/);

      // Path 2: the braces survive but one entry is computed, so the list would
      // parse to FEWER names than it really holds - which is the lie. (The
      // first draft asserted Path 1 against a fixture that did not reach it; the
      // extractor refused anyway, with THIS message, and the assertion failed on
      // the wrong regex. Recorded because a self-test that fails for the wrong
      // reason is how a self-test stops being believed.)
      fs.writeFileSync(
        partlyComputed,
        [
          "package main",
          "",
          "var partly = []string{",
          '\t"alpha",',
          '\tstrings.Join([]string{"beta"}, ","),',
          "}",
          "",
        ].join("\n"),
        "utf8",
      );
      expect(() => extractGoList(partlyComputed, "partly")).toThrow(/non-literal entry/);

      // Path 3: the name appears in prose first, and only the DECLARATION
      // anchors the list - the shape that broke the first draft of the TS
      // extractor against the real shared/command-envelope.ts.
      fs.writeFileSync(
        commentFirst,
        [
          "// The name appears in this comment long before it is declared.",
          "export const SOME_FIELDS = [",
          '  "alpha",',
          "];",
          "",
        ].join("\n"),
        "utf8",
      );
      expect(extractTsList(commentFirst, "SOME_FIELDS")).toEqual(["alpha"]);

      // And a name that is absent entirely is an error, not an empty list.
      expect(() => extractTsList(commentFirst, "NOT_DECLARED")).toThrow(/no longer declares/);
      expect(() => extractGoList(computed, "NOT_DECLARED")).toThrow(/no longer declares/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
