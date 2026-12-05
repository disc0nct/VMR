// The jury deck: 12 presented slides plus one hidden appendix.
//
// Same narrative spine and visual language as the general deck (shared theme.js),
// different register: this audience knows what a package manager is, so the mechanism
// stays on the slide. Every slide still carries a headline (the claim) and a one-line
// deck (the explanation), so the argument survives being read rather than heard.
// Speaker notes come from DEFENSE-SCRIPT.md.
const path = require("path");
const { P, HEAD, MX, CW, BODY } = require("./theme");

const ASSETS = path.join(__dirname, "assets");
const COVER = path.join(__dirname, "..", "..", "cover");

/** A small numbered disc for the pipeline rows. */
function stepDisc(slide, pres, T, n, x, y, d = 0.44) {
  slide.addShape(pres.ShapeType.ellipse, {
    x, y, w: d, h: d,
    fill: { color: P.tint }, line: { color: P.line, width: 1 },
  });
  T(slide, String(n).padStart(2, "0"), {
    x, y, w: d, h: d, fontSize: 10.5, bold: true,
    color: P.navy, align: "center", valign: "middle",
  });
}

module.exports = function buildJury({ pres, T, head, deck, badge, card, noteFor }) {
  // ================================================================ slide 1
  pres.addSection({ title: "Opening" });
  {
    const s = pres.addSlide({ masterName: "TITLE", sectionTitle: "Opening" });
    T(s, "ITEAM UNIVERSITY  ·  END-OF-STUDIES PROJECT  ·  2025-2026", {
      x: MX, y: 0.78, w: 10, h: 0.3, fontSize: 11, bold: true, charSpacing: 2.6, color: P.ice,
    });
    T(s, "Vulnerability Management\nand Remediation", {
      x: MX, y: 1.16, w: 10.8, h: 1.75, fontFace: HEAD, fontSize: 42, color: P.white,
      lineSpacingMultiple: 0.95,
    });
    T(s, "An on-premise platform that finds, ranks, fixes and proves.", {
      x: MX, y: 3.02, w: 10.4, h: 0.4, fontSize: 18, color: P.ice,
    });
    s.addShape(pres.ShapeType.line, {
      x: MX, y: 3.66, w: 9.6, h: 0, line: { color: P.navyLine, width: 1 },
    });
    // Explicit break: the sentence does not fit one line at 22 pt, and letting it wrap
    // left "later?" alone on a line of its own.
    T(s, "Which of 3,770 findings do you fix today —\nand how do you prove it six months later?", {
      x: MX, y: 3.9, w: 10.9, h: 0.9, fontFace: HEAD, fontSize: 22, color: P.white,
      lineSpacingMultiple: 1.1,
    });
    T(s, "Silini Montassar & Selmi Ayser", {
      x: MX, y: 5.24, w: 8, h: 0.34, fontSize: 15.5, bold: true, color: P.white,
    });
    T(s, "ITEAM University  ·  STB  ·  Academic year 2025-2026", {
      x: MX, y: 5.6, w: 8.6, h: 0.3, fontSize: 11.5, color: P.ice,
    });

    s.addShape(pres.ShapeType.roundRect, {
      x: MX, y: 6.08, w: 3.55, h: 0.95, rectRadius: 0.03,
      fill: { color: P.white }, line: { color: P.white, width: 0 },
    });
    s.addImage({ path: path.join(COVER, "iteam.png"), x: MX + 0.18, y: 6.14, w: 2.5, h: 0.82 });
    s.addImage({ path: path.join(COVER, "armoiries.png"), x: MX + 2.92, y: 6.27, w: 0.36, h: 0.57 });
    s.addNotes(noteFor(1));
  }

  // ================================================================ slide 2
  // The project introduction: what VMR is, the three questions, and what it is not.
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Opening" });
    head(s, "02  —  INTRODUCTION", "The project: the chain after the scan");
    deck(s, "STB already scans. VMR is what happens after the scan — prioritise, change, prove.");

    T(s, "THE PROJECT", {
      x: MX, y: 2.88, w: 6.0, h: 0.26, fontSize: 9.5, bold: true, charSpacing: 2.2, color: P.muted,
    });
    T(s, "VMR — Vulnerability Management and Remediation. An on\u2011premise platform that takes "
      + "a finding from detection to a proven fix, inside the bank's own network.", {
      x: MX, y: 3.16, w: 6.0, h: 1.0, fontSize: 16, color: P.ink, lineSpacingMultiple: 1.15,
    });

    const questions = [
      "Which finding do we fix first?",
      "How do we change a live system without breaking it?",
      "How do we prove the change was authorised and actually worked?",
    ];
    questions.forEach((q, i) => {
      const y = 4.34 + i * 0.72;
      T(s, String(i + 1).padStart(2, "0"), {
        x: MX, y: y + 0.02, w: 0.42, h: 0.3, fontSize: 11, bold: true, color: P.crimson,
      });
      T(s, q, { x: MX + 0.46, y, w: 5.7, h: 0.6, fontSize: 14.5, color: P.body });
    });

    T(s, "STB — security operations  ·  ITEAM University  ·  2025–2026", {
      x: MX, y: 6.5, w: 9.4, h: 0.3, fontSize: 11, color: P.muted,
    });

    // What it is not: the three objections a jury brings to a security project.
    s.addShape(pres.ShapeType.roundRect, {
      x: 7.15, y: 2.82, w: 5.33, h: 3.55, rectRadius: 0.04,
      fill: { color: P.navy }, line: { color: P.navy, width: 0 },
    });
    T(s, "WHAT IT IS NOT", {
      x: 7.45, y: 3.02, w: 4.7, h: 0.26, fontSize: 9.5, bold: true, charSpacing: 2.2, color: P.ice,
    });
    const nots = [
      ["Not a better scanner.", "Detection breadth is not the claim. The bank already finds."],
      ["Not a cloud service.", "Nothing leaves the network; no per-asset licence."],
      ["Not a patch button.", "Every change passes approval, window, freeze and signing."],
    ];
    nots.forEach(([lead, rest], i) => {
      const y = 3.38 + i * 0.96;
      T(s, lead, { x: 7.45, y, w: 4.7, h: 0.3, fontSize: 13.5, bold: true, color: P.white });
      T(s, rest, {
        x: 7.45, y: y + 0.3, w: 4.7, h: 0.55, fontSize: 11.5, color: P.ice, lineSpacingMultiple: 1.15,
      });
    });
    s.addNotes(noteFor(2));
  }

  // ================================================================ slide 3
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Opening" });
    head(s, "03  —  PLAN", "Five parts, ten minutes");
    deck(s, "Each part answers the question the next part depends on.");

    const items = [
      ["The problem", "Where does existing tooling stop?"],
      ["Design", "Which decisions follow from that?"],
      ["The pipeline", "What happens to one finding, end to end?"],
      ["Running live", "Does it work outside the slide?"],
      ["Evidence and limits", "How do we know, and where does it stop?"],
    ];
    items.forEach(([label, question], i) => {
      const y = 2.88 + i * 0.72;
      s.addShape(pres.ShapeType.line, {
        x: MX, y: y - 0.08, w: 11.2, h: 0, line: { color: P.line, width: 0.75 },
      });
      T(s, String(i + 1).padStart(2, "0"), {
        x: MX, y: y + 0.12, w: 0.55, h: 0.32, fontSize: 12.5, bold: true, color: P.crimson,
      });
      T(s, label, { x: MX + 0.65, y: y + 0.04, w: 4.1, h: 0.4, fontSize: 19, color: P.ink });
      T(s, question, { x: 5.35, y: y + 0.1, w: 6.9, h: 0.4, fontSize: 13, color: P.muted });
    });
    T(s, "One live demo in the middle. The rest is the argument.", {
      x: MX, y: 6.5, w: 9, h: 0.3, fontSize: 12.5, italic: true, color: P.muted,
    });
    s.addNotes(noteFor(3));
  }

  // ================================================================ slide 4
  pres.addSection({ title: "The case" });
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "The case" });
    head(s, "PART 1 OF 5  ·  THE PROBLEM", "Three tools, no chain");
    deck(s, "The scanner is good at finding. Nothing after the finding is governed.");

    const tools = [
      ["clipboard", "Scanner", "finds it", "3,770 findings, no priority"],
      ["bars", "Spreadsheet", "orders it", "where good intentions go to die"],
      ["seal", "Screenshots", "proves it", "nothing, to anyone not in the room"],
    ];
    tools.forEach(([icon, name, verb, note], i) => {
      const x = MX + i * 3.87;
      // The card hugs its content: at 2.45 in tall the single-line note left a ~0.7 in
      // empty band under the text, which read as a missing element.
      card(s, x, 2.85, 3.55, 1.95);
      s.addImage({ path: path.join(ASSETS, `${icon}.png`), x: x + 0.3, y: 3.02, w: 0.44, h: 0.44 });
      T(s, name, { x: x + 0.3, y: 3.54, w: 2.95, h: 0.4, fontFace: HEAD, fontSize: 21, color: P.ink });
      T(s, verb, { x: x + 0.3, y: 3.98, w: 2.95, h: 0.3, fontSize: 12, bold: true, color: P.crimson });
      T(s, note, {
        x: x + 0.3, y: 4.28, w: 2.95, h: 0.45, fontSize: 12, color: P.body, lineSpacingMultiple: 1.15,
      });
    });

    const stats = [
      ["3,770", "findings in the catalogue"],
      ["184", "known-exploited"],
      ["3", "machines, all offline"],
      ["0", "chain of custody"],
    ];
    stats.forEach(([n, label], i) => {
      const x = MX + i * 2.95;
      T(s, n, {
        x, y: 5.35, w: 2.6, h: 0.62, fontFace: HEAD, fontSize: 34,
        color: i === 3 ? P.crimson : P.ink,
      });
      T(s, label, { x, y: 6.0, w: 2.6, h: 0.5, fontSize: 11, color: P.muted, lineSpacingMultiple: 1.1 });
    });
    s.addNotes(noteFor(4));
  }

  // ================================================================ slide 5
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "The case" });
    head(s, "PART 2 OF 5  ·  DESIGN", "Four decisions, not four features");
    deck(s, "Every gap on that slide is closed by one of these four decisions.");

    const decisions = [
      ["01", "Risk, not CVSS alone", "CVSS is one term of six — the other five are exploitation, tier, exposure, KEV and internet."],
      ["02", "Governed change", "Approval, window, freeze, one package per host — on both paths."],
      ["03", "Tamper-evident evidence", "Every audit entry carries the fingerprint of the entry before it."],
      ["04", "On-premise by construction", "No cloud dependency, no per-asset licence, nothing leaves the network."],
    ];
    decisions.forEach(([n, title, note], i) => {
      const x = MX + (i % 2) * 5.95;
      const y = 2.85 + Math.floor(i / 2) * 1.87;
      card(s, x, y, 5.68, 1.7);
      T(s, n, { x: x + 0.32, y: y + 0.18, w: 0.5, h: 0.26, fontSize: 10.5, bold: true, color: P.crimson });
      T(s, title, { x: x + 0.32, y: y + 0.44, w: 5.0, h: 0.38, fontFace: HEAD, fontSize: 19, color: P.ink });
      T(s, note, { x: x + 0.32, y: y + 0.9, w: 5.0, h: 0.68, fontSize: 12, color: P.body, lineSpacingMultiple: 1.15 });
    });
    s.addNotes(noteFor(5));
  }

  // ================================================================ slide 6
  // One finding's journey: the same four rows as the general deck, with the mechanism.
  pres.addSection({ title: "How it works" });
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "How it works" });
    head(s, "PART 3 OF 5  ·  THE PIPELINE", "One finding, four steps, end to end");
    deck(s, "Every finding follows this path. A refusal follows it too — with a code and a reason.");

    const steps = [
      ["DISCOVER", "Agent inventories packages, patches and running services. Nothing to install, no internet.",
        "Go binary · typed actions"],
      ["RANK", "35.2 + 20 + 2.7 + 21 + 1.2 + 5 = 85.1",
        "severity · KEV · maturity · tier · exposure · internet"],
      ["FIX", "Approval, window, no freeze, one package per host, blast\u2011radius cap, signed command.",
        "refusal → code + reason + audit entry"],
      ["PROVE", "State before and after; the event is sealed into the hash chain.",
        "tamper-evident · 107,872 events"],
    ];
    steps.forEach(([stage, what, evidence], i) => {
      const y = 2.82 + i * 0.86;
      s.addShape(pres.ShapeType.line, {
        x: MX, y: y - 0.06, w: 11.2, h: 0, line: { color: P.line, width: 0.75 },
      });
      stepDisc(s, pres, T, i + 1, MX, y + 0.08);
      T(s, stage, {
        x: MX + 0.6, y: y + 0.02, w: 2.05, h: 0.4, fontSize: 14.5, bold: true, color: P.ink,
      });
      T(s, what, {
        x: 3.0, y, w: 5.6, h: 0.6, fontSize: 13, color: P.body, lineSpacingMultiple: 1.15,
      });
      T(s, evidence, {
        x: 8.85, y: y + 0.04, w: 3.6, h: 0.55, fontSize: 11, color: P.muted, lineSpacingMultiple: 1.15,
      });
    });

    T(s, "Every control is enforced server-side — on the automated path as well as the manual one.", {
      x: MX, y: 6.5, w: 11.0, h: 0.3, fontSize: 12, italic: true, color: P.muted,
    });
    s.addNotes(noteFor(6));
  }

  // ================================================================ slide 7
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "How it works" });
    head(s, "PART 3 OF 5  ·  WHAT YOU GET", "What each one buys you");
    deck(s, "Three features, and the failure each one removes.");

    const cards = [
      ["bars", "Explainable score", "You can defend the order.",
        "six terms on the row, recomputable by hand", "A number from a vendor, and a shrug."],
      ["padlock", "Governed change", "The change board says yes.",
        "one dispatch function, both paths", "An automated path that bypassed the controls."],
      ["ledger", "Verifiable record", "The auditor checks alone.",
        "107,872 events re-verified", "A trail only its author could vouch for."],
    ];
    cards.forEach(([icon, title, value, evidence, failure], i) => {
      const x = MX + i * 3.87;
      card(s, x, 2.85, 3.55, 3.47);
      s.addImage({ path: path.join(ASSETS, `${icon}.png`), x: x + 0.3, y: 3.02, w: 0.44, h: 0.44 });
      T(s, title, {
        x: x + 0.3, y: 3.54, w: 2.95, h: 0.55, fontFace: HEAD, fontSize: 20, color: P.ink,
        lineSpacingMultiple: 1.02,
      });
      T(s, value, { x: x + 0.3, y: 4.16, w: 2.95, h: 0.45, fontSize: 13, bold: true, color: P.crimson });
      T(s, evidence, {
        x: x + 0.3, y: 4.66, w: 2.95, h: 0.5, fontSize: 10, color: P.muted, lineSpacingMultiple: 1.15,
      });
      s.addShape(pres.ShapeType.line, {
        x: x + 0.3, y: 5.38, w: 2.95, h: 0, line: { color: P.line, width: 0.75 },
      });
      T(s, "THE FAILURE IT REMOVES", {
        x: x + 0.3, y: 5.45, w: 2.95, h: 0.22, fontSize: 8, bold: true, charSpacing: 1.6, color: P.muted,
      });
      T(s, failure, {
        x: x + 0.3, y: 5.65, w: 2.95, h: 0.6, fontSize: 10.5, color: P.body, lineSpacingMultiple: 1.15,
      });
    });
    s.addNotes(noteFor(7));
  }

  // ================================================================ slide 8
  pres.addSection({ title: "Demonstration" });
  {
    const s = pres.addSlide({ masterName: "DARK", sectionTitle: "Demonstration" });
    head(s, "PART 4 OF 5  ·  RUNNING LIVE", "Four screens, one argument", true);
    deck(s, "For each screen, here is what to look at — and what it proves.", true);

    T(s, "THE SCREEN", {
      x: MX, y: 2.6, w: 6.4, h: 0.24, fontSize: 9, bold: true, charSpacing: 2.2, color: P.ice,
    });
    T(s, "THE NUMBER", {
      x: 8.3, y: 2.6, w: 4.1, h: 0.24, fontSize: 9, bold: true, charSpacing: 2.2, color: P.ice,
    });

    const stops = [
      ["The estate at a glance", "Every host, its risk, and whether it is reachable.",
        "3 machines offline · risk 64"],
      ["The queue, ordered by risk", "Not by date. By the score, term by term.",
        "3,770 findings · 184 KEV"],
      ["The gate refuses", "The gate names the rule that stopped it.",
        "outside the maintenance window"],
      ["The chain verifies", "One button re-hashes every entry.",
        "107,872 events"],
    ];
    stops.forEach(([label, caption, detail], i) => {
      const y = 2.94 + i * 1.0;
      s.addShape(pres.ShapeType.ellipse, {
        x: MX, y: y + 0.02, w: 0.46, h: 0.46,
        fill: { color: P.crimson }, line: { color: P.crimson, width: 0 },
      });
      T(s, String(i + 1).padStart(2, "0"), {
        x: MX, y: y + 0.02, w: 0.46, h: 0.46, fontSize: 11, bold: true,
        color: P.white, align: "center", valign: "middle",
      });
      T(s, label, { x: MX + 0.72, y, w: 6.4, h: 0.34, fontSize: 17.5, bold: true, color: P.white });
      T(s, caption, {
        x: MX + 0.72, y: y + 0.36, w: 6.6, h: 0.3, fontSize: 12, color: P.ice,
      });
      T(s, detail, { x: 8.3, y: y + 0.04, w: 4.1, h: 0.4, fontSize: 12.5, color: P.ice });
    });
    s.addNotes(noteFor(8));
  }

  // ================================================================ slide 9
  // A real flow, not four equal boxes: agent -> server -> console, ledger underneath.
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Demonstration" });
    head(s, "PART 4 OF 5  ·  ARCHITECTURE", "Four pieces, one process");
    deck(s, "A collector on each machine, a server that decides, a console for people, a ledger for proof.");

    const boxes = [
      ["Agent", "One program per machine. Reads installed software and reports it.",
        "Go · no shell · pinned cert"],
      ["Server", "Scores, checks permissions, signs every command.",
        "TypeScript service"],
      ["Console", "Where people approve, dispatch and read evidence.",
        "Next.js web console"],
    ];
    const xs = [MX, 5.09, 9.33];
    boxes.forEach(([role, caption, tech], i) => {
      card(s, xs[i], 2.9, 3.15, 2.0);
      T(s, role, { x: xs[i] + 0.28, y: 3.08, w: 2.6, h: 0.4, fontFace: HEAD, fontSize: 17, color: P.ink });
      T(s, caption, {
        x: xs[i] + 0.28, y: 3.52, w: 2.6, h: 0.95, fontSize: 11.5, color: P.body,
        lineSpacingMultiple: 1.15,
      });
      T(s, tech, { x: xs[i] + 0.28, y: 4.55, w: 2.6, h: 0.26, fontSize: 9, color: P.muted });
    });

    [4.12, 8.36].forEach((x) => {
      s.addShape(pres.ShapeType.line, {
        x, y: 3.9, w: 0.85, h: 0,
        line: { color: P.muted, width: 1.25, endArrowType: "triangle" },
      });
    });

    card(s, MX, 5.22, 11.63, 0.92);
    T(s, "Ledger", {
      x: MX + 0.3, y: 5.4, w: 1.5, h: 0.4, fontFace: HEAD, fontSize: 16, color: P.ink,
    });
    T(s, "Every decision is appended. Each entry seals the one before.", {
      x: 2.0, y: 5.45, w: 6.8, h: 0.4, fontSize: 12.5, color: P.body,
    });
    T(s, "hash chain · SQLite or PostgreSQL", {
      x: 8.85, y: 5.46, w: 3.25, h: 0.3, fontSize: 9, color: P.muted, align: "right",
    });
    s.addShape(pres.ShapeType.line, {
      x: 6.66, y: 4.9, w: 0, h: 0.32,
      line: { color: P.muted, width: 1.25, endArrowType: "triangle" },
    });

    T(s, "18 background workers  ·  one process to run  ·  no internet required", {
      x: MX, y: 6.42, w: 10.5, h: 0.3, fontSize: 12.5, color: P.muted,
    });
    s.addNotes(noteFor(9));
  }

  // ================================================================ slide 10
  pres.addSection({ title: "Close" });
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Close" });
    head(s, "PART 5 OF 5  ·  EVIDENCE", "A green tick is not evidence");
    deck(s, "Some of our tests passed while the feature was broken. That is worse than no test.");

    card(s, MX, 2.9, 4.3, 2.45);
    s.addImage({ path: path.join(ASSETS, "check_circle.png"), x: 2.6, y: 3.1, w: 0.75, h: 0.75 });
    T(s, "test passed", {
      x: MX, y: 3.98, w: 4.3, h: 0.42, fontFace: HEAD, fontSize: 20, color: P.ink, align: "center",
    });
    T(s, "with the feature removed", {
      x: MX, y: 4.44, w: 4.3, h: 0.3, fontSize: 12.5, bold: true, color: P.crimson, align: "center",
    });

    T(s, "Break it on purpose.", { x: 5.55, y: 2.95, w: 6.9, h: 0.5, fontFace: HEAD, fontSize: 26, color: P.ink });
    T(s, "Watch it fail.", { x: 5.55, y: 3.58, w: 6.9, h: 0.5, fontFace: HEAD, fontSize: 26, color: P.ink });
    T(s, "Restore, byte for byte.", {
      x: 5.55, y: 4.21, w: 6.9, h: 0.5, fontFace: HEAD, fontSize: 26, color: P.ink,
    });
    T(s, "It cost us time. It is the reason we trust the numbers on the next slide.", {
      x: 5.55, y: 4.98, w: 6.7, h: 0.8, fontSize: 13.5, color: P.muted, lineSpacingMultiple: 1.2,
    });

    s.addShape(pres.ShapeType.line, {
      x: MX, y: 5.85, w: 11.2, h: 0, line: { color: P.line, width: 0.75 },
    });
    T(s, "T03 — KEV 9.8  \u2192  risk \u2265 90  \u2192  24 h SLA, proved by reverting the guard", {
      x: MX, y: 6.02, w: 10.6, h: 0.35, fontSize: 13, italic: true, color: P.ink,
    });
    s.addNotes(noteFor(10));
  }

  // ================================================================ slide 11
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Close" });
    head(s, "PART 5 OF 5  ·  IMPACT AND ROADMAP", "What works, and what does not");
    deck(s, "Ten of ten acceptance scenarios pass. The limits are stated, not hidden.");

    T(s, "TODAY", { x: MX, y: 2.88, w: 4, h: 0.28, fontSize: 10.5, bold: true, charSpacing: 2.4, color: P.muted });
    T(s, "10 / 10", { x: MX, y: 3.12, w: 4.6, h: 0.9, fontFace: HEAD, fontSize: 48, color: P.ink });
    T(s, "end-to-end acceptance scenarios", { x: MX, y: 4.02, w: 4.6, h: 0.3, fontSize: 12.5, color: P.muted });

    ["73 verified / 17 failed in the board", "460 backend test files", "3,770 findings under governance"].forEach((line, i) => {
      const y = 4.58 + i * 0.55;
      s.addShape(pres.ShapeType.ellipse, {
        x: MX, y: y + 0.13, w: 0.14, h: 0.14, fill: { color: P.teal }, line: { color: P.teal, width: 0 },
      });
      T(s, line, { x: MX + 0.38, y, w: 4.9, h: 0.4, fontSize: 13.5, color: P.body });
    });

    T(s, "NEXT", { x: 6.6, y: 2.88, w: 4, h: 0.28, fontSize: 10.5, bold: true, charSpacing: 2.4, color: P.muted });
    ["External timestamp on the checkpoints", "Separate the background workers", "Network and container scanning"].forEach((line, i) => {
      const y = 3.3 + i * 0.68;
      T(s, "\u2192", { x: 6.6, y, w: 0.4, h: 0.4, fontSize: 18, color: P.crimson, fontFace: HEAD });
      T(s, line, { x: 7.05, y: y + 0.02, w: 5.3, h: 0.4, fontSize: 15.5, color: P.body });
    });
    T(s, "In that order: proof first, then scale, then reach.", {
      x: 7.05, y: 5.4, w: 5.3, h: 0.3, fontSize: 12, italic: true, color: P.muted,
    });
    s.addNotes(noteFor(11));
  }

  // ================================================================ slide 12
  {
    const s = pres.addSlide({ masterName: "DARK", sectionTitle: "Close" });
    head(s, "12  —  CONCLUSION", "Three contributions. Three limits.", true, 38);
    deck(s, "What the platform contributes, and what it does not yet do.", true);

    T(s, "CONTRIBUTED", {
      x: MX, y: 2.94, w: 5.2, h: 0.28, fontSize: 10, bold: true, charSpacing: 2.4, color: P.ice,
    });
    ["A score an operator can recompute", "Every control enforced on every path", "Evidence that verifies without trust"].forEach((line, i) => {
      const y = 3.28 + i * 0.62;
      s.addShape(pres.ShapeType.ellipse, {
        x: MX, y: y + 0.13, w: 0.14, h: 0.14, fill: { color: P.teal }, line: { color: P.teal, width: 0 },
      });
      T(s, line, { x: MX + 0.34, y, w: 5.0, h: 0.42, fontSize: 15, color: P.white });
    });

    T(s, "NOT YET", {
      x: 6.75, y: 2.94, w: 5.2, h: 0.28, fontSize: 10, bold: true, charSpacing: 2.4, color: P.ice,
    });
    ["One host", "No external timestamp", "No network scanning"].forEach((line, i) => {
      const y = 3.28 + i * 0.62;
      s.addShape(pres.ShapeType.ellipse, {
        x: 6.75, y: y + 0.13, w: 0.14, h: 0.14, fill: { color: P.crimson }, line: { color: P.crimson, width: 0 },
      });
      T(s, line, { x: 7.09, y, w: 4.8, h: 0.42, fontSize: 15, color: P.white });
    });

    s.addShape(pres.ShapeType.line, {
      x: MX, y: 5.42, w: 8.6, h: 0, line: { color: P.navyLine, width: 0.75 },
    });
    T(s, "Security you can prove, not just perform.", {
      x: MX, y: 5.62, w: 10, h: 0.45, fontFace: HEAD, fontSize: 24, color: P.ice,
    });
    T(s, "QUESTIONS", {
      x: MX, y: 6.3, w: 6, h: 0.3, fontSize: 11.5, bold: true, charSpacing: 2.6, color: P.ice,
    });
    s.addNotes(noteFor(12));
  }

  // ================================================================ slide 13
  // Hidden: never appears in the slide show. The maths, if someone asks for it.
  pres.addSection({ title: "Backup" });
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Backup" });
    s.hidden = true;
    head(s, "APPENDIX  —  NOT PRESENTED", "The score, term by term");

    const data = [
      ["Severity", "CVSS 8.8 out of 10", "35.2"],
      ["Known exploited", "used in the wild now", "+20"],
      ["Exploitation", "9 out of 10", "2.7"],
      ["Asset tier", "tier 3 of 4", "21"],
      ["Exposure", "6 out of 10 (observed cap)", "1.2"],
      ["Internet-facing", "reachable from outside", "+5"],
      ["Total", "85.1, stored as 85", "85"],
    ];
    const grid = [["Term", "How it is measured", "Points"], ...data];
    const rows = grid.map((r, i) => r.map((c, j) => ({
      text: c,
      options: {
        fontFace: BODY, fontSize: 11.5,
        color: i === 0 ? P.white : P.body,
        bold: i === 0 || i === grid.length - 1,
        align: j === 2 ? "right" : "left",
        fill: { color: i === 0 ? P.navy : i === grid.length - 1 ? P.tint : P.white },
      },
    })));

    s.addTable(rows, {
      x: MX, y: 2.85, w: 7.7, colW: [2.3, 3.7, 1.7], rowH: 0.42,
      border: { type: "solid", pt: 0.5, color: P.line },
      valign: "middle", margin: 0.08,
    });

    T(s, "Every term is shown on the row, so an operator can recompute it — and disagree with it.", {
      x: 8.9, y: 2.95, w: 3.55, h: 1.3, fontSize: 13.5, color: P.body, lineSpacingMultiple: 1.2,
    });
    T(s, "35.2 + 20 + 2.7 + 21 + 1.2 + 5 = 85.1", {
      x: 8.9, y: 4.4, w: 3.6, h: 0.35, fontSize: 13, bold: true, color: P.ink,
    });
    T(s, "Weights and caps: see section 3 of the report.", {
      x: 8.9, y: 5.5, w: 3.6, h: 0.6, fontSize: 11, color: P.muted,
    });
    s.addNotes("Not part of the ten minutes. Use only if the jury asks how the score is computed: read the terms down the left, the points down the right, and the total out loud. The slide is hidden, so it never appears in the show — open it from the slide-number box.");
  }
};
