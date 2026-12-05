// The general-public deck: 12 presented slides plus one hidden appendix.
//
// Every slide carries a headline (the claim) and a one-line deck (the explanation in
// plain words), so a viewer who reads only those two lines still follows the argument.
// Speaker notes are parsed from DEFENSE-SCRIPT-GENERAL.md, so the deck and the script
// cannot drift. Slide numbers in noteFor() are the script's numbers.
const path = require("path");
const { P, HEAD, MX, CW, BODY } = require("./theme");

const ASSETS = path.join(__dirname, "assets");
const COVER = path.join(__dirname, "..", "..", "cover");

/** A small numbered disc for the journey rows. */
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

module.exports = function buildGeneral({ pres, T, head, deck, badge, card, noteFor }) {
  // ================================================================ slide 1
  pres.addSection({ title: "Opening" });
  {
    const s = pres.addSlide({ masterName: "TITLE", sectionTitle: "Opening" });
    T(s, "ITEAM UNIVERSITY  ·  END-OF-STUDIES PROJECT  ·  2025-2026", {
      x: MX, y: 0.9, w: 10, h: 0.3, fontSize: 11, bold: true, charSpacing: 2.6, color: P.ice,
    });
    T(s, "Three thousand problems.\nOne week.\nWhere do you start?", {
      x: MX, y: 1.3, w: 10.6, h: 2.95, fontFace: HEAD, fontSize: 50, color: P.white,
      lineSpacingMultiple: 0.95,
    });
    T(s, "VMR — a platform that finds software weaknesses, decides which to fix first, "
      + "fixes them safely, and proves it.", {
      x: MX, y: 4.32, w: 11.2, h: 0.8, fontSize: 17.5, color: P.ice, lineSpacingMultiple: 1.15,
    });
    T(s, "Silini Montassar & Selmi Ayser", {
      x: MX, y: 5.36, w: 8, h: 0.34, fontSize: 15.5, bold: true, color: P.white,
    });
    T(s, "ITEAM University  ·  STB  ·  Academic year 2025-2026", {
      x: MX, y: 5.72, w: 8.6, h: 0.3, fontSize: 11.5, color: P.ice,
    });

    // Institutional lockup: a white plate, because the mark is navy on transparent.
    s.addShape(pres.ShapeType.roundRect, {
      x: MX, y: 6.16, w: 3.55, h: 0.95, rectRadius: 0.03,
      fill: { color: P.white }, line: { color: P.white, width: 0 },
    });
    s.addImage({ path: path.join(COVER, "iteam.png"), x: MX + 0.18, y: 6.22, w: 2.5, h: 0.82 });
    s.addImage({ path: path.join(COVER, "armoiries.png"), x: MX + 2.92, y: 6.35, w: 0.36, h: 0.57 });
    s.addNotes(noteFor(1));
  }

  // ================================================================ slide 2
  // The project introduction: what it is, the three questions, and what it is not.
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Opening" });
    head(s, "02  —  INTRODUCTION", "What VMR is, and why we built it");
    deck(s, "A platform that manages a weakness from the moment it is found to the moment "
      + "it is fixed — and proven.");

    T(s, "THE PROJECT", {
      x: MX, y: 2.9, w: 6.0, h: 0.26, fontSize: 9.5, bold: true, charSpacing: 2.2, color: P.muted,
    });
    T(s, "VMR — Vulnerability Management and Remediation. It runs on a company's own "
      + "computers and answers the three questions a security team faces every week.", {
      x: MX, y: 3.18, w: 6.0, h: 0.95, fontSize: 16.5, color: P.ink, lineSpacingMultiple: 1.15,
    });

    const questions = [
      "Which weakness do we fix first?",
      "How do we fix a live system without breaking it?",
      "How do we prove the fix was authorised and actually worked?",
    ];
    questions.forEach((q, i) => {
      const y = 4.42 + i * 0.66;
      T(s, String(i + 1).padStart(2, "0"), {
        x: MX, y: y + 0.02, w: 0.42, h: 0.3, fontSize: 11, bold: true, color: P.crimson,
      });
      T(s, q, { x: MX + 0.46, y, w: 5.7, h: 0.4, fontSize: 14.5, color: P.body });
    });

    T(s, "Built at STB (Société Tunisienne de Banque)  ·  ITEAM University  ·  2025–2026", {
      x: MX, y: 6.62, w: 8.4, h: 0.3, fontSize: 11.5, color: P.muted,
    });

    // What it is not: the three assumptions an audience brings to a security talk.
    s.addShape(pres.ShapeType.roundRect, {
      x: 7.15, y: 2.82, w: 5.33, h: 3.55, rectRadius: 0.04,
      fill: { color: P.navy }, line: { color: P.navy, width: 0 },
    });
    T(s, "WHAT IT IS NOT", {
      x: 7.45, y: 3.05, w: 4.7, h: 0.26, fontSize: 9.5, bold: true, charSpacing: 2.2, color: P.ice,
    });
    const nots = [
      ["Not antivirus.", "Antivirus blocks bad files as they arrive. This manages the holes already installed."],
      ["Not a scanner.", "The bank already scans. This starts where the scan stops."],
      ["Not cloud.", "Nothing leaves the company's network."],
    ];
    nots.forEach(([lead, rest], i) => {
      const y = 3.42 + i * 0.95;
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
    deck(s, "Each part answers a question the next part depends on.");

    const items = [
      ["The problem", "Why can't we just patch everything?"],
      ["What we built", "What does VMR actually do?"],
      ["How it works", "One weakness, from found to proven."],
      ["The system, running", "The platform, live, in four screens."],
      ["Where it stands", "What works, what doesn't, what's next."],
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
    head(s, "PART 1 OF 5  ·  THE PROBLEM", "Three thousand weaknesses.\nFour people. One week.");
    deck(s, "A bank already scans its machines. The hard part starts after the scan.");

    s.addImage({ path: path.join(ASSETS, "dotgrid.png"), x: MX, y: 2.95, w: 4.3, h: 3.583 });
    T(s, "One of them matters most. Which one?", {
      x: MX, y: 6.58, w: 4.3, h: 0.3, fontSize: 11, italic: true, color: P.muted,
    });
    T(s, "A bank runs on software: payments, salaries, loans, the mobile app.", {
      x: 5.65, y: 2.9, w: 6.75, h: 0.8, fontSize: 16.5, color: P.body, lineSpacingMultiple: 1.15,
    });
    const rows = [
      ["Fix the wrong one", "nothing improves."],
      ["Fix everything", "the payment system fails at month end."],
      ["Prove it six months later", "a screenshot in an email."],
    ];
    rows.forEach(([lead, rest], i) => {
      T(s, [
        { text: lead, options: { bold: true, color: P.ink } },
        { text: ` — ${rest}`, options: { color: P.body } },
      ], { x: 5.65, y: 3.78 + i * 0.58, w: 6.75, h: 0.5, fontSize: 15 });
    });
    T(s, "Finding problems is solved. Everything after the finding is not.", {
      x: 5.65, y: 5.62, w: 6.7, h: 0.9, fontFace: HEAD, fontSize: 21, color: P.crimson,
      lineSpacingMultiple: 1.1,
    });
    s.addNotes(noteFor(4));
  }

  // ================================================================ slide 5
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "The case" });
    head(s, "PART 2 OF 5  ·  WHAT WE BUILT", "One platform, four jobs");
    deck(s, "Find the weakness, rank it by real risk, fix it with permission, seal the proof.");

    const jobs = [
      ["clipboard", "Find", "A small helper lists what is installed on every machine."],
      ["bars", "Rank", "A score out of 100, built from six visible numbers."],
      ["padlock", "Fix", "Only with approval, inside agreed hours, one at a time."],
      ["ledger", "Prove", "Before and after, sealed into a tamper-evident logbook."],
    ];
    jobs.forEach(([icon, verb, caption], i) => {
      const x = MX + i * 2.95;
      s.addImage({ path: path.join(ASSETS, `${icon}.png`), x, y: 2.95, w: 0.54, h: 0.54 });
      T(s, verb, { x, y: 3.62, w: 2.7, h: 0.45, fontFace: HEAD, fontSize: 24, color: P.ink });
      T(s, caption, {
        x, y: 4.12, w: 2.62, h: 0.95, fontSize: 13, color: P.body, lineSpacingMultiple: 1.18,
      });
    });

    s.addShape(pres.ShapeType.line, {
      x: MX, y: 5.15, w: 11.2, h: 0, line: { color: P.line, width: 0.75 },
    });
    T(s, "One system  ·  runs on your own machines  ·  no internet connection", {
      x: MX, y: 5.3, w: 10.4, h: 0.35, fontSize: 14.5, color: P.ink,
    });
    T(s, "The order matters: ranking without proof is an opinion, and proof without ranking is paperwork.", {
      x: MX, y: 5.86, w: 10.6, h: 0.35, fontSize: 13, italic: true, color: P.muted,
    });
    s.addNotes(noteFor(5));
  }

  // ================================================================ slide 6
  // One finding's journey: the pipeline is abstract, this finding is not.
  pres.addSection({ title: "How it works" });
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "How it works" });
    head(s, "PART 3 OF 5  ·  HOW IT WORKS", "One weakness, from found to proven");
    deck(s, "Every finding follows the same path. Here is one, with the numbers on screen.");

    const steps = [
      ["FOUND", "The helper on the payment server reports a package with a known hole.",
        "package · version · machine"],
      ["RANKED", "Severity 35 + exploited 20 + maturity 3 + tier 21 + exposure 1 + internet 5.",
        "= 85 / 100 · every term visible"],
      ["FIXED", "Approved, inside the window, one operation, signed command.",
        "refused outside the window"],
      ["PROVEN", "State before and after recorded; the entry sealed into the chain.",
        "tamper-evident"],
    ];
    steps.forEach(([stage, what, evidence], i) => {
      const y = 2.88 + i * 0.9;
      s.addShape(pres.ShapeType.line, {
        x: MX, y: y - 0.06, w: 11.2, h: 0, line: { color: P.line, width: 0.75 },
      });
      stepDisc(s, pres, T, i + 1, MX, y + 0.1);
      if (i === 1) {
        T(s, [
          { text: "RANKED ", options: { bold: true, color: P.ink } },
          { text: "85", options: { bold: true, color: P.crimson } },
        ], { x: MX + 0.6, y: y + 0.04, w: 2.0, h: 0.4, fontSize: 15 });
      } else {
        T(s, stage, { x: MX + 0.6, y: y + 0.04, w: 2.0, h: 0.4, fontSize: 15, bold: true, color: P.ink });
      }
      T(s, what, { x: 3.0, y: y + 0.02, w: 5.7, h: 0.6, fontSize: 13.5, color: P.body });
      T(s, evidence, { x: 8.85, y: y + 0.06, w: 3.6, h: 0.5, fontSize: 11.5, color: P.muted });
    });

    T(s, "A refusal is an outcome too — with a reason and an audit entry.", {
      x: MX, y: 6.62, w: 10.5, h: 0.3, fontSize: 12.5, italic: true, color: P.muted,
    });
    s.addNotes(noteFor(6));
  }

  // ================================================================ slide 7
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "How it works" });
    head(s, "PART 3 OF 5  ·  WHAT YOU GET", "Three things, and what each one buys you");
    deck(s, "Each one solves a failure we saw at the bank.");

    const cards = [
      ["bars", "A score you can explain", "You can defend the order.",
        "six numbers, all visible", "A priority nobody could defend, so the loudest team won."],
      ["padlock", "Changes nobody can sneak through", "The change board says yes.",
        "approval · agreed hours · no freeze · one at a time",
        "A change nobody could stop, or prove was approved."],
      ["ledger", "A record that survives an audit", "The auditor checks alone.",
        "107,000 entries re-verified in seconds",
        "A folder of screenshots, trusted only by whoever took it."],
    ];
    cards.forEach(([icon, title, value, evidence, failure], i) => {
      const x = MX + i * 3.87;
      card(s, x, 2.85, 3.55, 3.47);
      s.addImage({ path: path.join(ASSETS, `${icon}.png`), x: x + 0.3, y: 3.02, w: 0.44, h: 0.44 });
      T(s, title, {
        x: x + 0.3, y: 3.54, w: 2.95, h: 0.72, fontFace: HEAD, fontSize: 18, color: P.ink,
        lineSpacingMultiple: 1.02,
      });
      T(s, value, { x: x + 0.3, y: 4.28, w: 2.95, h: 0.45, fontSize: 13, bold: true, color: P.crimson });
      T(s, evidence, {
        x: x + 0.3, y: 4.78, w: 2.95, h: 0.5, fontSize: 10, color: P.muted, lineSpacingMultiple: 1.15,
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
    head(s, "PART 4 OF 5  ·  THE SYSTEM, RUNNING", "The platform, live", true);
    deck(s, "Four screens. For each one, here is what to watch.", true);

    T(s, "THE SCREEN", {
      x: MX, y: 2.6, w: 6.4, h: 0.24, fontSize: 9, bold: true, charSpacing: 2.2, color: P.ice,
    });
    T(s, "THE NUMBER", {
      x: 8.3, y: 2.6, w: 4.1, h: 0.24, fontSize: 9, bold: true, charSpacing: 2.2, color: P.ice,
    });

    const stops = [
      ["The estate on one screen", "Every machine, its risk, and whether it is reachable.",
        "3 machines, all offline, overall risk 64"],
      ["The queue, sorted by danger", "Not by date. By the score, term by term.",
        "3,770 findings, 184 exploited"],
      ["A refusal, with a reason", "The gate names the rule that stopped it.",
        "outside the agreed hours"],
      ["The whole logbook, checked", "One button re-hashes every entry.",
        "107,000 entries in seconds"],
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
    head(s, "PART 4 OF 5  ·  UNDER THE HOOD", "Four parts, one program");
    deck(s, "A collector on each machine, a server that decides, a console for people, "
      + "a ledger for proof.");

    const boxes = [
      ["Agent", "One small program per machine. Reads installed software and reports it.",
        "Go · nothing to install"],
      ["Server", "Scores, checks permissions, signs every command.",
        "TypeScript service"],
      ["Console", "Where people approve, dispatch and read evidence.",
        "web application"],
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

    // Connectors between the three boxes.
    [4.12, 8.36].forEach((x) => {
      s.addShape(pres.ShapeType.line, {
        x, y: 3.9, w: 0.85, h: 0,
        line: { color: P.muted, width: 1.25, endArrowType: "triangle" },
      });
    });

    // The ledger, written by the server, read by the console.
    card(s, MX, 5.22, 11.63, 0.92);
    T(s, "Ledger", {
      x: MX + 0.3, y: 5.4, w: 1.5, h: 0.4, fontFace: HEAD, fontSize: 16, color: P.ink,
    });
    T(s, "Every decision is appended. Each entry seals the one before.", {
      x: 2.0, y: 5.45, w: 6.8, h: 0.4, fontSize: 12.5, color: P.body,
    });
    T(s, "hash-chained record", {
      x: 9.0, y: 5.46, w: 3.1, h: 0.3, fontSize: 9, color: P.muted, align: "right",
    });
    s.addShape(pres.ShapeType.line, {
      x: 6.66, y: 4.9, w: 0, h: 0.32,
      line: { color: P.muted, width: 1.25, endArrowType: "triangle" },
    });

    T(s, "One process to run  ·  no internet needed", {
      x: MX, y: 6.42, w: 8, h: 0.3, fontSize: 13, color: P.muted,
    });
    s.addNotes(noteFor(9));
  }

  // ================================================================ slide 10
  pres.addSection({ title: "Close" });
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Close" });
    head(s, "PART 5 OF 5  ·  EVIDENCE", "Our tests passed while the feature was broken");
    deck(s, "A green tick is not evidence. So we made one rule mechanical.");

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
      x: MX, y: 6.0, w: 11.2, h: 0, line: { color: P.line, width: 0.75 },
    });
    T(s, "A fix is not done until its test fails without it.", {
      x: MX, y: 6.18, w: 10.6, h: 0.35, fontSize: 14, italic: true, color: P.ink,
    });
    s.addNotes(noteFor(10));
  }

  // ================================================================ slide 11
  {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: "Close" });
    head(s, "PART 5 OF 5  ·  WHERE IT STANDS", "It works. It has not met a whole bank yet.");
    deck(s, "Ten of ten acceptance scenarios pass. The limits are stated, not hidden.");

    T(s, "TODAY", { x: MX, y: 2.88, w: 4, h: 0.28, fontSize: 10.5, bold: true, charSpacing: 2.4, color: P.muted });
    T(s, "10 / 10", { x: MX, y: 3.12, w: 4.6, h: 0.9, fontFace: HEAD, fontSize: 48, color: P.ink });
    T(s, "end-to-end tests passed", { x: MX, y: 4.02, w: 4.6, h: 0.3, fontSize: 12.5, color: P.muted });

    ["Runs on ordinary Windows machines", "3,770 findings under governance",
      "107,000 audit entries"].forEach((line, i) => {
      const y = 4.58 + i * 0.55;
      s.addShape(pres.ShapeType.ellipse, {
        x: MX, y: y + 0.13, w: 0.14, h: 0.14, fill: { color: P.teal }, line: { color: P.teal, width: 0 },
      });
      T(s, line, { x: MX + 0.38, y, w: 4.9, h: 0.4, fontSize: 14, color: P.body });
    });

    T(s, "NEXT", { x: 6.6, y: 2.88, w: 4, h: 0.28, fontSize: 10.5, bold: true, charSpacing: 2.4, color: P.muted });
    ["Proof that stands on its own", "More than one machine", "Network equipment"].forEach((line, i) => {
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
    head(s, "12  —  CONCLUSION", "Finding problems was already solved.\nDeciding, changing and proving was not.",
      true, 34);
    deck(s, "So we built the part after the scan — and we can show it working.", true);

    s.addShape(pres.ShapeType.line, {
      x: MX, y: 3.05, w: 8.6, h: 0, line: { color: P.navyLine, width: 0.75 },
    });
    T(s, "Find it. Rank it. Fix it. Prove it.", {
      x: MX, y: 3.25, w: 11, h: 0.7, fontFace: HEAD, fontSize: 32, color: P.white,
    });
    T(s, "Most tools tell you what is wrong. This one finishes the job.", {
      x: MX, y: 4.3, w: 10.4, h: 0.45, fontSize: 18, color: P.ice,
    });
    T(s, "Security you can prove, not just perform.", {
      x: MX, y: 4.98, w: 10, h: 0.4, fontSize: 14, italic: true, color: P.ice,
    });
    T(s, "QUESTIONS", {
      x: MX, y: 6.42, w: 6, h: 0.3, fontSize: 11.5, bold: true, charSpacing: 2.6, color: P.ice,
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

    T(s, "Every term is shown on the row, so anyone can recompute it — and disagree with it.", {
      x: 8.9, y: 2.95, w: 3.55, h: 1.3, fontSize: 13.5, color: P.body, lineSpacingMultiple: 1.2,
    });
    T(s, "35.2 + 20 + 2.7 + 21 + 1.2 + 5 = 85.1", {
      x: 8.9, y: 4.4, w: 3.6, h: 0.35, fontSize: 13, bold: true, color: P.ink,
    });
    T(s, "Weights and caps: see section 3 of the report.", {
      x: 8.9, y: 5.5, w: 3.6, h: 0.6, fontSize: 11, color: P.muted,
    });
    s.addNotes("Not part of the ten minutes. Use only if someone asks how the score is computed: read the terms down the left, the points down the right, and the total out loud. The slide is hidden, so it never appears in the show — open it from the slide-number box.");
  }
};
