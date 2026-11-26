// Shared deck language: palette, fonts, slide masters, text helpers, note parsing.
//
// Both defence decks (general audience and jury) are built from this module, so a change
// to a margin, a colour or the footer lands in both. The only thing a deck owns is its
// slides and the script its speaker notes come from.
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

// ------------------------------------------------------------------ palette
// The report's own tokens (docs/rapport-pfe/build/docxkit.py + cover_short.py).
const P = {
  navy: "1F3355",
  navyLift: "2A4066",
  navyLine: "3B547F",
  ink: "0F172A",
  body: "1E293B",
  muted: "64748B",
  line: "D5DCE5",
  paper: "FFFFFF",
  tint: "F1F4F8",
  ice: "C9D6E8",
  white: "FFFFFF",
  crimson: "8C1D2C",
  teal: "0F766E",
};

const HEAD = "Cambria";   // safe-list serif: renders true-to-width everywhere
const BODY = "Calibri";

const MX = 0.85;          // left/right margin
const CW = 11.633;        // content width (13.333 - 2*0.85)
const RIGHT = MX + CW;

const THEME = {
  name: "VMR Navy",
  headFontFace: HEAD,
  bodyFontFace: BODY,
  colors: {
    dk1: P.navy, lt1: P.paper, dk2: P.ink, lt2: P.tint,
    accent1: P.crimson, accent2: P.teal, accent3: P.muted,
    accent4: "B45309", accent5: P.ice, accent6: P.line,
    hlink: P.teal, folHlink: P.muted,
  },
};

// ------------------------------------------------------------------ notes
/** Join wrapped script lines; a trailing hyphen means the word was split. */
function joinSpoken(lines) {
  let out = "";
  for (const line of lines) {
    if (!out) out = line;
    else if (out.endsWith("-")) out += line;
    else out += " " + line;
  }
  return out.replace(/\s+/g, " ").trim();
}

/** Map slide number -> { spoken, cue } from a defence script. */
function parseNotes(scriptPath) {
  const md = fs.readFileSync(scriptPath, "utf8");
  const parts = md.split(/^## Slide (\d+) — (.+?) \(\d+:\d+\)$/m);
  const notes = {};
  for (let i = 1; i < parts.length; i += 3) {
    const n = Number(parts[i]);
    const body = parts[i + 2] || "";
    const spoken = [];
    let cue = "";
    let inCue = false;
    for (const raw of body.split("\n")) {
      const line = raw.trim();
      if (line.startsWith("> ")) { spoken.push(line.slice(2)); continue; }
      if (/^\*\*Cue:\*\*/.test(line)) { inCue = true; cue = line.replace(/^\*\*Cue:\*\*\s*/, ""); continue; }
      if (inCue) {
        if (!line || line.startsWith("**") || line.startsWith("##") || line === "---") inCue = false;
        else cue += " " + line;
      }
    }
    notes[n] = { spoken: joinSpoken(spoken), cue: cue.replace(/\s+/g, " ").trim() };
  }
  return notes;
}

// ------------------------------------------------------------------ deck
function createDeck({ scriptPath, title, subject }) {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE";                       // 13.333 x 7.5, before any slide
  pres.title = title;
  pres.subject = subject;
  pres.author = "Silini Montassar & Selmi Ayser";
  pres.company = "ITEAM University";

  const notes = parseNotes(scriptPath);
  const noteFor = (n, extra = "") => {
    const { spoken, cue } = notes[n] || { spoken: "", cue: "" };
    return [spoken, cue ? `\n\nCUE  ${cue}` : "", extra].filter(Boolean).join("");
  };

  /** Text box with the deck's defaults; every call is its own options object. */
  function T(slide, text, o) {
    slide.addText(text, {
      fontFace: BODY, fontSize: 16, color: P.body, margin: 0,
      isTextBox: true, valign: "top", lineSpacingMultiple: 1.0,
      ...o,
    });
  }

  function head(slide, eyebrow, title, dark = false, size = 36) {
    T(slide, eyebrow, {
      x: MX, y: 0.56, w: 9.5, h: 0.3,
      fontSize: 10.5, bold: true, charSpacing: 2.4,
      color: dark ? P.ice : P.muted,
    });
    T(slide, title, {
      x: MX, y: 0.92, w: CW, h: 1.25,
      fontFace: HEAD, fontSize: size,
      color: dark ? P.white : P.ink, lineSpacingMultiple: 0.94,
    });
  }

  /**
   * One-sentence explanation under every headline: what the slide claims, in plain
   * words. A viewer who reads only the headline and this line still gets the point.
   */
  function deck(slide, text, dark = false) {
    T(slide, text, {
      x: MX, y: 2.18, w: 10.9, h: 0.52,
      fontSize: 15.5, color: dark ? P.ice : P.muted,
      lineSpacingMultiple: 1.1,
    });
  }

  function badge(slide, n, x, y, d = 0.72, dark = false) {
    slide.addShape(pres.ShapeType.ellipse, {
      x, y, w: d, h: d,
      fill: { color: dark ? P.navyLift : P.tint },
      line: { color: dark ? P.navyLine : P.line, width: 1 },
    });
    T(slide, String(n).padStart(2, "0"), {
      x, y, w: d, h: d, fontSize: 15, bold: true,
      color: dark ? P.ice : P.navy, align: "center", valign: "middle",
    });
  }

  function card(slide, x, y, w, h) {
    slide.addShape(pres.ShapeType.roundRect, {
      x, y, w, h, rectRadius: 0.04,
      fill: { color: P.tint }, line: { color: P.line, width: 0.75 },
    });
  }

  pres.defineSlideMaster({
    title: "TITLE",
    background: { color: P.navy },
    objects: [],
  });

  pres.defineSlideMaster({
    title: "CONTENT",
    background: { color: P.paper },
    objects: [{
      text: {
        text: "VMR  ·  ITEAM University  ·  2025-2026",
        options: {
          x: MX, y: 7.04, w: 6.5, h: 0.26, fontFace: BODY, fontSize: 9.5,
          color: P.muted, margin: 0, valign: "middle", isTextBox: true,
        },
      },
    }],
    slideNumber: {
      x: RIGHT - 0.45, y: 7.04, w: 0.45, h: 0.26,
      fontFace: BODY, fontSize: 9.5, color: P.muted, align: "right",
    },
  });

  pres.defineSlideMaster({
    title: "DARK",
    background: { color: P.navy },
    objects: [{
      text: {
        text: "VMR  ·  ITEAM University  ·  2025-2026",
        options: {
          x: MX, y: 7.04, w: 6.5, h: 0.26, fontFace: BODY, fontSize: 9.5,
          color: P.ice, margin: 0, valign: "middle", isTextBox: true,
        },
      },
    }],
    slideNumber: {
      x: RIGHT - 0.45, y: 7.04, w: 0.45, h: 0.26,
      fontFace: BODY, fontSize: 9.5, color: P.ice, align: "right",
    },
  });

  return { pres, T, head, deck, badge, card, noteFor, notes };
}

module.exports = { P, HEAD, BODY, MX, CW, RIGHT, THEME, createDeck, parseNotes, joinSpoken };
