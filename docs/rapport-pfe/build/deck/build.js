// Build one or both defence decks.
//
//   node build.js            -> both
//   node build.js general    -> VMR-Defense-General.pptx
//   node build.js jury       -> VMR-Defense-Jury.pptx
//
// Needs NODE_PATH pointing at this folder's node_modules (apply_theme.js lives in the
// pptx skill and resolves pptxgenjs through NODE_PATH) and PPTX_SKILL pointing at the
// skill directory:
//
//   $env:PPTX_SKILL="$env:TEMP\anthropic-skills\skills\pptx"
//   $env:NODE_PATH="$PWD\node_modules"
//
// The skill's order is: write with pptxgenjs, then applyTheme (pptxgenjs hard-codes
// Office's palette), then validate.py and the text/visual QA.
//
// validate.py lives at $env:PPTX_SKILL\scripts\office\validate.py — NOT scripts\validate.py,
// which does not exist and fails with a bare "can't open file".
const path = require("path");
const { createDeck, THEME } = require("./theme");
const { applyTheme } = require(path.join(process.env.PPTX_SKILL, "scripts", "apply_theme.js"));

const ROOT = path.join(__dirname, "..", "..");

const DECKS = {
  general: {
    out: path.join(ROOT, "VMR-Defense-General.pptx"),
    script: path.join(ROOT, "DEFENSE-SCRIPT-GENERAL.md"),
    title: "VMR - find it, rank it, fix it, prove it",
    subject: "End-of-studies project defence, 10 minutes, general audience",
    slides: require("./slides-general"),
  },
  jury: {
    out: path.join(ROOT, "VMR-Defense-Jury.pptx"),
    script: path.join(ROOT, "DEFENSE-SCRIPT.md"),
    title: "VMR - Vulnerability Management and Remediation",
    subject: "End-of-studies project defence, 10 minutes, PFE jury",
    slides: require("./slides-jury"),
  },
};

async function build(key) {
  const spec = DECKS[key];
  const deck = createDeck({ scriptPath: spec.script, title: spec.title, subject: spec.subject });
  spec.slides(deck);
  await deck.pres.writeFile({ fileName: spec.out });
  await applyTheme(spec.out, THEME);
  console.log(`wrote ${spec.out}  (${deck.pres._slides.length} slides)`);
}

(async () => {
  const arg = (process.argv[2] || "all").toLowerCase();
  const keys = arg === "all" ? Object.keys(DECKS) : [arg];
  for (const key of keys) {
    if (!DECKS[key]) {
      console.error(`unknown deck "${key}" - use general, jury or all`);
      process.exit(2);
    }
    await build(key);
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
