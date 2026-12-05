// Build one or both defence decks.
//
//   node build.js            -> both
//   node build.js general    -> VMR-Defense-General.pptx
//   node build.js jury       -> VMR-Defense-Jury.pptx
//
// The skill's order is: write with pptxgenjs, then applyTheme (pptxgenjs hard-codes
// Office's palette), then validate.py and the text/visual QA.
//
// apply_theme.js is resolved from $PPTX_SKILL when that skill directory is installed, and
// otherwise from ./tools/apply_theme.js, the vendored copy of the same file. The vendored
// copy exists because the skill lives in a temp directory that does not survive cleanup.
//
// validate.py is the skill's scripts/office/validate.py (the docx skill ships the same
// validator); it is not needed to build, only to check the written deck.
const path = require("path");
const fs = require("fs");
const { createDeck, THEME } = require("./theme");

const themed = process.env.PPTX_SKILL
  ? path.join(process.env.PPTX_SKILL, "scripts", "apply_theme.js")
  : null;
const themeScript = themed && fs.existsSync(themed)
  ? themed
  : path.join(__dirname, "tools", "apply_theme.js");
const { applyTheme } = require(themeScript);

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
