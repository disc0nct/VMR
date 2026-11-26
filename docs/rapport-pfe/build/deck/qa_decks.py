"""Structural QA for both decks.

Checks, per deck:
  - slide count and hidden flags
  - every slide carries speaker notes
  - each note matches the script's spoken text for that slide number
  - no shape extends past the slide edge
Exit 1 on any failure.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from pptx import Presentation

ROOT = Path(__file__).resolve().parents[2]
DECK_DIR = ROOT / "build" / "deck"

DECKS = {
    "VMR-Defense-General.pptx": "DEFENSE-SCRIPT-GENERAL.md",
    "VMR-Defense-Jury.pptx": "DEFENSE-SCRIPT.md",
}

HEAD = re.compile(r"^## Slide (\d+)\s+[—–-]\s+(.+?)\s+\((\d+):(\d+)\)\s*$", re.M)
EMU_IN = 914400


def join_spoken(lines: list[str]) -> str:
    out = ""
    for line in lines:
        if not out:
            out = line
        elif out.endswith("-"):
            out += line
        else:
            out += " " + line
    return re.sub(r"\s+", " ", out).strip()


def script_notes(path: Path) -> dict[int, str]:
    text = path.read_text(encoding="utf-8")
    matches = list(HEAD.finditer(text))
    out = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[m.end():end]
        spoken = [ln[2:].strip() for ln in body.splitlines() if ln.startswith("> ")]
        out[int(m.group(1))] = join_spoken(spoken)
    return out


def norm(s: str) -> str:
    s = s.replace("\u2019", "'").replace("\u2018", "'")
    s = s.replace("\u201c", '"').replace("\u201d", '"')
    s = s.replace("\u2014", "-").replace("\u2013", "-")
    return re.sub(r"\s+", " ", s).strip().lower()


def main() -> int:
    failed = False
    for deck_name, script_name in DECKS.items():
        deck = ROOT / deck_name
        pres = Presentation(deck)
        notes = script_notes(ROOT / script_name)
        width = pres.slide_width / EMU_IN
        height = pres.slide_height / EMU_IN
        print(f"{deck_name}: {len(pres.slides)} slides, {width:.3f} x {height:.3f} in")
        for i, slide in enumerate(pres.slides, 1):
            hidden = slide.element.get("show") == "0"
            text = slide.notes_slide.notes_text_frame.text.strip() if slide.has_notes_slide else ""
            words = len(text.split())
            problems = []
            if not text:
                problems.append("NO NOTES")
            elif i in notes and norm(notes[i]) not in norm(text):
                problems.append("NOTE DOES NOT MATCH SCRIPT")
            for sh in slide.shapes:
                try:
                    right = (sh.left + sh.width) / EMU_IN
                    bottom = (sh.top + sh.height) / EMU_IN
                except TypeError:
                    continue
                if right > width + 0.02 or bottom > height + 0.02:
                    problems.append(f"'{sh.name}' past edge ({right:.2f}x{bottom:.2f})")
            flag = "HIDDEN" if hidden else "      "
            print(f"  {i:>2} {flag} notes={words:>3}w  "
                  f"{'OK' if not problems else ' | '.join(problems)}")
            failed |= bool(problems)
        # the appendix must be hidden, everything else visible
        hidden_idx = [i for i, s in enumerate(pres.slides, 1) if s.element.get("show") == "0"]
        if hidden_idx != [len(pres.slides)]:
            print(f"  HIDDEN SLIDES {hidden_idx} - expected only the last one")
            failed = True
        print()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
