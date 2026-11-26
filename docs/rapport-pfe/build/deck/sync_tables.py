"""Rewrite the timing tables in both defence scripts from the measured spoken text.

The table is a claim about the script; hand-editing it drifts. This recomputes every row
from the '>' lines (same join rule as the deck builder) and rewrites the data rows and the
total row in place. Idempotent: running it twice changes nothing the second time.

    python sync_tables.py [--check]
"""
from __future__ import annotations

import re
import sys

from check_scripts import ROOT, WPM, parse

TABLE_HEAD = "| # | Slide | Slot | Words | Speech @150 wpm |"
ROW = re.compile(r"^\| (\d+) \| (.+?) \| (\d+):(\d+) \| (\d+) \| (\d+):(\d+) \|$", re.M)
TOTAL = re.compile(r"^\| \| \*\*Total\*\* \| \*\*(\d+):(\d+)\*\* \| \*\*([\d,]+)\*\* \| "
                   r"\*\*(\d+):(\d+)\*\* \|$", re.M)


def fmt(seconds: int) -> str:
    return f"{seconds // 60}:{seconds % 60:02d}"


def rebuild(text: str, rows) -> str:
    lines = text.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip() != TABLE_HEAD:
            out.append(line)
            i += 1
            continue
        out.append(line)
        out.append(lines[i + 1])  # the |---| separator
        i += 2
        # consume every remaining table line: data rows, the old total, anything malformed
        while i < len(lines) and lines[i].startswith("|"):
            i += 1
        for r in rows:
            out.append(f"| {r['n']} | {r['title']} | {fmt(r['slot'])} | {r['words']} | "
                       f"{fmt(round(r['words'] / WPM * 60))} |")
        total_words = sum(r["words"] for r in rows)
        out.append(f"| | **Total** | **{fmt(sum(r['slot'] for r in rows))}** | "
                   f"**{total_words:,}** | **{fmt(round(total_words / WPM * 60))}** |")
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def main() -> int:
    check_only = "--check" in sys.argv
    bad = False
    for name in ("DEFENSE-SCRIPT-GENERAL.md", "DEFENSE-SCRIPT.md"):
        path = ROOT / name
        text = path.read_text(encoding="utf-8")
        rows = parse(path)
        new = rebuild(text, rows)
        changed = new != text
        bad |= changed
        if changed and not check_only:
            path.write_text(new, encoding="utf-8")
        total_words = sum(r["words"] for r in rows)
        print(f"{name}: {len(rows)} slides, {total_words} words, "
              f"{fmt(round(total_words / WPM * 60))} speech, "
              f"{fmt(sum(r['slot'] for r in rows))} slots"
              f"{'  -> table rewritten' if changed and not check_only else ''}"
              f"{'  -> TABLE STALE' if changed and check_only else ''}")
    return 1 if (bad and check_only) else 0


if __name__ == "__main__":
    sys.exit(main())
