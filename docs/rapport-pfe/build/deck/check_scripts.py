"""Check both defence scripts against their own timing tables.

Parses the '## Slide N - Title (m:ss)' sections, joins the spoken '>' lines the same way
the deck builder does (a trailing hyphen means the word was split across lines), and
compares the measured speech time with the slot in the table. Exit 1 on any mismatch.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WPM = 150
TOLERANCE_S = 20

HEAD = re.compile(r"^## Slide (\d+)\s+[—–-]\s+(.+?)\s+\((\d+):(\d+)\)\s*$", re.M)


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


def parse(path: Path):
    text = path.read_text(encoding="utf-8")
    sections = []
    matches = list(HEAD.finditer(text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[m.end():end]
        spoken = [ln[2:].strip() for ln in body.splitlines() if ln.startswith("> ")]
        sections.append({
            "n": int(m.group(1)),
            "title": m.group(2),
            "slot": int(m.group(3)) * 60 + int(m.group(4)),
            "words": len(join_spoken(spoken).split()),
        })
    return sections


def main() -> int:
    failed = False
    for name in ("DEFENSE-SCRIPT-GENERAL.md", "DEFENSE-SCRIPT.md"):
        path = ROOT / name
        rows = parse(path)
        if not rows:
            print(f"{name}: NO SLIDES PARSED")
            return 1
        print(name)
        for r in rows:
            sec = round(r["words"] / WPM * 60)
            # A demo slide runs short on purpose: the clicks fill the slot.
            demo = "demo" in r["title"].lower() or "live" in r["title"].lower()
            late = sec > r["slot"] + TOLERANCE_S
            early = (not demo) and sec < r["slot"] - TOLERANCE_S
            flag = "   <-- over slot" if late else ("   <-- under slot" if early else "")
            failed |= bool(flag)
            print(f"  {r['n']:>2}  {r['title'][:36]:<36} slot {r['slot']//60}:{r['slot']%60:02d}"
                  f"  words {r['words']:>3}  speech {sec//60}:{sec%60:02d}{flag}")
        tw = sum(r["words"] for r in rows)
        ts = round(tw / WPM * 60)
        tslot = sum(r["slot"] for r in rows)
        print(f"      TOTAL words {tw}  speech {ts//60}:{ts%60:02d}  "
              f"slots {tslot//60}:{tslot%60:02d}  slack {(tslot-ts)//60}:{(tslot-ts)%60:02d}")
        if tslot > 600:
            print("      SLOTS EXCEED 10:00")
            failed = True
        if ts > 555:
            print("      SPEECH LEAVES UNDER 45s OF SLACK")
            failed = True
        # the table in the document must agree with the measurement
        text = path.read_text(encoding="utf-8")
        table = re.findall(r"^\| (\d+) \| .+? \| (\d+):(\d+) \| (\d+) \|", text, re.M)
        if len(table) != len(rows):
            print(f"      TABLE ROWS {len(table)} != SLIDES {len(rows)}")
            failed = True
        for (n, mm, ss, words), row in zip(table, rows):
            if int(n) != row["n"] or int(mm) * 60 + int(ss) != row["slot"] or int(words) != row["words"]:
                print(f"      TABLE MISMATCH slide {n}: table {mm}:{ss}/{words}w, measured "
                      f"{row['slot']//60}:{row['slot']%60:02d}/{row['words']}w")
                failed = True
        print()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
