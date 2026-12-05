"""Structural + content checks on the generated report DOCX."""
from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path

from docx import Document

from docxtext import text_of

DOCX = Path(__file__).resolve().parents[1] / "VMR-PFE-Report-Short.docx"


def main() -> int:
    z = zipfile.ZipFile(DOCX)
    xml = z.read("word/document.xml").decode("utf-8")
    settings = z.read("word/settings.xml").decode("utf-8")

    print("size MB:", round(DOCX.stat().st_size / 1048576, 2))
    media = [n for n in z.namelist() if n.startswith("word/media/")]
    print("media files:", len(media))

    print("TOC field:", 'TOC \\o' in xml)
    print("LOF/LOT fields:", xml.count('TOC \\h \\z \\c'))
    print("updateFields:", "updateFields" in settings)
    print("SEQ figure fields:", len(re.findall(r"SEQ Figure", xml)))
    print("SEQ table fields:", len(re.findall(r"SEQ Table", xml)))
    print("PAGE fields:", len(re.findall(r"PAGE", xml)))

    d = Document(DOCX)
    print("paragraphs:", len(d.paragraphs), "tables:", len(d.tables), "sections:", len(d.sections))

    stray = []
    for par in d.paragraphs:
        if "**" in text_of(par) or "`" in text_of(par):
            stray.append(text_of(par))
    print("stray markup paragraphs:", len(stray))
    for t in stray[:8]:
        print("   !", t[:140])

    caps = [text_of(p) for p in d.paragraphs if p.style.name == "Caption"]
    print("captions:", len(caps))
    for c in caps[:3] + caps[-3:]:
        print("   ", c[:110])

    heads = [(p.style.name, text_of(p)) for p in d.paragraphs
             if p.style.name.startswith("Heading")]
    print("headings:", len(heads))
    levels = {}
    for style, _ in heads:
        levels[style] = levels.get(style, 0) + 1
    print("  by level:", levels)

    # duplicate heading numbers (e.g. two 3.11.4)
    numbered = [t for _, t in heads if re.match(r"^\d+(\.\d+)*\s", t)]
    seen: dict[str, int] = {}
    for t in numbered:
        num = t.split(" ")[0]
        seen[num] = seen.get(num, 0) + 1
    dupes = {k: v for k, v in seen.items() if v > 1}
    print("duplicate section numbers:", dupes)

    # placeholder audit: only cover/supervisor fields may remain
    allowed = {
        "[Author Full Name]", "[Academic Supervisor]", "[Industrial Supervisor]",
        "[Host Company]", "[University Name]", "[2025 / 2026]",
        # Deliberate, code-shaped occurrences in the prose: a table-index expression
        # in the risk formula, an illustrative policy JSON array, and a paragraph
        # that quotes the JavaScript stringification defect by name.
        "[criticality]", '["2026-12-24", "2026-12-31"]', "[object Object]",
    }
    text = "\n".join(text_of(p) for p in d.paragraphs)
    for table in d.tables:
        for row in table.rows:
            for cell in row.cells:
                text += "\n" + cell.text
    found = set(re.findall(r"\[[^\]\n]{2,40}\]", text))
    print("bracketed tokens:", sorted(found))
    unexpected = {f for f in found if f not in allowed}
    print("unexpected bracketed tokens:", sorted(unexpected))

    # sentence-level sanity: very long paragraphs and empty headings
    empty = [t for s, t in heads if not t.strip()]
    print("empty headings:", len(empty))
    return 0


if __name__ == "__main__":
    sys.exit(main())
