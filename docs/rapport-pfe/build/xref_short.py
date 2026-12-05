"""Cross-reference audit on the generated DOCX.

* every "Figure N" / "Table N" mentioned in the prose must exist;
* every figure and table should be mentioned at least once;
* every "section X.Y" must match a heading;
* report the longest paragraphs (readability) and repeated words.
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

from docx import Document

from docxtext import text_of

DOCX = Path(__file__).resolve().parents[1] / "VMR-PFE-Report-Short.docx"


def main() -> int:
    d = Document(DOCX)
    paras = [text_of(p) for p in d.paragraphs]
    caps = [text_of(p) for p in d.paragraphs if p.style.name == "Caption"]
    heads = [text_of(p).strip() for p in d.paragraphs if p.style.name.startswith("Heading")]

    body = "\n".join(paras)
    fig_caps = sorted({int(m.group(1)) for c in caps
                       for m in [re.match(r"Figure (\d+)", c)] if m})
    tab_caps = sorted({int(m.group(1)) for c in caps
                       for m in [re.match(r"Table (\d+)", c)] if m})

    fig_refs = sorted({int(x) for x in re.findall(r"\bFigure (\d{1,2})\b", body)})
    tab_refs = sorted({int(x) for x in re.findall(r"\bTable (\d{1,2})\b", body)})

    print("figures:", fig_caps)
    print("figure refs:", fig_refs)
    print("  refs with no figure:", [x for x in fig_refs if x not in fig_caps])
    print("  figures never referenced:", [x for x in fig_caps if x not in fig_refs])
    print("tables:", len(tab_caps), "refs:", len(tab_refs))
    print("  refs with no table:", [x for x in tab_refs if x not in tab_caps])
    print("  tables never referenced:", [x for x in tab_caps if x not in tab_refs][:40])

    nums = set()
    for h in heads:
        m = re.match(r"^(\d+(?:\.\d+)*)\s", h)
        if m:
            nums.add(m.group(1))
    sec_refs = sorted(set(re.findall(r"\bsection (\d+(?:\.\d+)*)", body)))
    print("section refs:", len(sec_refs))
    print("  refs with no heading:", [s for s in sec_refs if s not in nums])

    print("\nlongest paragraphs:")
    for t in sorted(paras, key=len, reverse=True)[:5]:
        print(f"  {len(t):4d} chars: {t[:90]!r}")

    words = Counter(re.findall(r"\b[a-z]{4,}\b", body.lower()))
    print("\nmost repeated:", words.most_common(12))

    doubts = [p for p in paras if "  " in p.replace("\t", " ")]
    print("\ndouble spaces:", len(doubts))
    for p in doubts[:5]:
        print("   ", p[:100])

    print("\nplaceholder-like text:")
    for p in paras:
        if re.search(r"\b(TODO|TBD|FIXME|XXX|lorem)\b", p, re.I):
            print("   ", p[:120])
    return 0


if __name__ == "__main__":
    sys.exit(main())
