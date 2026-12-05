"""Paragraph text that includes field results.

python-docx's ``Paragraph.text`` walks the direct ``w:r`` children only. A complex
field's cached result is a direct run, so it is visible; Word normalises complex
fields to ``w:fldSimple`` on save and nests the result run inside it, so the same
caption reads "Table 1 - ..." before a Word pass and "Table  - ..." after one.
The document still displays the number. Iterating ``w:t`` elements in document
order reads both shapes.
"""
from __future__ import annotations

from docx.oxml.ns import qn


def text_of(par) -> str:
    return "".join(t.text or "" for t in par._p.iter(qn("w:t")))
