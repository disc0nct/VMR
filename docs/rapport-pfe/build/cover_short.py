"""Cover page for the short edition.

Mirrors the ITEAM / Ministry cover convention: three-column letterhead
(institution mark, ministry block, national arms), a serif programme
title, the project title inside a ruled box, then the candidate, host
organisation, supervisors and academic year stacked down the page.
"""
from __future__ import annotations

from pathlib import Path

from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Cm, Pt, RGBColor

from docxkit import INK, MUTED, _el

HERE = Path(__file__).resolve().parent
COVER = HERE.parent / "cover"

SERIF = "Times New Roman"

NAVY = RGBColor(0x1F, 0x33, 0x55)
CRIMSON = RGBColor(0x8C, 0x1D, 0x2C)


def _no_borders(table):
    tblPr = table._tbl.tblPr
    for old in tblPr.findall(_el("w:tblBorders").tag):
        tblPr.remove(old)
    tblPr.append(_el("w:tblBorders", **{
        "w:top": "none", "w:left": "none", "w:bottom": "none", "w:right": "none",
        "w:insideH": "none", "w:insideV": "none",
    }))


def _rule(doc, space_before=0, space_after=0, color="1F3355"):
    """A hairline across the text column, as in the reference cover."""
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.left_indent = Cm(2.6)
    p.paragraph_format.right_indent = Cm(2.6)
    pPr = p._p.get_or_add_pPr()
    bd = _el("w:pBdr")
    bd.append(_el("w:bottom", **{"w:val": "single", "w:sz": 6, "w:space": 1, "w:color": color}))
    pPr.append(bd)
    return p


def _line(doc, text, size=10.5, bold=False, italic=False, after=0, before=0,
          font=SERIF, color=INK, caps=False):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(before)
    p.paragraph_format.space_after = Pt(after)
    r = p.add_run(text.upper() if caps else text)
    r.bold = bold
    r.italic = italic
    r.font.size = Pt(size)
    r.font.name = font
    r.font.color.rgb = color
    return p


def cover(doc):
    # ---------------------------------------------------------- letterhead
    head = doc.add_table(rows=1, cols=3)
    head.alignment = WD_TABLE_ALIGNMENT.CENTER
    _no_borders(head)
    head.autofit = False
    widths = (Cm(5.4), Cm(8.2), Cm(3.2))
    for cell, w in zip(head.rows[0].cells, widths):
        cell.width = w
        cell.paragraphs[0].paragraph_format.space_after = Pt(0)

    left, mid, right = head.rows[0].cells

    p = left.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.add_run().add_picture(str(COVER / "iteam.png"), width=Cm(4.6))

    lines = [
        ("Republic of Tunisia", 9.5, True, False),
        ("Ministry of Higher Education and Scientific Research", 9, False, False),
        ("ITEAM University", 9, True, False),
    ]
    for i, (text, size, bold, italic) in enumerate(lines):
        par = mid.paragraphs[0] if i == 0 else mid.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.space_after = Pt(1)
        par.paragraph_format.space_before = Pt(0)
        r = par.add_run(text)
        r.bold = bold
        r.italic = italic
        r.font.size = Pt(size)
        r.font.name = SERIF
        r.font.color.rgb = INK

    p = right.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p.add_run().add_picture(str(COVER / "armoiries.png"), height=Cm(1.9))

    # ---------------------------------------------------------- programme
    _line(doc, "SUMMER INTERNSHIP PROJECT", size=25, bold=True, before=54, after=6)
    _line(doc, "End-of-studies project report", size=10.5, italic=True, after=16, color=MUTED)

    # ---------------------------------------------------------- title box
    box = doc.add_table(rows=1, cols=1)
    box.alignment = WD_TABLE_ALIGNMENT.CENTER
    box.autofit = False
    box.rows[0].cells[0].width = Cm(15.4)
    tblPr = box._tbl.tblPr
    borders = _el("w:tblBorders")
    for edge in ("top", "left", "bottom", "right"):
        borders.append(_el(f"w:{edge}", **{"w:val": "single", "w:sz": 8, "w:space": 0, "w:color": "1F3355"}))
    tblPr.append(borders)

    cell = box.rows[0].cells[0]
    cell.paragraphs[0].paragraph_format.space_before = Pt(10)
    first = cell.paragraphs[0]
    first.alignment = WD_ALIGN_PARAGRAPH.CENTER
    first.paragraph_format.space_after = Pt(0)
    r = first.add_run("Design and Development of an On-Premise")
    r.bold = True
    r.font.size = Pt(16)
    r.font.name = SERIF
    r.font.color.rgb = INK

    second = cell.add_paragraph()
    second.alignment = WD_ALIGN_PARAGRAPH.CENTER
    second.paragraph_format.space_after = Pt(4)
    r = second.add_run("Vulnerability Management and Remediation Platform")
    r.bold = True
    r.font.size = Pt(16)
    r.font.name = SERIF
    r.font.color.rgb = INK

    third = cell.add_paragraph()
    third.alignment = WD_ALIGN_PARAGRAPH.CENTER
    third.paragraph_format.space_after = Pt(10)
    r = third.add_run("Agent-based detection, risk-based prioritisation, "
                      "governed remediation and provable audit")
    r.italic = True
    r.font.size = Pt(10)
    r.font.name = SERIF
    r.font.color.rgb = NAVY

    # ---------------------------------------------------------- candidate
    _line(doc, "Prepared by:", size=11, before=58, after=2)
    _line(doc, "Silini Montassar & Selmi Ayser", size=12.5, bold=True, after=36)

    # ---------------------------------------------------------- host
    _line(doc, "Host organization", size=11, bold=True, after=6)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(6)
    p.add_run().add_picture(str(COVER / "host-logo-white.png"), width=Cm(3.2))
    _line(doc, "STB (Soci\u00e9t\u00e9 Tunisienne de Banque) \u2013 Republic of Tunisia", size=10, after=26)

    # ---------------------------------------------------------- supervisors
    _line(doc, "Supervised by", size=11, bold=True, after=6)
    _rule(doc, space_before=2, space_after=4)
    _line(doc, "Mr. Mohamed Helmi Messaoudi \u2013 ITEAM University", size=10.5, after=4)
    _rule(doc, space_before=2, space_after=4)
    _line(doc, "Mr. Mohamed Helmi Messaoudi \u2013 STB", size=10.5, after=4)
    _rule(doc, space_before=2, space_after=12)

    _line(doc, "Academic year: 2025 \u2013 2026", size=11, bold=True, before=14)
