"""Minimal, dependency-light DOCX authoring kit for the VMR PFE report.

Everything (styles, fields, captions, tables, callouts) lives here so the
content modules stay declarative: they only emit block tuples.
"""
from __future__ import annotations

import re
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Pt, RGBColor, Emu, Inches

# ---------------------------------------------------------------- palette
INK = RGBColor(0x0F, 0x17, 0x2A)        # slate-950
BODY = RGBColor(0x1E, 0x29, 0x3B)       # slate-800
MUTED = RGBColor(0x64, 0x74, 0x8B)      # slate-500
ACCENT = RGBColor(0x0F, 0x76, 0x6E)     # teal-700
AMBER = RGBColor(0xB4, 0x53, 0x09)      # amber-700
VERMILION = RGBColor(0xB9, 0x1C, 0x1C)
RULE = "CBD5E1"
HEADER_FILL = "0F172A"
ZEBRA_FILL = "F4F7FA"
CODE_FILL = "F3F4F6"
CALLOUT_FILL = "F1F5F9"

BODY_FONT = "Calibri"
MONO_FONT = "Consolas"


# ---------------------------------------------------------------- low level
def _el(tag: str, **attrs) -> OxmlElement:
    e = OxmlElement(tag)
    for k, v in attrs.items():
        e.set(qn(k), str(v))
    return e


def shade(cell_or_par, fill: str) -> None:
    pr = cell_or_par._tc.get_or_add_tcPr() if hasattr(cell_or_par, "_tc") else cell_or_par._p.get_or_add_pPr()
    pr.append(_el("w:shd", **{"w:val": "clear", "w:color": "auto", "w:fill": fill}))


def set_cell_margins(cell, top=60, bottom=60, left=110, right=110):
    tcPr = cell._tc.get_or_add_tcPr()
    mar = _el("w:tcMar")
    for name, val in (("top", top), ("start", left), ("bottom", bottom), ("end", right)):
        mar.append(_el(f"w:{name}", **{"w:w": val, "w:type": "dxa"}))
    tcPr.append(mar)


def set_table_borders(table, color=RULE, size=6):
    tbl = table._tbl
    tblPr = tbl.tblPr
    borders = _el("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        borders.append(_el(f"w:{edge}", **{"w:val": "single", "w:sz": size, "w:space": 0, "w:color": color}))
    tblPr.append(borders)


def set_table_fixed(table):
    tblPr = table._tbl.tblPr
    tblPr.append(_el("w:tblLayout", **{"w:type": "fixed"}))


def keep_with_next(par, on=True):
    par.paragraph_format.keep_with_next = on


def add_field(par, instr: str, placeholder: str = "", first: bool = False) -> None:
    """Insert a Word field (TOC, TOC \\c, PAGE, NUMPAGES, SEQ ...)."""
    def run_with(child):
        r = par.add_run()
        r._r.append(child)
        return r

    begin = _el("w:fldChar", **{"w:fldCharType": "begin"})
    if first:
        begin.set(qn("w:dirty"), "true")
    run_with(begin)
    it = _el("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = f" {instr} "
    run_with(it)
    run_with(_el("w:fldChar", **{"w:fldCharType": "separate"}))
    if placeholder:
        run_with(_el("w:t", **{"xml:space": "preserve"})).text = ""  # placeholder run
        par.runs[-1].text = placeholder
    run_with(_el("w:fldChar", **{"w:fldCharType": "end"}))


def add_bookmark(par, name: str, bid: int):
    start = _el("w:bookmarkStart", **{"w:id": bid, "w:name": name})
    end = _el("w:bookmarkEnd", **{"w:id": bid})
    par._p.insert(0, start)
    par._p.append(end)


# ---------------------------------------------------------------- document
def toc_style_xml(style_id: str, name: str, half_pts: int, bold: bool,
                  colour: str, before: int, after: int, indent_cm: float) -> object:
    """A built-in TOC/list style, written with Word's own internal name.

    A paragraph style named "TOC 1" is a duplicate of Word's built-in
    "toc 1" as far as Word is concerned: it renames ours to "TOC 11" on the
    first save and creates the real one with its own metrics, which is how the
    report ended up with a five-page table of contents. Writing the internal
    name, the internal styleId and the tab stop ourselves means the field
    result is laid out by this definition instead.
    """
    ind = int(round(indent_cm * 567))  # 1 cm = 567 twips
    rpr = ['<w:rFonts w:ascii="%s" w:hAnsi="%s" w:cs="%s" w:eastAsia="%s"/>'
           % (BODY_FONT, BODY_FONT, BODY_FONT, BODY_FONT)]
    rpr.append("<w:b/>" if bold else '<w:b w:val="0"/>')
    rpr.append('<w:i w:val="0"/>')
    rpr.append('<w:color w:val="%s"/>' % colour)
    rpr.append('<w:sz w:val="%d"/><w:szCs w:val="%d"/>' % (half_pts, half_pts))
    xml = (
        '<w:style %s w:type="paragraph" w:styleId="%s">'
        '<w:name w:val="%s"/>'
        '<w:basedOn w:val="Normal"/>'
        '<w:next w:val="Normal"/>'
        '<w:uiPriority w:val="39"/>'
        '<w:unhideWhenUsed/>'
        '<w:pPr>'
        '<w:widowControl/>'
        '<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="9071"/></w:tabs>'
        '<w:spacing w:before="%d" w:after="%d" w:line="240" w:lineRule="auto"/>'
        '<w:ind w:left="%d"/>'
        '<w:jc w:val="left"/>'
        '</w:pPr>'
        '<w:rPr>%s</w:rPr>'
        '</w:style>'
    ) % (nsdecls("w"), style_id, name, before, after, ind, "".join(rpr))
    return parse_xml(xml)


def new_document() -> Document:
    doc = Document()

    # ---- page geometry (A4, mirroring the reference report)
    for s in doc.sections:
        s.page_width = Cm(21.0)
        s.page_height = Cm(29.7)
        s.left_margin = Cm(2.5)
        s.right_margin = Cm(2.5)
        s.top_margin = Cm(2.0)
        s.bottom_margin = Cm(2.6)
        s.header_distance = Cm(1.1)
        s.footer_distance = Cm(1.2)

    st = doc.styles

    normal = st["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = BODY
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(7)
    normal.paragraph_format.line_spacing = 1.15
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    rpr = normal.element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = _el("w:rFonts")
        rpr.append(rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), BODY_FONT)

    specs = {
        "Heading 1": (18, INK, 0, 14, True),
        "Heading 2": (14, INK, 16, 8, True),
        "Heading 3": (12, RGBColor(0x11, 0x5E, 0x59), 13, 6, True),
        "Heading 4": (10.8, RGBColor(0x33, 0x41, 0x55), 10, 4, True),
    }
    for name, (size, color, before, after, keep) in specs.items():
        stl = st[name]
        stl.font.name = BODY_FONT
        stl.font.size = Pt(size)
        stl.font.bold = True
        stl.font.italic = False
        stl.font.color.rgb = color
        stl.paragraph_format.space_before = Pt(before)
        stl.paragraph_format.space_after = Pt(after)
        stl.paragraph_format.keep_with_next = keep
        stl.paragraph_format.line_spacing = 1.05
        stl.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        rp = stl.element.get_or_add_rPr()
        f = rp.find(qn("w:rFonts"))
        if f is None:
            f = _el("w:rFonts"); rp.append(f)
        for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            f.set(qn(a), BODY_FONT)
        # kill theme font references that would win over rFonts ascii
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
            if f.get(qn(a)) is not None:
                del f.attrib[qn(a)]

    cap = st["Caption"]
    cap.font.name = BODY_FONT
    cap.font.size = Pt(8.8)
    cap.font.italic = True
    cap.font.color.rgb = MUTED
    cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_before = Pt(3)
    cap.paragraph_format.space_after = Pt(12)
    cap.paragraph_format.keep_with_next = False

    # list paragraph tuning
    lp = st["List Paragraph"]
    lp.paragraph_format.space_after = Pt(3)
    lp.paragraph_format.line_spacing = 1.12

    # ---- table of contents and lists of figures/tables
    # Word invents these styles on the first field update, using its own
    # built-in metrics (10.5 pt inherited from Normal, 5 pt of space after).
    # At this document's length that runs to five pages of contents and two and
    # a third pages of tables, each ending in a tail page with a dozen lines on
    # it. Declaring the styles here keeps the lists compact and the page numbers
    # on the right margin.
    #
    # They have to be declared with Word's own internal names ("toc 1", not
    # "TOC 1"): a paragraph style whose name differs only in case from a
    # built-in is treated as a duplicate, renamed "TOC 11" and left unused
    # while Word creates the real one. See toc_style_xml below.
    toc_specs = [
        # styleId, internal name, half-points, bold, colour, before, after, indent (cm)
        ("TOC1", "toc 1", 20, True, "0F172A", 100, 20, 0.0),
        ("TOC2", "toc 2", 19, False, "1E293B", 0, 10, 0.45),
        ("TOC3", "toc 3", 18, False, "64748B", 0, 10, 0.95),
        ("TableofFigures", "table of figures", 18, False, "1E293B", 0, 16, 0.0),
    ]
    for sid, name, half_pts, bold, colour, before, after, indent in toc_specs:
        st.element.append(toc_style_xml(
            sid, name, half_pts, bold, colour, before, after, indent))

    # document defaults
    settings = doc.settings.element
    settings.append(_el("w:updateFields", **{"w:val": "true"}))
    return doc


# ---------------------------------------------------------------- rich text
_TOKEN = re.compile(r"(\*\*.+?\*\*|(?<!\*)\*(?!\*).+?(?<!\*)\*(?!\*)|`[^`]+`)")


def rich(par, text: str, size: float | None = None, color=None, bold=False, italic=False):
    for chunk in _TOKEN.split(text):
        if not chunk:
            continue
        b, i, mono = bold, italic, False
        if chunk.startswith("**") and chunk.endswith("**") and len(chunk) > 4:
            chunk, b = chunk[2:-2], True
        elif chunk.startswith("*") and chunk.endswith("*") and len(chunk) > 2:
            chunk, i = chunk[1:-1], True
        elif chunk.startswith("`") and chunk.endswith("`") and len(chunk) > 2:
            chunk, mono = chunk[1:-1], True
        r = par.add_run(chunk)
        r.bold = b or None
        r.italic = i or None
        if mono:
            r.font.name = MONO_FONT
            r._element.rPr.rFonts.set(qn("w:cs"), MONO_FONT)
            r.font.size = Pt((size or 10.5) - 1.2)
            r.font.color.rgb = RGBColor(0x0B, 0x3A, 0x36)
        else:
            if size:
                r.font.size = Pt(size)
            if color is not None:
                r.font.color.rgb = color
    return par


# ---------------------------------------------------------------- blocks
class Builder:
    def __init__(self, doc: Document):
        self.doc = doc
        self.fig_no = 0
        self.tab_no = 0
        self.lst_no = 0
        self.bid = 100

    # -- headings ---------------------------------------------------
    def h(self, level: int, text: str):
        p = self.doc.add_heading(level=level, text="")
        run = p.add_run(text)
        if level == 1:
            # thin rule under chapter titles
            pPr = p._p.get_or_add_pPr()
            bd = _el("w:pBdr")
            bd.append(_el("w:bottom", **{"w:val": "single", "w:sz": 8, "w:space": 6, "w:color": "0F766E"}))
            pPr.append(bd)
        return p

    def h1(self, text):
        p = self.h(1, text)
        p.paragraph_format.page_break_before = True
        return p

    # -- paragraphs -------------------------------------------------
    def p(self, text, first=False, space_after=None):
        par = self.doc.add_paragraph()
        rich(par, text)
        if space_after is not None:
            par.paragraph_format.space_after = Pt(space_after)
        return par

    def lead(self, text):
        """Opening paragraph of a section: slightly larger, no indent."""
        par = self.doc.add_paragraph()
        rich(par, text, size=11.2, color=INK)
        par.paragraph_format.space_after = Pt(9)
        return par

    def ul(self, items, level=0):
        for it in items:
            par = self.doc.add_paragraph(style="List Paragraph")
            par.paragraph_format.left_indent = Cm(0.65 + 0.55 * level)
            par.paragraph_format.first_line_indent = Cm(-0.4)
            par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            rich(par, "\u2022  " + it if level == 0 else "\u2013  " + it)

    def ol(self, items, level=0):
        for n, it in enumerate(items, 1):
            par = self.doc.add_paragraph(style="List Paragraph")
            par.paragraph_format.left_indent = Cm(0.8 + 0.55 * level)
            par.paragraph_format.first_line_indent = Cm(-0.55)
            par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            rich(par, f"{n}.  " + it)

    def quote(self, text, label=None):
        par = self.doc.add_paragraph()
        par.paragraph_format.left_indent = Cm(0.45)
        par.paragraph_format.right_indent = Cm(0.3)
        par.paragraph_format.space_before = Pt(6)
        par.paragraph_format.space_after = Pt(10)
        pPr = par._p.get_or_add_pPr()
        bd = _el("w:pBdr")
        bd.append(_el("w:left", **{"w:val": "single", "w:sz": 18, "w:space": 8, "w:color": "0F766E"}))
        pPr.append(bd)
        shade(par, CALLOUT_FILL)
        if label:
            r = par.add_run(label + "  ")
            r.bold = True
            r.font.size = Pt(9.5)
            r.font.color.rgb = ACCENT
        rich(par, text, size=9.8, color=RGBColor(0x33, 0x41, 0x55))
        return par

    def code(self, text, caption=None):
        tbl = self.doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        set_table_fixed(tbl)
        cell = tbl.cell(0, 0)
        shade(cell, CODE_FILL)
        set_cell_margins(cell, 90, 90, 130, 130)
        set_table_borders(tbl, color="DBE3EC", size=4)
        par = cell.paragraphs[0]
        # Normal is justified; a justified paragraph with soft line breaks
        # stretches every line to full width, which destroys code alignment.
        par.alignment = WD_ALIGN_PARAGRAPH.LEFT
        par.paragraph_format.space_after = Pt(0)
        par.paragraph_format.line_spacing = 1.0
        lines = text.strip("\n").split("\n")
        for i, line in enumerate(lines):
            r = par.add_run(line if line else " ")
            r.font.name = MONO_FONT
            r._element.rPr.rFonts.set(qn("w:cs"), MONO_FONT)
            r.font.size = Pt(8.4)
            r.font.color.rgb = RGBColor(0x11, 0x1D, 0x2E)
            if i < len(lines) - 1:
                r.add_break()
        if caption:
            self.caption("Listing", caption)
        return tbl

    # -- captions (SEQ fields keep the list-of-figures working) -----
    def caption(self, kind: str, text: str):
        # The cached field result is the real number so the document reads
        # correctly before Word recalculates; the SEQ field keeps it live.
        if kind == "Figure":
            self.fig_no += 1
            num = self.fig_no
        elif kind == "Table":
            self.tab_no += 1
            num = self.tab_no
        else:
            self.lst_no += 1
            num = self.lst_no
        par = self.doc.add_paragraph(style="Caption")
        r = par.add_run(kind + " ")
        add_field(par, f"SEQ {kind} \\* ARABIC", str(num))
        r2 = par.add_run(" \u2013 " + text)
        return par

    # -- figures ----------------------------------------------------
    def fig(self, path: str, caption: str, width_in: float = 6.0):
        par = self.doc.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.space_before = Pt(6)
        par.paragraph_format.space_after = Pt(2)
        par.paragraph_format.keep_with_next = True
        par.add_run().add_picture(path, width=Inches(width_in))
        self.caption("Figure", caption)

    # -- tables -----------------------------------------------------
    def tab(self, caption: str, headers, rows, widths=None, font_size=8.6,
            align_right=(), zebra=True, first_col_bold=False):
        # Caption above the table: the conventional place for a table title, and
        # the only one that cannot orphan it at the top of the next page.
        cap = self.caption("Table", caption)
        cap.paragraph_format.keep_with_next = True
        cap.paragraph_format.space_before = Pt(9)
        cap.paragraph_format.space_after = Pt(3)

        tbl = self.doc.add_table(rows=1, cols=len(headers))
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        set_table_fixed(tbl)
        set_table_borders(tbl, color="D3DCE7", size=4)

        hdr = tbl.rows[0]
        hdr._tr.get_or_add_trPr().append(_el("w:tblHeader"))
        hdr._tr.get_or_add_trPr().append(_el("w:cantSplit"))
        for i, htxt in enumerate(headers):
            c = hdr.cells[i]
            shade(c, HEADER_FILL)
            set_cell_margins(c, 70, 70, 100, 100)
            par = c.paragraphs[0]
            par.paragraph_format.space_after = Pt(0)
            par.paragraph_format.line_spacing = 1.0
            par.alignment = WD_ALIGN_PARAGRAPH.LEFT
            r = par.add_run(htxt)
            r.bold = True
            r.font.size = Pt(font_size)
            r.font.color.rgb = RGBColor(0xF8, 0xFA, 0xFC)
            c._tc.get_or_add_tcPr().append(_el("w:vAlign", **{"w:val": "center"}))

        for ri, row in enumerate(rows):
            tr = tbl.add_row()
            # A row split across a page break loses its first cells; keep each
            # row whole so a repeated header is never followed by half a row.
            tr._tr.get_or_add_trPr().append(_el("w:cantSplit"))
            if zebra and ri % 2 == 1:
                for c in tr.cells:
                    shade(c, ZEBRA_FILL)
            for ci, val in enumerate(row):
                c = tr.cells[ci]
                set_cell_margins(c, 60, 60, 100, 100)
                par = c.paragraphs[0]
                par.paragraph_format.space_after = Pt(0)
                par.paragraph_format.line_spacing = 1.0
                par.alignment = (WD_ALIGN_PARAGRAPH.RIGHT if ci in align_right
                                 else WD_ALIGN_PARAGRAPH.LEFT)
                rich(par, str(val), size=font_size)
                if first_col_bold and ci == 0:
                    for r in par.runs:
                        r.bold = True
                c._tc.get_or_add_tcPr().append(_el("w:vAlign", **{"w:val": "center"}))

        if widths:
            total = sum(widths)
            avail = 16.0  # cm of usable text width
            for row in tbl.rows:
                for i, w in enumerate(widths):
                    row.cells[i].width = Cm(avail * w / total)
        # A short table split across a page break reads worse than a short table
        # moved whole to the next page: keep every row but the last glued to the
        # one below, so Word either fits the table or starts it on a fresh page.
        if len(rows) <= 3:
            for row in tbl.rows[:-1]:
                for cell in row.cells:
                    for par in cell.paragraphs:
                        par.paragraph_format.keep_with_next = True
        else:
            # Long tables may break, but never leave the caption and header
            # alone at the foot of a page with a single row beneath them.
            for row in tbl.rows[:3]:
                for cell in row.cells:
                    for par in cell.paragraphs:
                        par.paragraph_format.keep_with_next = True
        return tbl

    # -- misc -------------------------------------------------------
    def pb(self):
        self.doc.add_page_break()

    def spacer(self, pt=6):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.space_before = Pt(0)
        p.add_run("").font.size = Pt(pt)

    # -- TOC / lists of figures ------------------------------------
    def toc(self, levels="1-3"):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        add_field(p, f'TOC \\o "{levels}" \\h \\z \\u',
                  "Table of contents \u2014 open in Word and update the field (Ctrl+A, F9) to populate page numbers.",
                  first=True)

    def list_of(self, kind: str, label: str):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        add_field(p, f'TOC \\h \\z \\c "{kind}"',
                  f"{label} \u2014 update the field (F9) to populate.", first=True)


# ---------------------------------------------------------------- sections
def setup_sections(doc: Document):
    """Split the document into cover / front matter / body / back matter."""
    # every add_section call clones the previous sectPr
    front = doc.add_section(WD_SECTION.NEW_PAGE)
    body = doc.add_section(WD_SECTION.NEW_PAGE)
    back = doc.add_section(WD_SECTION.NEW_PAGE)

    secs = doc.sections  # [cover, front, body, back]
    # cover: no header/footer at all
    cover = secs[0]
    cover.different_first_page_header_footer = True

    def pgnum(section, fmt, start=None):
        sectPr = section._sectPr
        for old in sectPr.findall(qn("w:pgNumType")):
            sectPr.remove(old)
        e = _el("w:pgNumType", **{"w:fmt": fmt})
        if start is not None:
            e.set(qn("w:start"), str(start))
        sectPr.append(e)

    pgnum(cover, "decimal", 1)
    pgnum(front, "lowerRoman", 1)
    pgnum(body, "decimal", 1)
    pgnum(back, "decimal", 1)
    return secs


def _field_run(par, instr, size=8.5, color=MUTED):
    r = par.add_run()
    r.font.size = Pt(size)
    r.font.color.rgb = color
    r._r.append(_el("w:fldChar", **{"w:fldCharType": "begin"}))
    it = _el("w:instrText"); it.set(qn("xml:space"), "preserve"); it.text = f" {instr} "
    r2 = par.add_run(); r2._r.append(it)
    r3 = par.add_run(); r3._r.append(_el("w:fldChar", **{"w:fldCharType": "end"}))
    for rr in (r, r2, r3):
        rr.font.size = Pt(size)
        rr.font.color.rgb = color


def decorate_sections(doc: Document, title: str):
    """Header + footer for every section after the cover."""
    for idx, sec in enumerate(doc.sections):
        if idx == 0:
            continue
        sec.footer.is_linked_to_previous = False
        sec.header.is_linked_to_previous = False
        sec.different_first_page_header_footer = False

        hdr = sec.header
        hp = hdr.paragraphs[0]
        hp.text = ""
        # The built-in Header style carries its own centre and right tab stops;
        # paragraph-level tab stops do not remove them, so \t lands on the centre
        # stop and prints the two labels side by side. Rebase on Normal instead.
        hp.style = doc.styles["Normal"]
        hp.alignment = WD_ALIGN_PARAGRAPH.LEFT
        hp.paragraph_format.space_after = Pt(2)
        hp.paragraph_format.tab_stops.clear_all()
        hp.paragraph_format.tab_stops.add_tab_stop(Cm(16.0), WD_TAB_ALIGNMENT.RIGHT)
        r = hp.add_run(title)
        r.font.size = Pt(8)
        r.font.color.rgb = MUTED
        r2 = hp.add_run("\tVMR \u2014 PFE Report")
        r2.font.size = Pt(8)
        r2.font.color.rgb = MUTED
        pPr = hp._p.get_or_add_pPr()
        bd = _el("w:pBdr")
        bd.append(_el("w:bottom", **{"w:val": "single", "w:sz": 4, "w:space": 4, "w:color": RULE}))
        pPr.append(bd)

        ftr = sec.footer
        fp = ftr.paragraphs[0]
        fp.text = ""
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = fp.add_run("Page ")
        r.font.size = Pt(8.5); r.font.color.rgb = MUTED
        _field_run(fp, "PAGE")
