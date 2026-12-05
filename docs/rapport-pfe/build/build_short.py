"""Builds the short edition of the VMR report.

Same content modules, different assembly: the ITEAM cover, an abstract,
a table of contents, then five chapters. The long
edition (build.py -> VMR-PFE-Report.docx) is untouched.
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from docx.enum.section import WD_SECTION
from docx.oxml.ns import qn
from PIL import Image, ImageChops

from docxkit import Builder, _el, decorate_sections, new_document
import cover_short
import content_short

FIGS = HERE / "figs" / "out"
SHOTS = ROOT / "docs" / "rapport-pfe" / "screenshots"
OUT = ROOT / "docs" / "rapport-pfe" / "VMR-PFE-Report-Short.docx"

TRIM_CACHE: dict[str, str] = {}


def trim(path: Path) -> str:
    key = str(path)
    if key in TRIM_CACHE:
        return TRIM_CACHE[key]
    if not path.exists():
        raise FileNotFoundError(path)
    im = Image.open(path).convert("RGB")
    bg = Image.new("RGB", im.size, (255, 255, 255))
    bbox = ImageChops.difference(im, bg).getbbox()
    if bbox:
        pad = 10
        im = im.crop((
            max(0, bbox[0] - pad), max(0, bbox[1] - pad),
            min(im.width, bbox[2] + pad), min(im.height, bbox[3] + pad),
        ))
    dest = HERE / "figs" / "out" / (path.stem + ".trim.png")
    im.save(dest, "PNG")
    TRIM_CACHE[key] = str(dest)
    return str(dest)


def render(blocks, b: Builder):
    prev_table = False
    for block in blocks:
        kind = block[0]
        if prev_table and kind in ("tab", "code"):
            b.spacer(2)
        prev_table = kind in ("tab", "code")
        if kind == "h1":
            b.h1(block[1])
        elif kind == "h2":
            b.h(2, block[1])
        elif kind == "h3":
            b.h(3, block[1])
        elif kind == "p":
            b.p(block[1])
        elif kind == "lead":
            b.lead(block[1])
        elif kind == "ul":
            b.ul(block[1])
        elif kind == "ol":
            b.ol(block[1])
        elif kind == "code":
            b.code(block[1], block[2] if len(block) > 2 else None)
        elif kind == "tab":
            _, cap, headers, rows = block[:4]
            widths = block[4] if len(block) > 4 else None
            align_right = block[5] if len(block) > 5 else ()
            b.tab(cap, headers, rows, widths=widths, align_right=align_right)
        elif kind == "fig":
            _, name, cap = block[:3]
            width = block[3] if len(block) > 3 else 6.2
            src = SHOTS / name if name.endswith(".jpg") else FIGS / (name + ".png")
            b.fig(trim(src), cap, width_in=width)
        elif kind == "spacer":
            b.spacer(block[1] if len(block) > 1 else 6)
        else:
            raise ValueError(f"unknown block {kind!r}")


def new_section(doc, fmt, start):
    sec = doc.add_section(WD_SECTION.NEW_PAGE)
    sectPr = sec._sectPr
    for old in sectPr.findall(qn("w:pgNumType")):
        sectPr.remove(old)
    e = _el("w:pgNumType", **{"w:fmt": fmt})
    e.set(qn("w:start"), str(start))
    sectPr.append(e)
    return sec


ABSTRACT = [
    ("p", "Vulnerability management is usually described as a scanning problem. In practice it is a "
          "decision problem wrapped in an evidence problem: an organisation must decide which of "
          "thousands of findings deserves action today, prove that the action happened, and prove it "
          "again months later to an auditor who was not there."),
    ("p", "This report presents VMR, an on-premise vulnerability management and remediation platform "
          "designed for environments that cannot send telemetry to a cloud: industrial networks, "
          "public-sector estates and air-gapped segments. VMR discovers hosts with a single Go agent "
          "that needs no runtime on the host, inventories their software, detects vulnerabilities "
          "against a local Trivy database, prioritises findings with a composite risk model that "
          "combines CVSS with CISA KEV membership, exploit maturity, asset criticality and exposure, "
          "and then remediates them through a governed pipeline: approval, maintenance window, change "
          "freeze, rollout ring, signed command, pre-check, execution, post-check, verification and "
          "rollback. A read-only Ask AI assistant answers operator questions over a server-resolved "
          "pointer to the selected finding or device, under the same tenant boundary and with no write "
          "path of its own."),
    ("p", "The platform is a TypeScript monorepo (Express 4 and Prisma 5 on the server, Next.js 16 and "
          "React 19 on the console) with a Go agent, a dual SQLite/PostgreSQL persistence strategy and "
          "an append-only, hash-chained audit trail in which every state transition is linked to its "
          "predecessor. The report documents the architecture, the data model, the risk model, the "
          "remediation state machine and the verification strategy, including the ten end-to-end "
          "scenarios that constitute the acceptance gate."),
    ("p", "The contribution is not a new scanner. It is the demonstration that the unglamorous parts "
          "of vulnerability management, namely prioritisation, governance, evidence and audit, can be "
          "built to production standards from open components, on a Windows-native or Docker "
          "deployment, with no outbound dependency and no silent failure mode."),
    ("p", "**Keywords:** vulnerability management, automated remediation, air-gapped, on-premise, risk "
          "prioritisation, CISA KEV, EPSS, RBAC, hash-chained audit, Go agent, Trivy, Prisma, Next.js."),
]


def main():
    doc = new_document()
    cp = doc.core_properties
    cp.title = ("Design and Development of an On-Premise Vulnerability "
                "Management and Remediation Platform")
    cp.subject = "Summer internship project report (short edition)"
    cp.author = "Silini Montassar & Selmi Ayser"
    cp.last_modified_by = "Silini Montassar & Selmi Ayser"
    cp.category = "End-of-studies project report"
    cp.keywords = ("vulnerability management; automated remediation; air-gapped; "
                   "risk prioritisation; CISA KEV; hash-chained audit")
    cp.comments = "ITEAM University - academic year 2025-2026"
    cover_short.cover(doc)

    new_section(doc, "lowerRoman", 1)
    b = Builder(doc)

    b.h1("Abstract")
    render(ABSTRACT, b)

    b.h1("Table of Contents")
    b.toc("1-2")

    new_section(doc, "decimal", 1)
    for mod in (content_short.INTRO, content_short.CH1, content_short.CH2,
                content_short.CH3, content_short.CH4, content_short.CH5,
                content_short.END, content_short.REFS, content_short.APPENDIX):
        render(mod, b)

    decorate_sections(doc, "VMR \u2014 Vulnerability Management & Remediation")
    doc.save(str(OUT))
    print(f"wrote {OUT}")
    print(f"figures used: {len(TRIM_CACHE)}")


if __name__ == "__main__":
    main()
