"""Builds the VMR PFE report DOCX from the declarative content modules."""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.shared import Cm, Pt, RGBColor, Inches
from docx.oxml.ns import qn

from docxkit import (
    ACCENT, BODY, INK, MUTED, RULE,
    Builder, _el, add_field, decorate_sections, new_document, rich, shade,
)
from PIL import Image, ImageChops

import content_front
import content_intro
import content_ch1
import content_ch2
import content_ch3
import content_ch4
import content_end

FIGS = HERE / "figs" / "out"
SHOTS = ROOT / "docs" / "rapport-pfe" / "screenshots"
OUT = ROOT / "docs" / "rapport-pfe" / "VMR-PFE-Report.docx"

TRIM_CACHE: dict[str, str] = {}


# --------------------------------------------------------------- image trim
def trim(path: Path) -> str:
    """Remove uniform white margins so figures sit tight in the page."""
    key = str(path)
    if key in TRIM_CACHE:
        return TRIM_CACHE[key]
    if not path.exists():
        raise FileNotFoundError(path)
    im = Image.open(path).convert("RGB")
    bg = Image.new("RGB", im.size, (255, 255, 255))
    diff = ImageChops.difference(im, bg)
    bbox = diff.getbbox()
    if bbox:
        pad = 10
        box = (
            max(0, bbox[0] - pad),
            max(0, bbox[1] - pad),
            min(im.width, bbox[2] + pad),
            min(im.height, bbox[3] + pad),
        )
        im = im.crop(box)
    dest = HERE / "figs" / "out" / (path.stem + ".trim.png")
    im.save(dest, "PNG")
    TRIM_CACHE[key] = str(dest)
    return str(dest)


# --------------------------------------------------------------- blocks
def render(blocks, b: Builder):
    prev_table = False
    for block in blocks:
        kind = block[0]
        # Word merges two adjacent w:tbl elements into one table on open, so a
        # code block directly after a table would lose its border and caption
        # association. Keep a paragraph between any two table-bearing blocks.
        if prev_table and kind in ("tab", "code"):
            b.spacer(2)
        prev_table = kind in ("tab", "code")
        if kind == "h1":
            b.h1(block[1])
        elif kind == "h2":
            b.h(2, block[1])
        elif kind == "h3":
            b.h(3, block[1])
        elif kind == "h4":
            b.h(4, block[1])
        elif kind == "p":
            b.p(block[1])
        elif kind == "lead":
            b.lead(block[1])
        elif kind == "ul":
            b.ul(block[1])
        elif kind == "ol":
            b.ol(block[1])
        elif kind == "quote":
            b.quote(block[1], block[2] if len(block) > 2 else None)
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
        elif kind == "pb":
            b.pb()
        elif kind == "toc":
            b.toc()
        elif kind == "lof":
            b.list_of("Figure", "List of figures")
        elif kind == "lot":
            b.list_of("Table", "List of tables")
        elif kind == "spacer":
            b.spacer(block[1] if len(block) > 1 else 6)
        else:
            raise ValueError(f"unknown block {kind!r}")


# --------------------------------------------------------------- cover
def cover(doc):
    sec = doc.sections[0]
    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    par.paragraph_format.space_before = Pt(60)
    par.paragraph_format.space_after = Pt(2)
    r = par.add_run("ACADEMIC INTERNSHIP REPORT")
    r.bold = True
    r.font.size = Pt(10)
    r.font.color.rgb = ACCENT
    r.font.name = "Calibri"
    # letter spacing
    rPr = r._element.get_or_add_rPr()
    rPr.append(_el("w:spacing", **{"w:val": 60}))

    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    par.paragraph_format.space_after = Pt(22)
    r = par.add_run("\u2014" * 8)
    r.font.size = Pt(9)
    r.font.color.rgb = RGBColor(0x94, 0xA3, 0xB8)

    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    par.paragraph_format.space_after = Pt(10)
    par.add_run().add_picture(str(ROOT / "frontend" / "components" / "logo.png"), width=Cm(3.1))

    t = doc.add_paragraph()
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    t.paragraph_format.space_before = Pt(4)
    t.paragraph_format.space_after = Pt(0)
    r = t.add_run("VMR")
    r.bold = True
    r.font.size = Pt(46)
    r.font.color.rgb = INK

    s = doc.add_paragraph()
    s.alignment = WD_ALIGN_PARAGRAPH.CENTER
    s.paragraph_format.space_before = Pt(2)
    s.paragraph_format.space_after = Pt(18)
    r = s.add_run("Vulnerability Management & Remediation")
    r.bold = True
    r.font.size = Pt(21)
    r.font.color.rgb = RGBColor(0x11, 0x5E, 0x59)

    d = doc.add_paragraph()
    d.alignment = WD_ALIGN_PARAGRAPH.CENTER
    d.paragraph_format.left_indent = Cm(2.2)
    d.paragraph_format.right_indent = Cm(2.2)
    d.paragraph_format.space_after = Pt(26)
    rich(d, "Design and implementation of an on-premise, air-gapped platform for vulnerability "
            "detection, risk-based prioritisation, governed automated remediation and provable audit",
         size=11.5, color=MUTED)

    # meta block
    meta = [
        ("Presented by", "[Author Full Name]"),
        ("Academic supervisor", "[Academic Supervisor]"),
        ("Industrial supervisor", "[Industrial Supervisor]"),
        ("Host organisation", "[Host Company]"),
        ("University", "[University Name]"),
        ("Academic year", "[2025 / 2026]"),
    ]
    tbl = doc.add_table(rows=0, cols=2)
    tbl.alignment = 1  # center
    for k, v in meta:
        row = tbl.add_row()
        c0, c1 = row.cells
        c0.width = Cm(4.6)
        c1.width = Cm(7.4)
        p0 = c0.paragraphs[0]
        p0.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        p0.paragraph_format.space_after = Pt(3)
        r = p0.add_run(k)
        r.font.size = Pt(9.5)
        r.font.color.rgb = MUTED
        p1 = c1.paragraphs[0]
        p1.paragraph_format.space_after = Pt(3)
        p1.paragraph_format.left_indent = Cm(0.4)
        r = p1.add_run(v)
        r.font.size = Pt(10.5)
        r.font.color.rgb = INK
        r.bold = True

    doc.add_paragraph().paragraph_format.space_after = Pt(72)

    f = doc.add_paragraph()
    f.alignment = WD_ALIGN_PARAGRAPH.CENTER
    f.paragraph_format.space_after = Pt(0)
    r = f.add_run("Platform version 0.1.0  \u00b7  Report revision 1.0")
    r.font.size = Pt(9)
    r.font.color.rgb = MUTED


def new_section(doc, fmt, start):
    sec = doc.add_section(WD_SECTION.NEW_PAGE)
    sectPr = sec._sectPr
    for old in sectPr.findall(qn("w:pgNumType")):
        sectPr.remove(old)
    e = _el("w:pgNumType", **{"w:fmt": fmt})
    e.set(qn("w:start"), str(start))
    sectPr.append(e)
    return sec


def main():
    doc = new_document()
    cover(doc)

    # ---------------- front matter (roman numerals)
    new_section(doc, "lowerRoman", 1)
    b = Builder(doc)

    b.h1("Declaration of Originality")
    b.p("I, [Author Full Name], declare that this report and the work it describes are my own. "
        "Every external source, library, standard and dataset that informed the design is cited in the "
        "text or listed in the references. The platform described here was specified, implemented, "
        "tested and documented during the internship period stated on the cover page, inside the "
        "repository whose structure this report documents.")
    b.p("Where the report describes a limitation, it does so because the limitation was observed "
        "during verification, not because it was assumed. Where a claim is measurable, the measurement "
        "is given with the claim; where a behaviour could not be exercised in this environment, the "
        "report says so rather than implying coverage it does not have.")
    b.spacer(18)
    b.p("Signed:  ______________________________          Date:  ____________________")
    b.spacer(24)

    b.h1("Acknowledgments")
    b.p("A platform of this size is never the work of one pair of hands, even when one pair of hands "
        "writes most of the code. I want to thank the people who made the difference between a "
        "prototype that demos and a system that can be handed over.")
    b.p("My academic supervisor, [Academic Supervisor], for insisting that a claim without a test is a "
        "rumour, and for reading drafts that were longer than they needed to be. My industrial "
        "supervisor at [Host Company], for opening the door to real hosts, real package managers and "
        "the untidy edge cases that a laboratory never produces.")
    b.p("The operations team who let me break their test fleet, and then patiently rebuilt it; the "
        "reviewers who found the defects that the test suite could not see; and the open-source "
        "maintainers of Trivy, osquery, Prisma, Next.js, HeroUI, Express, Ansible and Go, whose work "
        "is the floor this platform stands on.")
    b.p("Finally, my family, for the months of evenings this project took, and for never once asking "
        "whether the audit chain was really append-only.")

    # ---------------- abstract
    b.h1("Abstract")
    b.p("Vulnerability management is usually described as a scanning problem. In practice it is a "
        "decision problem wrapped in an evidence problem: an organisation must decide which of "
        "thousands of findings deserves action today, prove that the action happened, and prove it "
        "again months later to an auditor who was not there.")
    b.p("This report presents VMR, an on-premise vulnerability management and remediation platform "
        "designed for environments that cannot send telemetry to a cloud: industrial networks, "
        "public-sector estates and air-gapped segments. VMR discovers hosts with a single "
        "zero-dependency Go agent, inventories their software, detects vulnerabilities against a local "
        "Trivy database, prioritises findings with a composite risk model that combines CVSS with "
        "CISA KEV membership, exploit maturity, asset criticality and exposure, and then remediates "
        "them through a governed pipeline: approval, maintenance window, change freeze, rollout ring, "
        "signed command, pre-check, execution, post-check, verification and rollback.")
    b.p("The platform is a TypeScript monorepo (Express 4 and Prisma 5 on the server, Next.js 16 and "
        "React 19 on the console) with a Go agent, a dual SQLite/PostgreSQL persistence strategy and "
        "an append-only, hash-chained audit trail in which every state transition is linked to its "
        "predecessor. The report documents the architecture, the data model, the security model, the "
        "remediation state machine and the verification strategy, including the ten end-to-end "
        "scenarios that constitute the acceptance gate and the contract suites that keep the "
        "operational scripts honest.")
    b.p("The contribution is not a new scanner. It is the demonstration that the unglamorous parts of "
        "vulnerability management, namely prioritisation, governance, evidence and audit, can be built "
        "to production standards from open components, on a Windows-native or Docker deployment, with "
        "no outbound dependency and no silent failure mode.")
    b.spacer(6)
    b.p("**Keywords:** vulnerability management, automated remediation, air-gapped, on-premise, risk "
        "prioritisation, CISA KEV, EPSS, RBAC, hash-chained audit, Go agent, Trivy, Ansible, Prisma, "
        "Next.js.")

    b.h1("Résumé")
    b.p("La gestion des vulnérabilités est souvent présentée comme un problème de scan. En réalité, "
        "c'est un problème de décision enveloppé dans un problème de preuve : il faut choisir, parmi "
        "des milliers de constats, celui qui mérite une action aujourd'hui, prouver que l'action a eu "
        "lieu, puis le prouver de nouveau des mois plus tard à un auditeur qui n'était pas là.")
    b.p("Ce rapport présente VMR, une plateforme de gestion et de remédiation des vulnérabilités "
        "conçue pour des environnements qui ne peuvent pas exporter leur télémétrie vers le cloud : "
        "réseaux industriels, secteurs publics et segments isolés. VMR découvre les hôtes au moyen "
        "d'un agent Go unique sans dépendance, inventorie leurs logiciels, détecte les vulnérabilités "
        "à partir d'une base Trivy locale, hiérarchise les constats selon un modèle de risque "
        "composite (CVSS, appartenance à la liste KEV de la CISA, maturité de l'exploit, criticité de "
        "l'actif et exposition), puis y remédie selon un pipeline gouverné : approbation, fenêtre "
        "de maintenance, gel des changements, anneaux de déploiement, commande signée, pré-contrôle, "
        "exécution, post-contrôle, vérification et retour arrière.")
    b.p("La plateforme est un monorepo TypeScript (Express 4 et Prisma 5 côté serveur, Next.js 16 et "
        "React 19 côté console) avec un agent Go, une double stratégie de persistance SQLite et "
        "PostgreSQL, et une piste d'audit chaînée par hachage, en mode ajout seul, où chaque transition "
        "d'état est liée à la précédente. Le rapport documente l'architecture, le modèle de données, "
        "le modèle de sécurité, la machine à états de remédiation et la stratégie de vérification, "
        "y compris les dix scénarios de bout en bout qui constituent le critère d'acceptation.")
    b.p("La contribution n'est pas un nouveau scanner. C'est la démonstration que les parties ingrates "
        "de la gestion des vulnérabilités, à savoir la priorisation, la gouvernance, la preuve et "
        "l'audit, peuvent être construites selon des standards de production à partir de composants "
        "libres, sur un déploiement natif Windows ou Docker, sans dépendance sortante et sans mode "
        "de défaillance silencieux.")
    b.spacer(6)
    b.p("**Mots-clés :** gestion des vulnérabilités, remédiation automatisée, réseau isolé (air-gapped), sur site, "
        "priorisation du risque, CISA KEV, EPSS, RBAC, audit chaîné, agent Go, Trivy, Ansible, Prisma, "
        "Next.js.")

    # ---------------- TOC
    b.h1("Table of Contents")
    b.toc("1-3")

    b.h1("List of Figures")
    b.list_of("Figure", "List of figures")

    b.h1("List of Tables")
    b.list_of("Table", "List of tables")

    # ---------------- glossary
    b.h1("Glossary of Terms")
    b.tab("Glossary of the terms used throughout this report.", ["Term", "Meaning"], [
        ["Advisory", "A vendor statement that a product version is affected by a vulnerability, usually with the fixed version or patch identifier."],
        ["AWX", "The open-source web front end and REST API for Ansible Automation Platform; VMR can delegate execution to it."],
        ["CISA KEV", "The United States Cybersecurity and Infrastructure Security Agency catalogue of vulnerabilities known to be exploited in the wild."],
        ["Correlation", "The step that links an installed package on a device to a vulnerability record, producing a finding."],
        ["CVSS", "Common Vulnerability Scoring System; a 0 to 10 severity score describing the characteristics of a defect."],
        ["EPSS", "Exploit Prediction Scoring System; an estimated probability that a vulnerability will be exploited in the next 30 days."],
        ["Evidence", "The machine-readable proof attached to a remediation task: state before, state after, and the difference."],
        ["Finding", "The intersection of one vulnerability and one device, carrying status, risk score, SLA and evidence pointers."],
        ["Hash chain", "A sequence of records where each record's hash covers the previous record's hash, making silent edits detectable."],
        ["Idempotency key", "A client-supplied identifier that makes a repeated write safe: the second attempt returns the first result instead of duplicating it."],
        ["KEV", "See CISA KEV. A KEV finding is treated as weaponised regardless of its CVSS score."],
        ["Maintenance window", "A policy-defined interval, in a named time zone, during which disruptive remediation may run."],
        ["MSRC", "Microsoft Security Response Center; the source of Windows patch and KB metadata used for OS-level findings."],
        ["mTLS", "Mutual TLS: both the client and the server present certificates that the other side verifies."],
        ["Posture", "The configuration and hardening state of a host, assessed here with Lynis or Apotropaic."],
        ["Remediation task", "The unit of work that changes a device: update a package, install a KB, remove software, restart a service."],
        ["Rollout ring", "An ordered group of devices (canary, then servers, then workstations) that gates how far automation may reach."],
        ["SLA", "Service level agreement; here, the deadline by which a finding of a given severity must be remediated."],
        ["Trivy", "An open-source scanner and vulnerability database used by the agent for offline detection."],
        ["Vulnerability", "A defect record, identified by CVE, with severity, exploit metadata and fixed versions."],
    ], widths=[16, 70], first_col_bold=True)

    # Two full tables do not fit on one page, and letting Word split the
    # second one leaves a twelve-row tail alone on the last front-matter page.
    # A heading each, so neither page opens with a bare table.
    b.h1("Abbreviations")
    b.tab("Abbreviations.", ["Abbreviation", "Expansion"], [
        ["API", "Application Programming Interface"],
        ["CA", "Certificate Authority"],
        ["CEF", "Common Event Format (ArcSight), used for SIEM forwarding"],
        ["CI", "Continuous Integration"],
        ["CRL", "Certificate Revocation List"],
        ["CRUD", "Create, Read, Update, Delete"],
        ["CSR", "Certificate Signing Request"],
        ["CSP", "Content Security Policy"],
        ["EOL", "End of Life"],
        ["HA", "High Availability"],
        ["JWT", "JSON Web Token (RFC 7519)"],
        ["KB", "Knowledge Base article (Microsoft patch identifier)"],
        ["KPI", "Key Performance Indicator"],
        ["MTTR", "Mean Time To Remediate"],
        ["NVD", "National Vulnerability Database"],
        ["RBAC", "Role-Based Access Control"],
        ["RPM", "Red Hat Package Manager"],
        ["SLO", "Service Level Objective"],
        ["TOTP", "Time-based One-Time Password (RFC 6238)"],
    ], widths=[16, 70], first_col_bold=True)

    # ---------------- body
    new_section(doc, "decimal", 1)
    for mod in (content_intro, content_ch1, content_ch2, content_ch3,
                content_ch4, content_end):
        render(mod.BLOCKS, b)

    decorate_sections(doc, "VMR \u2014 Vulnerability Management & Remediation")
    doc.save(str(OUT))
    print(f"wrote {OUT}")
    print(f"figures used: {len(TRIM_CACHE)}")


if __name__ == "__main__":
    main()
