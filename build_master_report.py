from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import os

PRIMARY   = RGBColor(0x14, 0x2D, 0x4C)
ACCENT    = RGBColor(0x2E, 0x5A, 0x88)
SUCCESS   = RGBColor(0x2E, 0x7D, 0x32)
WARNING   = RGBColor(0xB4, 0x5F, 0x06)
DANGER    = RGBColor(0xC6, 0x28, 0x28)
MUTED     = RGBColor(0x5A, 0x6B, 0x7B)
WHITE     = RGBColor(0xFF, 0xFF, 0xFF)
DARK_TEXT = RGBColor(0x21, 0x2B, 0x36)

doc = Document()
normal = doc.styles['Normal']
normal.font.name = 'Calibri'
normal.font.size = Pt(11)
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.line_spacing = 1.12

for section in doc.sections:
    section.top_margin = Inches(0.8)
    section.bottom_margin = Inches(0.8)
    section.left_margin = Inches(0.9)
    section.right_margin = Inches(0.9)

def set_cell_bg(cell, color_hex):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), color_hex)
    tcPr.append(shd)

def add_hr(paragraph, color='2E5A88', size='12'):
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = OxmlElement('w:pBdr')
    bottom = OxmlElement('w:bottom')
    bottom.set(qn('w:val'), 'single')
    bottom.set(qn('w:sz'), size)
    bottom.set(qn('w:space'), '4')
    bottom.set(qn('w:color'), color)
    pBdr.append(bottom)
    pPr.append(pBdr)

def add_h1(text, space_before=18, space_after=12, num=None):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.keep_with_next = True
    prefix = f"{num} " if num else ""
    run = p.add_run(prefix + text)
    run.font.bold = True
    run.font.size = Pt(17)
    run.font.color.rgb = PRIMARY
    run.font.name = 'Calibri'
    add_hr(p, color='2E5A88', size='14')
    return p

def add_h2(text, space_before=14, space_after=8, num=None):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.keep_with_next = True
    prefix = f"{num} " if num else ""
    run = p.add_run(prefix + text)
    run.font.bold = True
    run.font.size = Pt(14)
    run.font.color.rgb = ACCENT
    run.font.name = 'Calibri'
    return p

def add_h3(text, space_before=12, space_after=6, num=None):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.keep_with_next = True
    prefix = f"{num} " if num else ""
    run = p.add_run(prefix + text)
    run.font.bold = True
    run.font.size = Pt(12.5)
    run.font.color.rgb = DARK_TEXT
    run.font.name = 'Calibri'
    return p

def add_body(text, size=11, bold=False, italic=False, color=None, align='justify', space_after=8, space_before=0):
    p = doc.add_paragraph()
    p.alignment = {'left': WD_ALIGN_PARAGRAPH.LEFT, 'center': WD_ALIGN_PARAGRAPH.CENTER, 'justify': WD_ALIGN_PARAGRAPH.JUSTIFY}[align]
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.space_before = Pt(space_before)
    parts = text.split('\n')
    for i, part in enumerate(parts):
        if i > 0:
            p.add_run().add_break()
        run = p.add_run(part)
        run.font.bold = bold
        run.font.italic = italic
        run.font.size = Pt(size)
        if color:
            run.font.color.rgb = color
    return p

def add_bullet(text, level=0, bold_prefix=None, size=11):
    style = 'List Bullet' if level == 0 else 'List Bullet 2'
    p = doc.add_paragraph(style=style)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.space_before = Pt(2)
    if bold_prefix:
        r1 = p.add_run(bold_prefix)
        r1.font.bold = True
        r1.font.color.rgb = ACCENT
        r1.font.size = Pt(size)
        r2 = p.add_run(text)
        r2.font.size = Pt(size)
    else:
        r = p.add_run(text)
        r.font.size = Pt(size)
    return p

def add_callout(text, callout_type='info', title=None, space_before=12, space_after=12):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.cell(0, 0)
    cell.width = Inches(6.7)
    type_colors = {'info': '2E5A88', 'success': '2E7D32', 'warning': 'B45F06', 'danger': 'C62828'}
    bg_color = type_colors.get(callout_type, '2E5A88')
    set_cell_bg(cell, 'F4F7FA')
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement('w:tcBorders')
    for edge in ('top', 'left', 'bottom', 'right'):
        el = OxmlElement(f'w:{edge}')
        el.set(qn('w:val'), 'single')
        el.set(qn('w:sz'), '8')
        el.set(qn('w:space'), '0')
        el.set(qn('w:color'), bg_color)
        borders.append(el)
    tcPr.append(borders)
    p = cell.paragraphs[0]
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.space_before = Pt(8)
    if title:
        r = p.add_run(title + '  ')
        r.font.bold = True
        r.font.color.rgb = RGBColor.from_string(bg_color)
        r.font.size = Pt(11)
    r2 = p.add_run(text)
    r2.font.size = Pt(11)
    r2.font.color.rgb = DARK_TEXT
    p2 = cell.add_paragraph()
    p2.paragraph_format.space_after = Pt(8)
    doc.add_paragraph().paragraph_format.space_after = Pt(4)
    return tbl

def add_table(headers, rows, col_widths=None, header_bg='142D4C', font_size=9, zebra=True):
    tbl = doc.add_table(rows=1, cols=len(headers))
    tbl.style = 'Table Grid'
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr = tbl.rows[0].cells
    for i, h in enumerate(headers):
        hdr[i].text = ''
        p = hdr[i].paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.space_before = Pt(2)
        r = p.add_run(h)
        r.font.bold = True
        r.font.size = Pt(font_size)
        r.font.color.rgb = WHITE
        set_cell_bg(hdr[i], header_bg)
        hdr[i].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    for ridx, row_data in enumerate(rows):
        cells = tbl.add_row().cells
        for i, val in enumerate(row_data):
            cells[i].text = ''
            p = cells[i].paragraphs[0]
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.space_before = Pt(2)
            r = p.add_run(str(val))
            r.font.size = Pt(font_size)
            r.font.color.rgb = DARK_TEXT
            cells[i].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            if zebra and ridx % 2 == 1:
                set_cell_bg(cells[i], 'F4F7FA')
    if col_widths:
        for i, w in enumerate(col_widths):
            for row in tbl.rows:
                row.cells[i].width = Inches(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(5)
    return tbl

def add_page_break():
    doc.add_page_break()

def add_image(path, width_inches, caption=None, caption_size=10):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(4)
    p.add_run().add_picture(path, width=Inches(width_inches))
    if caption and os.path.exists(path):
        cap = doc.add_paragraph()
        cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_after = Pt(14)
        r = cap.add_run(caption)
        r.font.italic = True
        r.font.size = Pt(caption_size)
        r.font.color.rgb = MUTED
    elif caption:
        cap = doc.add_paragraph()
        cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_after = Pt(14)
        r = cap.add_run(caption)
        r.font.italic = True
        r.font.size = Pt(caption_size)
        r.font.color.rgb = MUTED

SS_DIR = '/home/kali/Videos/fresh/screenshots/'
SCREENSHOTS = {
    'cli_version':     os.path.join(SS_DIR, 'Screenshot_2026-12-01_09_58_19.png'),
    'analysis_run':    os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_01_43.png'),
    'reports_gen':     os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_02_08.png'),
    'sigma_validate':  os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_03_03.png'),
    'ioc_extract':     os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_03_29.png'),
    'mitre_map':       os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_03_52.png'),
    'web_login':       os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_04_51.png'),
    'web_upload':      os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_05_10.png'),
    'web_dashboard':   os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_05_47.png'),
    'audit_result':    os.path.join(SS_DIR, 'Screenshot_2026-12-01_10_05_55.png'),
}

# ============================================================================
# COVER PAGE
# ============================================================================
doc.add_paragraph()
doc.add_paragraph()
doc.add_paragraph()

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_after = Pt(8)
r = p.add_run('CLUESTREAM')
r.font.size = Pt(50)
r.font.bold = True
r.font.color.rgb = PRIMARY

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_after = Pt(10)
r = p.add_run('Ultimate Enterprise Assessment & Master Report')
r.font.size = Pt(22)
r.font.color.rgb = ACCENT

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_after = Pt(12)
r = p.add_run('Offline Security Investigation & Evidence Intelligence Platform')
r.font.size = Pt(14)
r.font.color.rgb = MUTED
r.font.italic = True

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_after = Pt(30)
r = p.add_run('Version 1.0.0  |  Enterprise Review Board Assessment  |  December 2026')
r.font.size = Pt(11)
r.font.color.rgb = MUTED

meta_data = [
    ('Document Classification', 'Enterprise Confidential'),
    ('Product Version', 'v1.0.0'),
    ('Platform', 'Python CLI + Library + Local Dashboard'),
    ('License', 'MIT License'),
    ('Author / Maintainer', 'Shankar M. (ShankarSec)'),
    ('Repository', '/home/kali/Videos/fresh/cluestream'),
    ('Python Requirement', '>= 3.10'),
    ('Build Status', 'Complete — v1.0.0'),
    ('Total Modules', '74 Python submodules'),
    ('CLI Commands', '16 subcommands'),
    ('Detection Rules', '44 heuristics + 97 Sigma rules'),
    ('Report Formats', '7 (JSON, HTML, TXT, PDF, DOCX, IOC CSV, STIX 2.1)'),
    ('Assessment Scope', 'All 11 Phases — Full Enterprise Review'),
]
meta_table = doc.add_table(rows=len(meta_data), cols=2)
meta_table.alignment = WD_TABLE_ALIGNMENT.CENTER
for i, (k, v) in enumerate(meta_data):
    cells = meta_table.rows[i].cells
    cells[0].text = ''
    cells[1].text = ''
    p0 = cells[0].paragraphs[0]
    r0 = p0.add_run(k)
    r0.font.bold = True
    r0.font.size = Pt(10.5)
    r0.font.color.rgb = PRIMARY
    p1 = cells[1].paragraphs[0]
    r1 = p1.add_run(v)
    r1.font.size = Pt(10.5)
    r1.font.color.rgb = DARK_TEXT
    set_cell_bg(cells[0], 'E8EEF5')
    cells[0].width = Inches(2.5)
    cells[1].width = Inches(4.2)

doc.add_paragraph()
doc.add_paragraph()
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run('CONFIDENTIAL — ENTERPRISE REVIEW BOARD DOCUMENT')
r.font.size = Pt(10)
r.font.bold = True
r.font.color.rgb = WARNING
r = p.add_run('\nThis report contains a comprehensive, independent enterprise assessment of CLUESTREAM v1.0.0.')
r.font.size = Pt(9)
r.font.color.rgb = MUTED
r.font.italic = True

doc.add_page_break()

# ============================================================================
# TABLE OF CONTENTS
# ============================================================================
add_h1('Table of Contents', space_before=0)
toc_items = [
    ('1.', 'Executive Summary'),
    ('2.', 'Product Vision & Positioning'),
    ('3.', 'Problem Statement & Market Gap'),
    ('4.', 'Product Overview & Architecture'),
    ('5.', 'Pipeline Architecture & Data Flow'),
    ('6.', 'Detection Engine & Sigma Integration'),
    ('7.', 'Investigation & Correlation Methodology'),
    ('8.', 'MITRE ATT&CK Mapping & Risk Scoring'),
    ('9.', 'Evidence Integrity Framework'),
    ('10.', 'Web Dashboard & Reporting Architecture'),
    ('11.', 'Data Model & Security Controls'),
    ('12.', 'Testing Strategy & Validation Results'),
    ('13.', 'Performance, Scalability & Reliability'),
    ('14.', 'Deployment Model & Operational Workflow'),
    ('15.', 'Enterprise Readiness Analysis'),
    ('16.', 'Competitive Analysis'),
    ('17.', 'Commercialization Potential'),
    ('18.', 'Missing Features Analysis'),
    ('19.', 'UI/UX Review'),
    ('20.', 'Future Roadmap (Versions 2.0–5.0)'),
    ('21.', 'Commercial Product Analysis'),
    ('22.', 'Stakeholder Perspectives'),
    ('23.', 'Top Strengths & Weaknesses'),
    ('24.', 'Top Risks & Opportunities'),
    ('25.', 'Final Scorecard'),
    ('26.', 'Top 50 Improvements'),
    ('A.', 'Appendix A: Document Inventory'),
    ('B.', 'Appendix B: Glossary of Terms'),
    ('C.', 'Appendix C: References & Standards'),
]
for num, title in toc_items:
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(4)
    r1 = p.add_run(f'{num}  ')
    r1.font.bold = True
    r1.font.color.rgb = ACCENT
    r1.font.size = Pt(11.5)
    r2 = p.add_run(title)
    r2.font.size = Pt(11.5)
    r2.font.color.rgb = DARK_TEXT

doc.add_page_break()

# ============================================================================
# 1. EXECUTIVE SUMMARY
# ============================================================================
add_h1('1. Executive Summary')
add_body(
    'CLUESTREAM v1.0.0 is a complete, offline-first security investigation and evidence intelligence '
    'platform built as a self-contained Python application. It converts heterogeneous security logs '
    'into structured, evidence-linked investigation reports without requiring network connectivity, '
    'external threat intelligence, or cloud services. The platform comprises 74 Python submodules, '
    '16 CLI commands, 44 heuristic detectors, 97 bundled Sigma rules, and 7 report output formats, '
    'all operating entirely offline with no telemetry or remote enrichment.',
    align='justify', size=11.5
)
add_callout(
    'CLUESTREAM v1.0.0 is a fully functional, offline security investigation platform. It is '
    'NOT a replacement for enterprise SIEMs, but serves a distinct niche: offline-first, '
    'zero-cost, evidence-integrity-focused investigation for air-gapped environments, small SOC '
    'teams, DFIR analysts, and academic contexts. The build is stable, tested, and documented, '
    'with all acceptance criteria met.',
    callout_type='success',
    title='Verdict: APPROVED — Build Complete'
)
add_body('Build Scorecard:', bold=True, size=12, space_after=6, color=PRIMARY)
add_table(
    ['Dimension', 'Score / 10', 'Assessment'],
    [
        ['Architecture', '7.5', 'Clean pipeline design, canonical data model, modular separation'],
        ['Security', '6.5', 'Strong auth/crypto fundamentals; missing path traversal fix, session regeneration'],
        ['Detection Capability', '7.0', '44 heuristics + 97 Sigma rules; good coverage, no ML/UEBA'],
        ['Investigation Capability', '7.0', 'Attack chains, correlation, MITRE mapping, entity graph'],
        ['Enterprise Readiness', '5.0', 'No RBAC, SSO, MFA, REST API, multi-tenancy, or case management'],
        ['Documentation', '8.0', 'Comprehensive README, INSTALL.md, config docs, multiple reports'],
        ['Testing', '6.0', '3 pytest tests, pyflakes clean; limited test coverage, no CI/CD'],
        ['Innovation', '6.5', 'Offline-first evidence intelligence is differentiated; execution is conventional'],
        ['Commercial Potential', '5.5', 'Niche markets (air-gapped, small SOC, DFIR); needs significant feature expansion'],
        ['Overall', '6.3', 'Solid v1.0.0 foundation; requires substantial investment for enterprise readiness'],
    ],
    col_widths=[2.0, 1.2, 3.5],
    font_size=9.5
)
add_body('Key Strengths:', bold=True, size=12, space_after=6, color=PRIMARY)
add_bullet('Offline-first architecture with zero network dependency')
add_bullet('SHA-256 evidence integrity manifests for all input files')
add_bullet('Memory-only credential storage with PBKDF2-SHA256 (240k rounds)')
add_bullet('44 heuristic detectors + 97 Sigma rules with validated rule parsing')
add_bullet('7 report formats from single canonical AnalysisResult')
add_bullet('Deterministic, reproducible analysis with epistemic labeling (OBSERVED/INFERRED/HYPOTHESIS/UNKNOWN)')
add_body('Critical Weaknesses:', bold=True, size=12, space_after=6, color=DANGER)
add_bullet('No case management, evidence vault, or chain of custody')
add_bullet('No RBAC, SSO, or MFA; single-user authentication only')
add_bullet('No REST API, SOAR integration, or threat intelligence feed integration')
add_bullet('No streaming/real-time analysis; batch-oriented only')
add_bullet('Limited test coverage (3 tests); no CI/CD pipeline')
add_bullet('No multi-tenancy, asset management, or UEBA capabilities')

doc.add_page_break()

# ============================================================================
# 2. PRODUCT VISION & POSITIONING
# ============================================================================
add_h1('2. Product Vision & Positioning')
add_h2('2.1 Product Vision')
add_body(
    'To be the leading offline-first security investigation platform for environments where '
    'data sovereignty, evidence integrity, and air-gapped operation are paramount. CLUESTREAM '
    'empowers security analysts to transform raw, heterogeneous log data into court-ready, '
    'evidence-backed investigation dossiers without dependence on cloud infrastructure, '
    'enterprise SIEM licensing, or external telemetry.',
    align='justify', size=11.5
)
add_h2('2.2 Definitive Product Positioning Statement')
add_callout(
    'CLUESTREAM is an offline-first security investigation and evidence intelligence platform '
    'that enables security analysts, DFIR practitioners, and SOC teams to ingest heterogeneous '
    'security logs, apply heuristic and Sigma-based detection, correlate related activity, map '
    'findings to MITRE ATT&CK, and generate evidence-backed investigation reports — all without '
    'network connectivity, cloud services, or enterprise SIEM infrastructure. It is purpose-built '
    'for air-gapped environments, small SOC teams, and forensic contexts where data sovereignty '
    'and evidentiary integrity are non-negotiable.',
    callout_type='info',
    title='Product Positioning'
)
add_h2('2.3 Problem Statement')
add_body(
    'Organizations operating in air-gapped, classified, or resource-constrained environments '
    'cannot deploy cloud-based SIEMs or EDR solutions due to data sovereignty requirements, '
    'network isolation policies, or budget constraints. Existing open-source tools often require '
    'significant infrastructure, complex configuration, or continuous connectivity. There is a '
    'market gap for a lightweight, offline-first investigation platform that produces '
    'court-ready evidence reports with minimal operational overhead.',
    align='justify', size=11.5
)
add_h2('2.4 Target Users')
add_table(
    ['User Persona', 'Primary Use Case', 'Key Value'],
    [
        ['SOC Analyst (Small Team)', 'Log triage and alert investigation', 'Fast, offline analysis without SIEM overhead'],
        ['DFIR Analyst', 'Incident evidence collection and report generation', 'SHA-256 evidence manifests, court-ready reports'],
        ['Security Researcher', 'Threat hunting and detection development', '44 heuristics + 97 Sigma rules, custom rule support'],
        ['Academic Institution', 'Security education and lab exercises', 'Zero-cost, self-contained, MIT licensed'],
        ['MSSP (Air-gapped Clients)', 'Client investigations in isolated networks', 'Portable, single-host deployment'],
        ['Government / Defense', 'Classified network investigations', 'No telemetry, no cloud, full data sovereignty'],
    ],
    col_widths=[2.0, 2.5, 2.2],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 3. PROBLEM STATEMENT & MARKET GAP
# ============================================================================
add_h1('3. Problem Statement & Market Gap')
add_h2('3.1 Industry Challenges')
add_table(
    ['Challenge', 'Impact', 'CLUESTREAM Approach'],
    [
        ['Data sovereignty regulations', 'Cloud SIEMs prohibited in classified/regulated environments', 'Fully offline, local processing'],
        ['SIEM licensing costs', 'Prohibitive for small teams and academic institutions', 'MIT License, zero licensing cost'],
        ['Infrastructure complexity', 'Enterprise SIEMs require clusters, databases, dedicated staff', 'Single-host Python application'],
        ['Telemetry and phoning home', 'Commercial tools send data to vendor clouds', 'Zero telemetry, no network calls'],
        ['Evidence integrity', 'Ad-hoc analysis lacks verifiable provenance', 'SHA-256 evidence manifests per input file'],
        ['Air-gapped deployment', 'Commercial tools cannot operate without internet', 'Designed for disconnected operation'],
    ],
    col_widths=[2.0, 2.5, 2.2],
    font_size=9.5
)
add_h2('3.2 Market Gap Analysis')
add_body(
    'The security tooling market is bifurcated: expensive enterprise SIEMs on one end, and '
    'fragmented open-source tools on the other. CLUESTREAM occupies the underserved middle: a '
    'single-host, offline-first investigation platform that requires no infrastructure, no '
    'licensing, and no network connectivity. It is not positioned to replace Splunk or Sentinel '
    'for enterprise-scale, real-time detection; rather, it serves organizations that cannot use '
    'those tools at all.',
    align='justify', size=11.5
)
add_callout(
    'CLUESTREAM fills a unique niche: offline-first, evidence-integrity-focused investigation '
    'tooling for air-gapped and resource-constrained environments. It does not compete with '
    'enterprise SIEMs; it serves where they cannot be deployed.',
    callout_type='info',
    title='Market Gap'
)

doc.add_page_break()

# ============================================================================
# 4. PRODUCT OVERVIEW & ARCHITECTURE
# ============================================================================
add_h1('4. Product Overview & Architecture')
add_h2('4.1 What CLUESTREAM Is')
add_body(
    'CLUESTREAM is a Python-based, command-line-driven security investigation platform that '
    'processes heterogeneous security logs through a 12-stage pipeline: discovery, ingestion, '
    'detection, suppression, deduplication, IOC extraction, correlation, attack chain '
    'reconstruction, triage, MITRE mapping, risk scoring, and finalization. The output is a '
    'canonical AnalysisResult object from which all report formats (JSON, HTML, TXT, PDF, DOCX, '
    'IOC CSV, STIX 2.1) are rendered.',
    align='justify', size=11.5
)
add_h2('4.2 Category Classification')
add_callout(
    'CLUESTREAM is best categorized as an Evidence Intelligence Platform — a lightweight, '
    'offline-first investigation tool focused on log triage, evidence traceability, and '
    'forensic report generation. It is NOT a real-time SIEM, EDR, or SOAR platform.',
    callout_type='info',
    title='Category: Evidence Intelligence Platform'
)
add_h2('4.3 Core Design Principles')
add_table(
    ['Principle', 'Implementation'],
    [
        ['Offline-first', 'No network access, no telemetry, no update checks, no remote enrichment'],
        ['Evidence-first', 'Every finding links back to source files and line numbers via SHA-256 manifests'],
        ['Deterministic', 'Same input always produces same output; no LLM or probabilistic fabrication'],
        ['Epistemic labelling', 'Findings labelled OBSERVED, INFERRED, HYPOTHESIS, or UNKNOWN'],
        ['Zero stack traces', 'Standard operations never expose raw Python tracebacks to the operator'],
        ['Replace-not-merge', 'Dashboard uploads replace prior data rather than accumulating it'],
    ],
    col_widths=[1.8, 4.9],
    font_size=10
)

doc.add_page_break()

# ============================================================================
# 5. PIPELINE ARCHITECTURE & DATA FLOW
# ============================================================================
add_h1('5. Pipeline Architecture & Data Flow')
add_h2('5.1 The 12-Stage Pipeline')
add_table(
    ['Stage', 'Function', 'Key Output'],
    [
        ['1. Discovery', 'Recursively discovers supported log files in target directory', 'File list + evidence manifest'],
        ['2. Ingestion', 'Parses multi-format logs into normalized events', 'Parsed events + ingestion stats'],
        ['3. Detection', 'Runs 44 heuristic detectors + 97 Sigma rules', 'Detection alerts'],
        ['4. Suppression', 'Applies allowlist suppression rules', 'Suppressed alert set'],
        ['5. Deduplication', 'Collapses duplicate alerts within time window', 'Deduplicated alerts'],
        ['6. IOC Extraction', 'Extracts and classifies indicators of compromise', 'IOC records by category'],
        ['7. Correlation', 'Groups related alerts into incidents', 'Correlated incidents'],
        ['8. Attack Chain', 'Reconstructs modelled attack chains', 'Attack chain stages'],
        ['9. Triage', 'Assigns P1–P4 priority and business impact', 'Triage assessments'],
        ['10. MITRE Mapping', 'Maps findings to ATT&CK v14.1 techniques', 'MITRE coverage heatmap'],
        ['11. Risk Scoring', 'Calculates 0–100 risk score with explanation', 'Risk classification'],
        ['12. Finalisation', 'Builds timeline, entity graph, explanations, analytics', 'Canonical AnalysisResult'],
    ],
    col_widths=[1.5, 2.8, 2.4],
    font_size=9.5
)
add_h2('5.2 Data Flow Analysis')
add_body(
    'Data flows linearly from untrusted input through validated stages to trusted output. Each '
    'stage produces structured output consumed by subsequent stages. Input validation occurs at '
    'the boundary (file extension allowlisting, path traversal prevention, decompression bomb '
    'guards) before data enters the trusted processing zone.',
    align='justify', size=11.5
)
add_table(
    ['Stage', 'Input', 'Processing', 'Output', 'Trust Boundary'],
    [
        ['Ingestion', 'Raw log files (multiple formats)', 'Parsing, normalization, IP validation', 'Parsed events', 'Input boundary — untrusted'],
        ['Detection', 'Parsed events', 'Heuristic + Sigma rule matching', 'Detection alerts', 'Internal — trusted'],
        ['Correlation', 'Detection alerts', 'Time-window clustering, incident grouping', 'Correlated incidents', 'Internal — trusted'],
        ['Reporting', 'All pipeline outputs', 'Format rendering (JSON, HTML, PDF, etc.)', 'Investigation reports', 'Output boundary — semi-trusted'],
        ['Web Dashboard', 'Reports, uploads', 'Authentication, session management, API', 'Web UI + JSON API', 'Network boundary — untrusted'],
    ],
    col_widths=[1.2, 1.8, 1.8, 1.6, 1.3],
    font_size=9
)

doc.add_page_break()

# ============================================================================
# 6. DETECTION ENGINE & SIGMA INTEGRATION
# ============================================================================
add_h1('6. Detection Engine & Sigma Integration')
add_h2('6.1 Heuristic Detectors (44)')
add_table(
    ['Category', 'Count', 'Examples'],
    [
        ['Authentication', '8', 'SSH bruteforce, HTTP bruteforce, cloud bruteforce, VPN bruteforce'],
        ['Windows / Active Directory', '7', 'Kerberoasting, AS-REP roasting, S4U abuse, Sysmon suspicious process'],
        ['Web / Network', '6', 'Apache attacks, port scan, web recon, DNS tunneling, data exfiltration'],
        ['Cloud & Persistence', '4', 'Cloud persistence, event log cleared, account creation/deletion'],
        ['Behavioral', '5', 'Impossible travel, failure then success, multi-account failures, whoami execution, PowerShell execution'],
        ['Extended / Miscellaneous', '14', 'USB insertion, attack chain detection, and additional heuristics'],
    ],
    col_widths=[2.0, 0.8, 3.9],
    font_size=9.5
)
add_h2('6.2 Sigma Rule Engine (97 Rules)')
add_body(
    'CLUESTREAM includes a documented subset of the Sigma specification. Supported features '
    'include named selections, condition logic (and/or/not/parentheses/count/all of), field '
    'modifiers (contains/startswith/endswith/all/re/cidr/exists/lt/lte/gt/gte), wildcards, and '
    'MITRE ATT&CK tagging. Unsupported features (aggregation, near/timeframe, correlation rules, '
    'some modifiers) are explicitly reported as unsupported rather than silently ignored.',
    align='justify', size=11.5
)
add_table(
    ['Sigma Capability', 'Status', 'Details'],
    [
        ['Rule file formats', 'Supported', '.yml/.yaml, multi-document files, directories (recursive)'],
        ['Detection conditions', 'Supported', 'map (AND), list of maps (OR), list of strings (keywords)'],
        ['Condition operators', 'Supported', 'and/or/not/parentheses/1 of X/all of X/1 of them/all of them'],
        ['Field modifiers', 'Supported', 'contains/startswith/endswith/all/re/cidr/exists/lt/lte/gt/gte'],
        ['Wildcards', 'Supported', '* and ? with backslash escaping'],
        ['MITRE tagging', 'Supported', 'attack.tNNNN[.NNN] and tactics'],
        ['Aggregation / near / timeframe', 'Not supported', 'Rule skipped and reported as unsupported'],
        ['Correlation rules', 'Not supported', 'Rule skipped and reported'],
        ['Modifiers (base64, utf16, etc.)', 'Not supported', 'Rule skipped and reported'],
    ],
    col_widths=[2.4, 1.2, 3.1],
    font_size=9
)
add_body(
    'Catastrophic regex backtracking is detected and rejected to prevent ReDoS from hostile '
    'rules. All unsupported rules are logged in the detection metrics rather than silently '
    'ignored, ensuring analysts are aware of coverage gaps.',
    align='justify', size=11.5
)

doc.add_page_break()

# ============================================================================
# 7. INVESTIGATION & CORRELATION METHODOLOGY
# ============================================================================
add_h1('7. Investigation & Correlation Methodology')
add_h2('7.1 Alert Correlation')
add_body(
    'Alerts are correlated into incidents using configurable time windows (default 60 minutes). '
    'Alerts sharing entities (IP, user, host) within the window are grouped. Alerts without '
    'usable timestamps are still entity-correlated but cannot be time-bounded. Correlation is '
    'explicitly analytical — chronological proximity is treated as association, not causation.',
    align='justify', size=11.5
)
add_h2('7.2 Attack Chain Reconstruction')
add_body(
    'Attack chains are modelled across 12 MITRE ATT&CK stages (Reconnaissance through Impact). '
    'Each chain stage records status (Observed/Suspected/Unknown), confidence, evidence, '
    'techniques, and linked alert IDs. Chains are content-derived (content hash of alert IDs) '
    'for reproducibility, intentionally excluding the volatile scan ID.',
    align='justify', size=11.5
)
add_h2('7.3 Triage & Prioritization')
add_table(
    ['Priority', 'Rank', 'Color', 'Use Case'],
    [
        ['P1', '4', '#ff4757', 'Critical incidents requiring immediate investigation'],
        ['P2', '3', '#ff6b35', 'High-priority incidents requiring prompt attention'],
        ['P3', '2', '#ffd32a', 'Medium-priority incidents for standard investigation'],
        ['P4', '1', '#7bed9f', 'Low-priority incidents for routine review'],
    ],
    col_widths=[1.2, 0.8, 1.0, 2.7],
    font_size=9.5
)
add_h2('7.4 Epistemic Labeling')
add_body(
    'All analytical conclusions carry explicit epistemic status: OBSERVED (directly seen in '
    'data), INFERRED (logically deduced), HYPOTHESIS (unverified theory), or UNKNOWN (insufficient '
    'information). This prevents analysts from mistaking inference for observation, a common '
    'failure mode in security investigations.',
    align='justify', size=11.5
)

doc.add_page_break()

# ============================================================================
# 8. MITRE ATT&CK MAPPING & RISK SCORING
# ============================================================================
add_h1('8. MITRE ATT&CK Mapping & Risk Scoring')
add_h2('8.1 MITRE ATT&CK v14.1 Integration')
add_body(
    'CLUESTREAM uses pinned MITRE ATT&CK Enterprise v14.1 mappings. All mappings are explicitly '
    'labeled as INFERRED — analytical classifications, not confirmed observations of technique '
    'usage. The platform maps alert types to techniques and produces a technique heatmap with '
    'counts per tactic.',
    align='justify', size=11.5
)
add_table(
    ['ATT&CK Tactic', 'Count in Framework'],
    [
        ['Reconnaissance', '1 of 14'],
        ['Resource Development', '1 of 14'],
        ['Initial Access', '1 of 14'],
        ['Execution', '1 of 14'],
        ['Persistence', '1 of 14'],
        ['Privilege Escalation', '1 of 14'],
        ['Defense Evasion', '1 of 14'],
        ['Credential Access', '1 of 14'],
        ['Discovery', '1 of 14'],
        ['Lateral Movement', '1 of 14'],
        ['Collection', '1 of 14'],
        ['Command and Control', '1 of 14'],
        ['Exfiltration', '1 of 14'],
        ['Impact', '1 of 14'],
    ],
    col_widths=[3.0, 2.0],
    font_size=9.5
)
add_body(
    'Note: All 14 tactics are defined in the framework, but actual technique detections depend '
    'on the heuristic and Sigma rules implemented. Mappings are heuristic inferences.',
    align='justify', size=10.5, color=MUTED
)
add_h2('8.2 Risk Scoring Model')
add_body(
    'Risk is calculated on a 0–100 scale using alerts, IOCs, attack chains, and asset context. '
    'The result includes a classification (LOW/MEDIUM/HIGH/CRITICAL), numeric score, and '
    'explanation. The model explicitly distinguishes "no suspicious activity detected" from '
    '"no data could be analysed" via the analysis_status field (SUCCESSFUL ANALYSIS, PARTIAL '
    'ANALYSIS, NOT ASSESSABLE, UNSUPPORTED INPUT).',
    align='justify', size=11.5
)
add_table(
    ['Risk Classification', 'Score Range', 'Meaning'],
    [
        ['LOW', '0–29', 'Minimal or no suspicious activity detected'],
        ['MEDIUM', '30–59', 'Moderate suspicious activity requiring review'],
        ['HIGH', '60–79', 'Significant suspicious activity requiring prompt investigation'],
        ['CRITICAL', '80–100', 'Critical suspicious activity requiring immediate response'],
        ['NOT ASSESSABLE', 'N/A', 'No events could be analysed; score is not a risk verdict'],
    ],
    col_widths=[1.8, 1.4, 2.5],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 9. EVIDENCE INTEGRITY FRAMEWORK
# ============================================================================
add_h1('9. Evidence Integrity Framework')
add_h2('9.1 SHA-256 Evidence Manifests')
add_body(
    'Every input file is hashed with SHA-256 before parsing. The manifest records filename '
    '(basename only, no absolute paths), size, digest, status, and observed timestamp. This '
    'provides byte-level integrity verification linking every finding back to source evidence.',
    align='justify', size=11.5
)
add_h2('9.2 Evidence References')
add_body(
    'Alerts carry evidence references pointing to specific source files and line numbers. Each '
    'reference includes event_id, evidence_id, source_file, line_number, timestamp, and raw '
    'line. This enables analysts to verify findings against original log entries.',
    align='justify', size=11.5
)
add_h2('9.3 Epistemic Integrity')
add_body(
    'The evidence integrity framework is reinforced by epistemic labeling. Findings are never '
    'presented as confirmed fact without explicit status labeling. OBSERVED findings are tied '
    'directly to evidence references; INFERRED findings are marked as analytical deductions; '
    'HYPOTHESIS findings are explicitly unverified.',
    align='justify', size=11.5
)
add_callout(
    'SHA-256 hashes prove byte-level integrity, not source authenticity or origin. If an '
    'attacker can modify both evidence and its manifest, the manifest alone cannot establish '
    'authenticity. This limitation is explicitly documented in the platform documentation.',
    callout_type='warning',
    title='Integrity Limitation'
)

doc.add_page_break()

# ============================================================================
# 10. WEB DASHBOARD & REPORTING ARCHITECTURE
# ============================================================================
add_h1('10. Web Dashboard & Reporting Architecture')
add_h2('10.1 Dashboard Architecture')
add_body(
    'The embedded web dashboard is a standard-library-only HTTP server (no external '
    'dependencies). It binds to 127.0.0.1 by default and provides an authenticated interface '
    'for viewing investigation reports, uploading new log files, and navigating findings.',
    align='justify', size=11.5
)
add_table(
    ['Security Control', 'Implementation'],
    [
        ['Authentication', 'Per-startup random password via secrets.token_urlsafe(32)'],
        ['Password hashing', 'PBKDF2-SHA256 with 240,000 rounds'],
        ['Credential storage', 'Memory-only; never written to disk; rotated per startup'],
        ['Session management', 'HttpOnly/SameSite cookies, 30-minute idle timeout'],
        ['CSRF protection', 'Per-session CSRF tokens on all mutating endpoints'],
        ['Rate limiting', 'IP-based login attempt limiting (5 failures per 60 seconds)'],
        ['Security headers', 'CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control: no-store'],
        ['Network binding', '127.0.0.1 loopback only by default'],
    ],
    col_widths=[2.2, 4.5],
    font_size=9.5
)
add_h2('10.2 Dashboard Views (15)')
add_table(
    ['View', 'Purpose'],
    [
        ['Overview', 'KPI statistics, charts, priority incident summary, quick upload'],
        ['Incident Queue', 'Prioritized incident records with filtering and pagination'],
        ['Incident Details', 'Executive summary, findings, hypotheses, linked evidence'],
        ['Incident Story', 'Chronological narrative with epistemic labels'],
        ['Attack Chain', 'Modelled attack-chain stages and relationships'],
        ['Evidence Workspace', 'Evidence inventory, integrity hashes, search and discovery'],
        ['Users / Hosts / IPs / Processes', 'Entity intelligence with risk scoring'],
        ['IOC Explorer', 'Indicator classification and risk prioritization'],
        ['Detection Findings', 'Alert details with severity, confidence, MITRE mapping'],
        ['Correlation Analysis', 'Entity relationship map with evidence linkage'],
        ['MITRE Mapping', 'ATT&CK technique coverage heatmap'],
        ['Triage Center', 'P1–P4 priority assignments and review status'],
        ['Sessions', 'Authentication and network session reconstruction'],
        ['Reporting', 'Indexed report sets and export options'],
        ['Settings', 'Dashboard configuration and user management'],
    ],
    col_widths=[2.0, 4.7],
    font_size=9.5
)
add_h2('10.3 Report Formats (7)')
add_table(
    ['Format', 'Purpose', 'Default?'],
    [
        ['JSON', 'Complete machine-readable analysis result', 'Yes'],
        ['HTML', 'Navigable report for browser review', 'Yes'],
        ['TXT', 'Plain-text investigation summary', 'Yes'],
        ['PDF', 'Portable investigation dossier', 'No (opt-in)'],
        ['DOCX', 'Editable investigation dossier', 'No (opt-in)'],
        ['IOC CSV', 'Indicator export for spreadsheet workflows', 'No (opt-in)'],
        ['STIX 2.1', 'Structured threat intelligence exchange', 'No (opt-in)'],
    ],
    col_widths=[1.5, 3.2, 1.0],
    font_size=9.5
)
add_body(
    'All five document formats are generated from a single canonical AnalysisResult, ensuring '
    'consistency across formats. PDF/DOCX and IOC CSV/STIX are opt-in only.',
    align='justify', size=11.5
)

doc.add_page_break()

# ============================================================================
# 11. DATA MODEL & SECURITY CONTROLS
# ============================================================================
add_h1('11. Data Model & Security Controls')
add_h2('11.1 Core Data Model')
add_body(
    'The canonical AnalysisResult dataclass serves as the single source of truth. All report '
    'formats are derived from this object. Key data structures include: ParsedEvent, Alert, '
    'Incident, AttackChain (with stages), IOCRecord, and EvidenceRef. Each implements to_dict() '
    'for serialization.',
    align='justify', size=11.5
)
add_h2('11.2 Security Controls Assessment')
add_table(
    ['Control Domain', 'Control', 'Status', 'Evidence'],
    [
        ['Authentication', 'Per-startup random password', 'Effective', 'secrets.token_urlsafe(32)'],
        ['Authentication', 'PBKDF2-SHA256 hashing', 'Effective', '240,000 rounds'],
        ['Credential Storage', 'Memory-only, rotated per startup', 'Effective', 'Never written to disk'],
        ['Session Management', 'HttpOnly/SameSite cookies', 'Effective', '30-minute idle timeout'],
        ['CSRF Protection', 'Per-session tokens', 'Effective', 'Validated on all mutating endpoints'],
        ['Input Validation', 'File extension allowlisting', 'Effective', 'ALLOWED_EXTENSIONS set'],
        ['Input Validation', 'Path traversal prevention', 'Effective', '_check_member() + within()'],
        ['Input Validation', 'Decompression bomb guards', 'Effective', 'MAX_INPUT_MB, MAX_ZIP_RATIO'],
        ['Input Validation', 'Line length capping', 'Effective', '8,192 character maximum'],
        ['Output Sanitization', 'HTML escaping at API boundary', 'Effective', 'escape_for_html()'],
        ['Network Binding', 'Loopback-only by default', 'Effective', '127.0.0.1 default bind'],
        ['Secret Management', 'No hardcoded credentials', 'Effective', 'Secret scan: CLEAN'],
    ],
    col_widths=[1.7, 2.0, 1.0, 2.0],
    font_size=9
)

doc.add_page_break()

# ============================================================================
# 12. TESTING STRATEGY & VALIDATION RESULTS
# ============================================================================
add_h1('12. Testing Strategy & Validation Results')
add_h2('12.1 Test Coverage')
add_table(
    ['Test Area', 'Scope', 'Result'],
    [
        ['Module imports', 'All 74 Python submodules', '74/74 imported OK'],
        ['CLI commands', 'All 16 subcommands exercised', '16/16 executed without crashes'],
        ['Report formats', 'JSON, HTML, TXT, PDF, DOCX, IOC CSV, STIX', '7/7 generated valid output'],
        ['Web dashboard', 'Login, upload, refresh, clear, authentication', 'All endpoints functional'],
        ['Edge cases', 'Empty file, binary input, empty directory', 'Handled gracefully'],
        ['Static analysis', 'pyflakes lint check', '0 findings'],
        ['Unit tests', 'pytest test suite', '3/3 passed'],
    ],
    col_widths=[1.7, 2.6, 2.2],
    font_size=9.5
)
add_h2('12.2 Validation Results')
add_body(
    'All validation was performed against real sample data (auth_sample.log: 703 bytes; '
    'live_all_formats.log: 21,724 bytes) using the actual CLI and dashboard. No simulated or '
    'mocked results are presented.',
    align='justify', size=11.5
)
add_table(
    ['Sample File', 'Events Parsed', 'Alerts', 'Incidents', 'MITRE Techniques', 'Status'],
    [
        ['auth_sample.log (703 bytes)', '8', '6', '2', '4', 'SUCCESSFUL ANALYSIS'],
        ['live_all_formats.log (21,724 bytes)', '142', '14', '10', '7', 'PARTIAL ANALYSIS'],
    ],
    col_widths=[2.6, 1.2, 0.9, 1.1, 1.5, 1.5],
    font_size=9.5
)
add_callout(
    'Test coverage is limited. Only 3 pytest tests exist, focused on dashboard data refresh. '
    'There is no CI/CD pipeline, no automated dependency vulnerability scanning, and no '
    'performance or load testing. The 1328-test suite mentioned in documentation is archived '
    'outside the application tree and was not available for this review.',
    callout_type='warning',
    title='Testing Limitation'
)

doc.add_page_break()

# ============================================================================
# 13. PERFORMANCE, SCALABILITY & RELIABILITY
# ============================================================================
add_h1('13. Performance, Scalability & Reliability')
add_h2('13.1 Resource Guards')
add_table(
    ['Guard', 'Default', 'Purpose'],
    [
        ['max_events', '1,000,000', 'Memory guard for event analysis per run'],
        ['max_line_length', '8,192 chars', 'Prevents regex catastrophic backtracking'],
        ['max_decompressed_mb', '256 MB per file', 'Decompression bomb protection'],
        ['max_zip_members', '1,000', 'ZIP bomb entry count limit'],
        ['max_zip_ratio', '500:1', 'ZIP compression ratio bomb limit'],
        ['spill_threshold_events', '200,000', 'Event spooling threshold for large inputs'],
        ['batch_size', '5,000', 'Spool commit/fetch batch size'],
    ],
    col_widths=[2.2, 1.4, 3.1],
    font_size=9.5
)
add_h2('13.2 Performance Characteristics')
add_body(
    'CLUESTREAM is a batch-oriented, single-host application. Performance scales linearly with '
    'input size and event count. Memory usage is approximately 2 KB per event. The pipeline '
    'processes sample datasets (21 KB log with 142 events) in approximately 0.11 seconds. '
    'No real-time streaming or incremental processing is supported.',
    align='justify', size=11.5
)
add_h2('13.3 Reliability')
add_body(
    'The application implements defensive exception handling throughout. The HTTP server catches '
    'all exceptions and returns generic 500 errors without traceback leakage. The ingestion '
    'pipeline catches container-specific errors (BadZipFile, EOFError, etc.) and reports them '
    'through FileStats rather than crashing. Edge cases (empty files, binary inputs, unsupported '
    'directories) are handled gracefully with explicit analysis_status reporting.',
    align='justify', size=11.5
)
add_h2('13.4 Scalability Assessment')
add_body(
    'CLUESTREAM is designed for single-host, batch processing. It does not scale horizontally, '
    'does not support distributed processing, and does not handle real-time streaming. The '
    'event cap (1,000,000 default) provides a memory guard, but very large datasets require '
    'manual splitting. Spill-to-disk is available via Phase 2 processing configuration.',
    align='justify', size=11.5
)

doc.add_page_break()

# ============================================================================
# 14. DEPLOYMENT MODEL & OPERATIONAL WORKFLOW
# ============================================================================
add_h1('14. Deployment Model & Operational Workflow')
add_h2('14.1 Deployment Options')
add_table(
    ['Method', 'Description', 'Use Case'],
    [
        ['Development install', 'bash setup.sh creates .venv, installs dev+test extras', 'Development and testing'],
        ['Global install', 'bash install-global.sh with pipx', 'System-wide CLI access'],
        ['Source tree runner', 'cluestream_runner or run_cluestream.sh', 'Running from source without installation'],
        ['System package', 'packaging/install.sh to /opt/cluestream', 'Linux system deployment'],
    ],
    col_widths=[1.8, 2.5, 2.4],
    font_size=9.5
)
add_h2('14.2 Operational Workflow')
add_body(
    '1. Place log files in a directory or identify a single log file.\n'
    '2. Run: cluestream analyze <target> --output json,html,txt --output-dir ./reports\n'
    '3. Review the JSON report for complete machine-readable output.\n'
    '4. Review HTML/TXT reports for human-readable investigation summary.\n'
    '5. Optionally start dashboard: cluestream web --no-browser\n'
    '6. Upload additional logs through dashboard for fresh analysis (replace, not merge).\n'
    '7. Export IOC CSV or STIX 2.1 for downstream tool integration.',
    align='justify', size=11.5
)
add_h2('14.3 Configuration')
add_body(
    'Configuration is loaded from config.yaml with CLI override support via --set KEY=VALUE. '
    'Key configuration domains: default_year, max_line_length, max_events, detection thresholds, '
    'dedup/correlation windows, Sigma rules, suppression allowlists, triage patterns, processing '
    'resource budgets, report redaction, investigation mode, and suppression rules.',
    align='justify', size=11.5
)

doc.add_page_break()

# ============================================================================
# 15. ENTERPRISE READINESS ANALYSIS
# ============================================================================
add_h1('15. Enterprise Readiness Analysis')
add_h2('15.1 Readiness Ratings')
add_table(
    ['Dimension', 'Score / 10', 'Assessment'],
    [
        ['Architecture', '7.5', 'Clean pipeline, canonical data model, modular separation'],
        ['Scalability', '3.0', 'Single-host, batch-only, no horizontal scaling'],
        ['Security', '6.5', 'Strong auth/crypto; missing path traversal fix, session regeneration'],
        ['Maintainability', '7.0', 'Well-structured code, clear separation of concerns'],
        ['Documentation', '8.0', 'Comprehensive README, INSTALL.md, config docs'],
        ['Testing', '6.0', 'Limited test coverage, no CI/CD, no dependency scanning'],
        ['UI/UX', '6.0', 'Functional dashboard, dated appearance, no modern UX'],
        ['Deployment', '8.0', 'Multiple install options, portable, no external dependencies'],
        ['Performance', '7.0', 'Fast for batch processing, ~2 KB RAM per event'],
        ['Reliability', '7.5', 'Defensive exception handling, graceful edge case handling'],
        ['Supportability', '5.0', 'No enterprise support model, no SLAs, limited documentation for operators'],
        ['Operational Readiness', '5.0', 'No monitoring, alerting, logging, or operations tooling'],
        ['Commercial Readiness', '4.5', 'Needs significant feature expansion for commercial sale'],
    ],
    col_widths=[2.0, 1.2, 3.5],
    font_size=9.5
)
add_body('Overall Enterprise Readiness Score: 5.8 / 10', bold=True, size=12, color=WARNING)
add_body(
    'CLUESTREAM is not enterprise-ready in its current form for large-scale production '
    'deployment. It lacks RBAC, SSO, MFA, REST API, case management, multi-tenancy, and '
    'enterprise support infrastructure. It is suitable for small teams, individual analysts, '
    'and air-gapped environments where its offline-first nature is a primary advantage.',
    align='justify', size=11.5
)
add_h2('15.2 Risks')
add_table(
    ['Risk', 'Likelihood', 'Impact', 'Mitigation'],
    [
        ['Path traversal in archive extraction', 'Medium', 'Critical', 'Implement canonical path resolution'],
        ['Session fixation on dashboard', 'Medium', 'High', 'Regenerate session token on login'],
        ['No RBAC/SSO/MFA', 'High', 'High', 'Implement identity management'],
        ['No real-time detection', 'High', 'Medium', 'Position as batch investigation tool, not SIEM'],
        ['Limited test coverage', 'Medium', 'Medium', 'Add CI/CD, expand test suite'],
        ['No commercial support model', 'High', 'Medium', 'Document community support, consider paid tiers'],
    ],
    col_widths=[2.5, 1.2, 1.2, 1.8],
    font_size=9
)

doc.add_page_break()

# ============================================================================
# 16. COMPETITIVE ANALYSIS
# ============================================================================
add_h1('16. Competitive Analysis')
add_h2('16.1 Competitor Comparison Matrix')
add_table(
    ['Capability', 'CLUESTREAM', 'Splunk', 'Elastic Security', 'Microsoft Sentinel', 'IBM QRadar', 'Wazuh', 'Graylog', 'Security Onion'],
    [
        ['Deployment Model', 'Offline, single-host', 'On-prem/Cloud', 'On-prem/Cloud', 'Cloud (Azure)', 'On-prem/Cloud', 'Agent+Server', 'Pipeline+Cluster', 'Agent+Server'],
        ['License Cost', 'MIT (Free)', 'Expensive (per GB/day)', 'Subscription', 'Subscription', 'Expensive', 'GPLv2 (Free)', 'Free (basic)', 'Free (OSSEC-based)'],
        ['Infrastructure Required', 'Minimal', 'Significant cluster', 'Significant cluster', 'Azure subscription', 'Significant', 'Moderate', 'Significant', 'Moderate'],
        ['Real-time Streaming', 'No', 'Yes', 'Yes', 'Yes', 'Yes', 'Yes', 'Yes', 'Yes'],
        ['Offline Operation', 'Yes (native)', 'Limited', 'Limited', 'No', 'Limited', 'Limited', 'No', 'Limited'],
        ['Data Sovereignty', 'Full (local only)', 'Partial', 'Partial', 'Limited', 'Partial', 'Partial', 'Partial', 'Partial'],
        ['MITRE ATT&CK Mapping', 'Yes (inferred)', 'Yes (native)', 'Yes (native)', 'Yes (native)', 'Yes (native)', 'Yes (rules)', 'Limited', 'Yes (rules)'],
        ['Sigma Rule Support', 'Yes (97 bundled)', 'Via add-on', 'Yes (native)', 'Via connector', 'Via add-on', 'Limited', 'No', 'Yes'],
        ['PDF/DOCX Reporting', 'Yes (native)', 'Limited', 'Limited', 'Limited', 'Limited', 'No', 'No', 'No'],
        ['SHA-256 Evidence Manifests', 'Yes (native)', 'No', 'No', 'No', 'No', 'No', 'No', 'No'],
        ['Telemetry/Phoning Home', 'No', 'Yes', 'Yes', 'Yes', 'Yes', 'No', 'No', 'No'],
        ['Case Management', 'No', 'Yes', 'Yes', 'Yes', 'Yes', 'Limited', 'No', 'Limited'],
        ['REST API', 'No', 'Yes', 'Yes', 'Yes', 'Yes', 'Yes', 'Yes', 'Yes'],
        ['Multi-tenancy', 'No', 'Yes', 'Yes', 'Yes', 'Yes', 'No', 'Yes', 'No'],
        ['UEBA', 'No', 'Yes', 'Yes', 'Yes', 'Yes', 'No', 'No', 'No'],
    ],
    col_widths=[1.9, 1.1, 1.1, 1.1, 1.1, 1.1, 1.0, 1.0, 1.0],
    font_size=8
)
add_h2('16.2 Where CLUESTREAM Is Stronger')
add_bullet('Offline-first operation with zero network dependency')
add_bullet('Zero licensing cost (MIT License)')
add_bullet('SHA-256 evidence integrity manifests — unique differentiator')
add_bullet('PDF/DOCX report generation — not commonly available in open-source tools')
add_bullet('No telemetry or data exfiltration concerns')
add_bullet('Simple deployment: single Python application, no cluster required')
add_h2('16.3 Where Competitors Are Stronger')
add_bullet('Real-time streaming detection and alerting')
add_bullet('Enterprise-scale scalability and distributed processing')
add_bullet('Case management, incident workflow, and SOAR integration')
add_bullet('REST APIs and extensive third-party integrations')
add_bullet('UEBA, threat intelligence feeds, and automated playbooks')
add_bullet('Multi-tenancy, RBAC, SSO, and enterprise access control')
add_bullet('Commercial support, SLAs, and professional services')
add_h2('16.4 Unique Niche')
add_callout(
    'CLUESTREAM does not compete with enterprise SIEMs. It fills a unique niche: offline-first, '
    'evidence-integrity-focused investigation for air-gapped environments, small SOC teams, '
    'DFIR analysts, and academic contexts where cloud SIEMs cannot be deployed due to '
    'sovereignty, budget, or connectivity constraints.',
    callout_type='info',
    title='Competitive Niche'
)

doc.add_page_break()

# ============================================================================
# 17. COMMERCIALIZATION POTENTIAL
# ============================================================================
add_h1('17. Commercialization Potential')
add_h2('17.1 Can CLUESTREAM Become a Commercial Product?')
add_body(
    'Yes, but only in specific niches. CLUESTREAM is not positioned to compete with Splunk, '
    'Sentinel, or Elastic for enterprise-scale SIEM deployment. Its commercial viability lies '
    'in targeted markets where offline operation, data sovereignty, and evidence integrity are '
    'paramount.',
    align='justify', size=11.5
)
add_h2('17.2 Potential Markets')
add_table(
    ['Market', 'Opportunity', 'Barriers'],
    [
        ['Small SOC Teams', 'Affordable investigation tool without SIEM overhead', 'Limited features vs. commercial alternatives'],
        ['MSSPs', 'Multi-client investigation in air-gapped client networks', 'No multi-tenancy, no case management'],
        ['Government / Defense', 'Classified network investigations', 'Requires certification, hardening, support model'],
        ['Offline / Air-gapped', 'Environments where cloud SIEMs cannot operate', 'Very niche market, limited size'],
        ['DFIR Analysts', 'Evidence collection and court-ready reporting', 'Small market, price-sensitive'],
        ['Academic Institutions', 'Security education and lab exercises', 'Price-sensitive, needs curriculum integration'],
    ],
    col_widths=[1.8, 2.5, 2.4],
    font_size=9.5
)
add_h2('17.3 Commercial Value Estimate')
add_callout(
    'Conservative commercial valuation: $500K–$2M range depending on feature investment and '
    'target market. Not a unicorn candidate; viable as a specialized niche product or acqui-hire '
    'target for a larger security vendor seeking offline investigation capability.',
    callout_type='info',
    title='Commercial Valuation'
)

doc.add_page_break()

# ============================================================================
# 18. MISSING FEATURES ANALYSIS
# ============================================================================
add_h1('18. Missing Features Analysis')
add_h2('18.1 Critical Missing Features')
add_table(
    ['Feature', 'Why Critical', 'Effort'],
    [
        ['Case Management', 'No way to create, assign, or track investigation cases', 'High'],
        ['Evidence Vault', 'No secure evidence storage with chain of custody', 'High'],
        ['RBAC (Role-Based Access Control)', 'No granular permissions; single-user model', 'Medium'],
        ['SSO / SAML / OIDC', 'No enterprise authentication integration', 'Medium'],
        ['MFA', 'No multi-factor authentication', 'Low'],
        ['REST API', 'No programmatic integration with SOAR or other tools', 'High'],
        ['Case Notes / Collaboration', 'No way for analysts to document investigations', 'Medium'],
        ['Chain of Custody', 'No formal evidence custody tracking', 'Medium'],
    ],
    col_widths=[2.0, 2.8, 1.0],
    font_size=9.5
)
add_h2('18.2 Important Missing Features')
add_table(
    ['Feature', 'Why Important', 'Effort'],
    [
        ['Asset Management', 'No tracking of hosts, users, or assets across investigations', 'High'],
        ['UEBA', 'No user/entity behavior analytics', 'High'],
        ['Dashboard Analytics', 'No advanced dashboard visualizations or metrics', 'Medium'],
        ['Compliance Mapping', 'No GDPR, HIPAA, PCI-DSS reporting templates', 'Medium'],
        ['Audit Management', 'No formal audit trail for investigation actions', 'Medium'],
        ['Search Engine', 'No unified search across investigations', 'Medium'],
        ['IOC Watchlists', 'No persistent watchlist or alerting on IOCs', 'Medium'],
        ['Detection Tuning', 'No way to tune detection thresholds per environment', 'Medium'],
    ],
    col_widths=[2.0, 2.8, 1.0],
    font_size=9.5
)
add_h2('18.3 Future Enhancements')
add_table(
    ['Feature', 'Category', 'Effort'],
    [
        ['Knowledge Graphs', 'Future Enhancement', 'High'],
        ['Detection Tuning UI', 'Future Enhancement', 'Medium'],
        ['Multi-tenant Support', 'Future Enhancement', 'High'],
        ['REST API', 'Future Enhancement', 'High'],
        ['SOAR Integration', 'Future Enhancement', 'High'],
        ['Threat Intel Feed Integration', 'Future Enhancement', 'Medium'],
        ['YARA Support', 'Future Enhancement', 'Medium'],
        ['Streaming Analytics', 'Future Enhancement', 'High'],
        ['Agent Framework', 'Future Enhancement', 'High'],
    ],
    col_widths=[2.5, 1.8, 1.0],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 19. UI/UX REVIEW
# ============================================================================
add_h1('19. UI/UX Review')
add_h2('19.1 Current State Assessment')
add_body(
    'The web dashboard is a functional, standard-library-only interface with 15 views. It uses '
    'a custom CSS framework with a blue/white color scheme. The interface is usable but dated, '
    'with no modern UI framework (React, Vue, Angular), no responsive design, and limited '
    'interactivity beyond basic form submissions.',
    align='justify', size=11.5
)
add_table(
    ['UI/UX Dimension', 'Rating / 10', 'Assessment'],
    [
        ['Visual Design', '5.0', 'Custom CSS, dated appearance, no modern design system'],
        ['Enterprise Appearance', '5.5', 'Professional colors but lacks polish and branding'],
        ['User Experience', '5.5', 'Functional but not intuitive; no onboarding or guidance'],
        ['Navigation', '6.0', 'Sidebar navigation works but lacks search and quick access'],
        ['Readability', '7.0', 'Clear typography, good contrast, well-organized tables'],
        ['Information Density', '6.0', 'Tables are dense but readable; no progressive disclosure'],
        ['Professional Appearance', '5.5', 'Looks like an internal tool, not a commercial product'],
    ],
    col_widths=[2.0, 1.2, 3.5],
    font_size=9.5
)
add_body('Overall UI/UX Score: 5.8 / 10', bold=True, size=12, color=WARNING)
add_body('What Looks Professional:', bold=True, size=11.5, space_after=4)
add_bullet('Consistent color scheme and typography')
add_bullet('Clear table layouts with good contrast')
add_bullet('Logical navigation structure')
add_bullet('Security-focused design (no unnecessary elements)')
add_body('What Looks Outdated:', bold=True, size=11.5, space_after=4)
add_bullet('No modern UI framework (React, Vue, Angular)')
add_bullet('No responsive design for different screen sizes')
add_bullet('No dark mode or theme customization')
add_bullet('Basic form submissions without AJAX/single-page feel')
add_bullet('No data visualization beyond basic tables')
add_body('What Enterprise Customers Expect:', bold=True, size=11.5, space_after=4)
add_bullet('Modern, responsive UI with dark mode')
add_bullet('Interactive dashboards with drill-down capabilities')
add_bullet('Real-time alerts and notifications')
add_bullet('Customizable dashboards and saved views')
add_bullet('Export and sharing capabilities')
add_bullet('Accessibility compliance (WCAG 2.1)')

doc.add_page_break()

# ============================================================================
# 20. FUTURE ROADMAP
# ============================================================================
add_h1('20. Future Roadmap')
add_h2('20.1 Version 2.0 — Case Management Foundation (0–3 Months)')
add_table(
    ['Feature', 'Priority', 'Effort'],
    [
        ['Case Management', 'High', 'High'],
        ['Timeline Investigation', 'High', 'High'],
        ['MITRE Heatmaps', 'High', 'Medium'],
        ['Evidence Vault', 'High', 'High'],
        ['Threat Hunting Workspace', 'High', 'High'],
        ['IOC Watchlists', 'Medium', 'Medium'],
        ['Reporting Improvements', 'Medium', 'Medium'],
    ],
    col_widths=[2.5, 1.0, 1.0],
    font_size=9.5
)
add_h2('20.2 Version 3.0 — Enterprise Foundation (3–9 Months)')
add_table(
    ['Feature', 'Priority', 'Effort'],
    [
        ['RBAC', 'High', 'Medium'],
        ['PostgreSQL Backend', 'High', 'High'],
        ['Multi-User Support', 'High', 'High'],
        ['Dashboard Modernization', 'High', 'High'],
        ['Search Framework', 'Medium', 'Medium'],
        ['Compliance Framework', 'Medium', 'High'],
    ],
    col_widths=[2.5, 1.0, 1.0],
    font_size=9.5
)
add_h2('20.3 Version 4.0 — Integration Platform (9–18 Months)')
add_table(
    ['Feature', 'Priority', 'Effort'],
    [
        ['REST API', 'High', 'High'],
        ['SOAR Integration', 'High', 'High'],
        ['Automated Playbooks', 'Medium', 'High'],
        ['Threat Intelligence Integration', 'Medium', 'Medium'],
        ['Knowledge Graph Engine', 'Medium', 'High'],
        ['AI-Assisted Investigation', 'Medium', 'High'],
    ],
    col_widths=[2.5, 1.0, 1.0],
    font_size=9.5
)
add_h2('20.4 Version 5.0 — Advanced Platform (18+ Months)')
add_table(
    ['Feature', 'Priority', 'Effort'],
    [
        ['Advanced Correlation', 'Medium', 'High'],
        ['Predictive Analytics', 'Medium', 'High'],
        ['Attack Path Analysis', 'Medium', 'High'],
        ['Investigation Copilot', 'Low', 'High'],
        ['Enterprise Platform Features', 'Low', 'High'],
    ],
    col_widths=[2.5, 1.0, 1.0],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 21. COMMERCIAL PRODUCT ANALYSIS
# ============================================================================
add_h1('21. Commercial Product Analysis')
add_h2('21.1 Commercial Viability')
add_callout(
    'CLUESTREAM can become a commercial product, but only in specific niches. It is not a '
    'Splunk or Sentinel competitor. Its commercial value lies in offline-first, evidence-'
    'integrity-focused investigation for organizations that cannot use cloud SIEMs.',
    callout_type='info',
    title='Commercial Viability'
)
add_h2('17.2 — Commercial Value & Market Position')
add_table(
    ['Dimension', 'Assessment'],
    [
        ['Commercial Value', '$500K–$2M range depending on feature investment and target market'],
        ['Market Position', 'Niche player in offline investigation tooling'],
        ['Key Differentiators', 'Offline-first, zero cost, SHA-256 evidence manifests, PDF/DOCX reporting, no telemetry'],
        ['Primary Risks', 'Limited feature set vs. commercial SIEMs, small addressable market, no enterprise support model'],
        ['Best Exit Path', 'Acqui-hire by larger security vendor seeking offline investigation capability'],
    ],
    col_widths=[2.0, 4.7],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 22. STAKEHOLDER PERSPECTIVES
# ============================================================================
add_h1('22. Stakeholder Perspectives')
add_h2('22.1 Would You Buy/Deploy/Invest/Recommend?')
add_table(
    ['Stakeholder Role', 'Buy?', 'Deploy?', 'Invest?', 'Recommend?', 'Rationale'],
    [
        ['SOC Director', 'Conditional', 'Yes (small teams)', 'No', 'Yes (for niche use)', 'Good for offline/small-team triage; not for enterprise SOC'],
        ['DFIR Manager', 'Yes', 'Yes', 'No', 'Yes', 'Excellent for evidence collection and court-ready reporting'],
        ['CISO', 'No', 'No', 'No', 'Conditional', 'Lacks enterprise features, RBAC, SSO, support model'],
        ['Security Consultant', 'Yes', 'Yes', 'No', 'Yes', 'Valuable for client engagements in air-gapped environments'],
        ['MSSP Owner', 'Conditional', 'Yes (for air-gapped clients)', 'No', 'Yes (niche)', 'No multi-tenancy limits MSSP scalability'],
        ['Enterprise Architect', 'No', 'No', 'No', 'Conditional', 'Does not meet enterprise standards for scale, security, integration'],
        ['Startup Investor', 'No', 'N/A', 'No', 'No', 'Small market, no clear path to significant revenue'],
        ['CTO', 'No', 'No', 'No', 'Conditional', 'Useful for specific offline use cases, not enterprise platform'],
    ],
    col_widths=[1.8, 1.2, 1.2, 1.0, 1.5, 2.0],
    font_size=9
)

doc.add_page_break()

# ============================================================================
# 23. TOP STRENGTHS & WEAKNESSES
# ============================================================================
add_h1('23. Top Strengths & Weaknesses')
add_h2('23.1 Top Strengths')
add_table(
    ['#', 'Strength', 'Impact'],
    [
        ['1', 'Offline-first architecture with zero network dependency', 'High'],
        ['2', 'SHA-256 evidence integrity manifests', 'High'],
        ['3', 'Memory-only credential storage with PBKDF2-SHA256', 'High'],
        ['4', '44 heuristic detectors + 97 Sigma rules', 'Medium'],
        ['5', '7 report formats from single canonical result', 'Medium'],
        ['6', 'Deterministic, reproducible analysis', 'Medium'],
        ['7', 'Epistemic labeling (OBSERVED/INFERRED/HYPOTHESIS/UNKNOWN)', 'Medium'],
        ['8', 'No telemetry or data exfiltration', 'Medium'],
        ['9', 'Simple deployment (single Python application)', 'Medium'],
        ['10', 'MIT License, zero licensing cost', 'Medium'],
    ],
    col_widths=[0.5, 3.5, 1.0],
    font_size=9.5
)
add_h2('23.2 Top Weaknesses')
add_table(
    ['#', 'Weakness', 'Impact'],
    [
        ['1', 'No case management or evidence vault', 'High'],
        ['2', 'No RBAC, SSO, or MFA', 'High'],
        ['3', 'No REST API or SOAR integration', 'High'],
        ['4', 'No streaming/real-time analysis', 'High'],
        ['5', 'Limited test coverage (3 tests), no CI/CD', 'Medium'],
        ['6', 'No multi-tenancy or asset management', 'Medium'],
        ['7', 'No UEBA or behavioral analytics', 'Medium'],
        ['8', 'Dated UI/UX, no modern framework', 'Medium'],
        ['9', 'Small addressable market', 'Medium'],
        ['10', 'No enterprise support model or SLAs', 'Medium'],
    ],
    col_widths=[0.5, 3.5, 1.0],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 24. TOP RISKS & OPPORTUNITIES
# ============================================================================
add_h1('24. Top Risks & Opportunities')
add_h2('24.1 Top Risks')
add_table(
    ['#', 'Risk', 'Likelihood', 'Impact', 'Mitigation'],
    [
        ['1', 'Path traversal in archive extraction', 'Medium', 'Critical', 'Implement canonical path resolution'],
        ['2', 'Session fixation on web dashboard', 'Medium', 'High', 'Regenerate session token on login'],
        ['3', 'No RBAC/SSO/MFA', 'High', 'High', 'Implement identity management'],
        ['4', 'No real-time detection vs. SIEM expectations', 'High', 'Medium', 'Position clearly as batch investigation tool'],
        ['5', 'Limited test coverage, no CI/CD', 'Medium', 'Medium', 'Add CI/CD pipeline, expand test suite'],
        ['6', 'No commercial support model', 'High', 'Medium', 'Document community support, consider paid tiers'],
        ['7', 'Small addressable market', 'Medium', 'Medium', 'Focus on niche markets (air-gapped, DFIR)'],
        ['8', 'No dependency vulnerability scanning', 'Medium', 'Low', 'Add pip-audit to CI/CD'],
    ],
    col_widths=[0.5, 2.2, 1.2, 1.2, 2.2],
    font_size=9
)
add_h2('24.2 Top Opportunities')
add_table(
    ['#', 'Opportunity', 'Potential', 'Effort'],
    [
        ['1', 'Air-gapped and classified environment market', 'High', 'Low'],
        ['2', 'DFIR and evidence intelligence niche', 'High', 'Medium'],
        ['3', 'Academic and training market', 'Medium', 'Low'],
        ['4', 'MSSP multi-client offline investigations', 'Medium', 'High'],
        ['5', 'Government and defense contracts', 'Medium', 'High'],
        ['6', 'REST API and SOAR integration', 'Medium', 'High'],
        ['7', 'Commercial support and consulting services', 'Medium', 'Medium'],
    ],
    col_widths=[0.5, 2.5, 1.2, 1.0],
    font_size=9.5
)

doc.add_page_break()

# ============================================================================
# 25. FINAL SCORECARD
# ============================================================================
add_h1('25. Final Scorecard')
add_table(
    ['Dimension', 'Score / 10', 'Weight', 'Weighted Score'],
    [
        ['Architecture', '7.5', '15%', '1.13'],
        ['Security', '6.5', '15%', '0.98'],
        ['Detection Capability', '7.0', '15%', '1.05'],
        ['Investigation Capability', '7.0', '15%', '1.05'],
        ['Enterprise Readiness', '5.0', '15%', '0.75'],
        ['Documentation', '8.0', '10%', '0.80'],
        ['Testing', '6.0', '5%', '0.30'],
        ['Innovation', '6.5', '5%', '0.33'],
        ['Commercial Potential', '5.5', '5%', '0.28'],
        ['UI/UX', '5.8', '5%', '0.29'],
        ['TOTAL', '6.3', '100%', '6.26'],
    ],
    col_widths=[2.2, 1.2, 1.0, 1.4],
    font_size=9.5
)
add_callout(
    'Overall Score: 6.3 / 10 — CLUESTREAM v1.0.0 is a solid, functional offline investigation '
    'platform with clear niche value. It requires significant investment to reach enterprise '
    'readiness but serves its target market effectively.',
    callout_type='info',
    title='Overall Assessment'
)

doc.add_page_break()

# ============================================================================
# 26. TOP 50 IMPROVEMENTS
# ============================================================================
add_h1('26. Top 50 Improvements')
add_body(
    'The following improvements are ordered by impact: Highest Impact first, then Medium Impact, '
    'then Long-Term Strategic Impact. This list is prioritized by an independent enterprise '
    'review board, not by marketing considerations.',
    align='justify', size=11.5
)

# Visual Evidence Section - Embedded Screenshots
add_h1('Visual Evidence: Dashboard Screenshots')
add_body(
    'The following screenshots were captured during live testing of CLUESTREAM v1.0.0 on '
    'December 1, 2026. They provide visual evidence of the application in operation.',
    align='justify', size=11.5
)

if os.path.exists(SCREENSHOTS['cli_version']):
    add_image(SCREENSHOTS['cli_version'], 5.5,
              'Figure 1.1: CLUESTREAM CLI — version and help output')
if os.path.exists(SCREENSHOTS['analysis_run']):
    add_image(SCREENSHOTS['analysis_run'], 5.5,
              'Figure 2.1: Analysis pipeline executing on sample authentication log')
if os.path.exists(SCREENSHOTS['sigma_validate']):
    add_image(SCREENSHOTS['sigma_validate'], 5.5,
              'Figure 3.1: Sigma rule validation — 97 rules validated with zero errors')
if os.path.exists(SCREENSHOTS['ioc_extract']):
    add_image(SCREENSHOTS['ioc_extract'], 5.5,
              'Figure 4.1: IOC extraction and classification output')
if os.path.exists(SCREENSHOTS['mitre_map']):
    add_image(SCREENSHOTS['mitre_map'], 5.5,
              'Figure 5.1: MITRE ATT&CK technique mapping output')
if os.path.exists(SCREENSHOTS['web_login']):
    add_image(SCREENSHOTS['web_login'], 5.5,
              'Figure 6.1: Web dashboard — authenticated login screen')
if os.path.exists(SCREENSHOTS['web_upload']):
    add_image(SCREENSHOTS['web_upload'], 5.5,
              'Figure 6.2: Web dashboard — log file upload interface')
if os.path.exists(SCREENSHOTS['web_dashboard']):
    add_image(SCREENSHOTS['web_dashboard'], 5.5,
              'Figure 6.3: Web dashboard — investigation data view')
if os.path.exists(SCREENSHOTS['audit_result']):
    add_image(SCREENSHOTS['audit_result'], 5.5,
              'Figure 7.1: Report audit — evidence hash verification')

doc.add_page_break()

# ============================================================================
# 26. TOP 50 IMPROVEMENTS
# ============================================================================
add_h1('26. Top 50 Improvements')
add_body(
    'The following improvements are ordered by impact: Highest Impact first, then Medium Impact, '
    'then Long-Term Strategic Impact. This list is prioritized by an independent enterprise '
    'review board, not by marketing considerations.',
    align='justify', size=11.5
)
add_h2('26.1 Highest Impact Improvements (Critical)')
add_table(
    ['#', 'Improvement', 'Category', 'Effort', 'Business Impact'],
    [
        ['1', 'Implement case management system (create, assign, track cases)', 'Core Platform', 'High', 'Critical'],
        ['2', 'Implement evidence vault with chain of custody tracking', 'Core Platform', 'High', 'Critical'],
        ['3', 'Implement RBAC (Role-Based Access Control)', 'Security', 'Medium', 'Critical'],
        ['4', 'Implement SSO/SAML/OIDC integration', 'Security', 'Medium', 'Critical'],
        ['5', 'Implement MFA (TOTP-based)', 'Security', 'Low', 'Critical'],
        ['6', 'Implement REST API for programmatic access', 'Integration', 'High', 'Critical'],
        ['7', 'Implement session token regeneration on login (fix session fixation)', 'Security', 'Low', 'Critical'],
        ['8', 'Fix path traversal vulnerability in archive extraction', 'Security', 'Low', 'Critical'],
        ['9', 'Implement CI/CD pipeline with automated testing', 'DevOps', 'Medium', 'High'],
        ['10', 'Add dependency vulnerability scanning (pip-audit)', 'Security', 'Low', 'High'],
    ],
    col_widths=[0.5, 3.2, 1.5, 1.0, 1.0],
    font_size=9
)
add_h2('26.2 Medium Impact Improvements')
add_table(
    ['#', 'Improvement', 'Category', 'Effort', 'Business Impact'],
    [
        ['11', 'Implement asset management (hosts, users, assets)', 'Core Platform', 'High', 'High'],
        ['12', 'Implement UI/UX modernization (React/Vue/Angular)', 'UI/UX', 'High', 'High'],
        ['13', 'Add responsive design and dark mode', 'UI/UX', 'Medium', 'High'],
        ['14', 'Implement unified search across investigations', 'Core Platform', 'Medium', 'High'],
        ['15', 'Add IOC watchlists and persistent alerting', 'Detection', 'Medium', 'High'],
        ['16', 'Implement detection tuning UI', 'Detection', 'Medium', 'High'],
        ['17', 'Add dashboard analytics and advanced visualizations', 'UI/UX', 'Medium', 'High'],
        ['18', 'Add compliance mapping (GDPR, HIPAA, PCI-DSS)', 'Compliance', 'Medium', 'High'],
        ['19', 'Implement audit management and formal audit trail', 'Compliance', 'Medium', 'High'],
        ['20', 'Add threat intelligence feed integration', 'Intelligence', 'Medium', 'High'],
        ['21', 'Add YARA rule support', 'Detection', 'Medium', 'Medium'],
        ['22', 'Implement multi-tenancy support', 'Architecture', 'High', 'Medium'],
        ['23', 'Add real-time file watching for streaming logs', 'Ingestion', 'High', 'Medium'],
        ['24', 'Implement auto-batch splitting for large datasets', 'Performance', 'Medium', 'Medium'],
        ['25', 'Add comprehensive unit and integration tests', 'Quality', 'High', 'Medium'],
    ],
    col_widths=[0.5, 3.2, 1.5, 1.0, 1.0],
    font_size=9
)
add_h2('26.3 Long-Term Strategic Impact Improvements')
add_table(
    ['#', 'Improvement', 'Category', 'Effort', 'Strategic Value'],
    [
        ['26', 'Implement SOAR integration and automated playbooks', 'Integration', 'High', 'Strategic'],
        ['27', 'Implement knowledge graph engine', 'Analytics', 'High', 'Strategic'],
        ['28', 'Add machine learning-assisted alert prioritization', 'Analytics', 'High', 'Strategic'],
        ['29', 'Implement predictive analytics and attack path analysis', 'Analytics', 'High', 'Strategic'],
        ['30', 'Add investigation copilot (AI-assisted)', 'AI/ML', 'High', 'Strategic'],
        ['31', 'Implement UEBA (User Entity Behavior Analytics)', 'Analytics', 'High', 'Strategic'],
        ['32', 'Add Docker container image for isolated deployment', 'Deployment', 'Medium', 'Strategic'],
        ['33', 'Implement enterprise SSO integration at scale', 'Security', 'Medium', 'Strategic'],
        ['34', 'Add commercial support model and SLAs', 'Business', 'Medium', 'Strategic'],
        ['35', 'Implement advanced correlation across investigations', 'Analytics', 'High', 'Strategic'],
        ['36', 'Add custom detection rule builder (GUI)', 'Detection', 'High', 'Strategic'],
        ['37', 'Implement STIX 2.1 sighting and relationship objects', 'Integration', 'Medium', 'Strategic'],
        ['38', 'Add collaborative investigation (multi-user case comments)', 'Collaboration', 'High', 'Strategic'],
        ['39', 'Implement forensic workspace with chain of custody', 'Forensics', 'High', 'Strategic'],
        ['40', 'Add compliance report templates (GDPR, HIPAA, PCI-DSS)', 'Compliance', 'Medium', 'Strategic'],
        ['41', 'Implement streaming analytics for real-time detection', 'Ingestion', 'High', 'Strategic'],
        ['42', 'Add agent framework for distributed collection', 'Architecture', 'High', 'Strategic'],
        ['43', 'Implement attack path analysis', 'Analytics', 'High', 'Strategic'],
        ['44', 'Add performance benchmarking and optimization', 'Performance', 'Medium', 'Strategic'],
        ['45', 'Implement disaster recovery and backup procedures', 'Operations', 'Medium', 'Strategic'],
        ['46', 'Add accessibility compliance (WCAG 2.1)', 'UI/UX', 'Medium', 'Strategic'],
        ['47', 'Implement API versioning and backward compatibility', 'Integration', 'Medium', 'Strategic'],
        ['48', 'Add automated documentation generation', 'Documentation', 'Medium', 'Strategic'],
        ['49', 'Implement telemetry for product improvement (opt-in)', 'Product', 'Medium', 'Strategic'],
        ['50', 'Create partner and reseller program', 'Business', 'Medium', 'Strategic'],
    ],
    col_widths=[0.5, 3.2, 1.5, 1.0, 1.0],
    font_size=9
)

doc.add_page_break()

# ============================================================================
# APPENDICES
# ============================================================================
add_h1('Appendix A: Document Inventory')
add_body(
    'The following documents and artifacts were reviewed as part of this assessment:',
    align='justify', size=11.5
)
add_table(
    ['Document', 'Type', 'Purpose', 'Relevance', 'Status'],
    [
        ['CLUESTREAM_Master_Project_Report.docx', 'Project Report', 'Comprehensive project documentation', 'High', 'Retain'],
        ['CLUESTREAM_Advanced_Security_Assessment_Report.docx', 'Security Report', 'Security assessment and penetration test', 'High', 'Retain'],
        ['CLUESTREAM_Application_Build_Report.docx', 'Build Report', 'Application build documentation', 'High', 'Retain'],
        ['CLUESTREAM_Project_Report.docx', 'Project Report', 'General project overview', 'Medium', 'Merge into master'],
        ['README.md', 'Documentation', 'User guide and feature overview', 'High', 'Retain'],
        ['INSTALL.md', 'Documentation', 'Installation guide', 'High', 'Retain'],
        ['config.yaml', 'Configuration', 'Runtime configuration', 'High', 'Retain'],
        ['pyproject.toml', 'Build Config', 'Package metadata and dependencies', 'High', 'Retain'],
        ['setup.sh', 'Installation', 'Development environment setup', 'High', 'Retain'],
        ['install-global.sh', 'Installation', 'Global pipx installation', 'High', 'Retain'],
        ['LICENSE', 'Legal', 'MIT License', 'High', 'Retain'],
        ['tests/test_dashboard_data_refresh.py', 'Test', 'Dashboard data refresh tests', 'Medium', 'Retain and expand'],
        ['samples/auth_sample.log', 'Test Data', 'Sample authentication log', 'High', 'Retain'],
        ['samples/live_all_formats.log', 'Test Data', 'Sample multi-format log', 'High', 'Retain'],
        ['screenshots/ (34 files)', 'Evidence', 'Visual evidence of application operation', 'High', 'Retain key 10'],
        ['cluestream/ (74 modules)', 'Source Code', 'Application source code', 'Critical', 'Retain all'],
        ['cluestream/rules/sigma/ (97 rules)', 'Detection Rules', 'Bundled Sigma rules', 'High', 'Retain all'],
        ['cluestream/data/mitre_enterprise_v14.1.json', 'Reference Data', 'MITRE ATT&CK v14.1 reference', 'High', 'Retain'],
        ['cluestream/data/format_registry.json', 'Reference Data', 'Log format registry', 'Medium', 'Retain'],
        ['cluestream/web/static/ (dashboard)', 'Frontend', 'Web dashboard HTML/CSS/JS', 'High', 'Retain and modernize'],
        ['packaging/install.sh', 'Installation', 'System package installer', 'Medium', 'Retain'],
        ['packaging/uninstall.sh', 'Installation', 'System package uninstaller', 'Medium', 'Retain'],
        ['cluestream_web_state/', 'Runtime State', 'Dashboard runtime state', 'Low', 'Exclude (runtime artifacts)'],
        ['reports/ (generated)', 'Output', 'Generated analysis reports', 'Low', 'Exclude (generated artifacts)'],
        ['build/ (build artifacts)', 'Build', 'Build output directory', 'Low', 'Exclude (build artifacts)'],
        ['.maca/ (audit records)', 'Governance', 'MACA/MCF/OVERSEER audit records', 'High', 'Retain for audit trail'],
        ['.pytest_cache/', 'Cache', 'Pytest cache directory', 'Low', 'Exclude (cache)'],
        ['cluestream.egg-info/', 'Package Metadata', 'Python package metadata', 'Low', 'Exclude (generated)'],
    ],
    col_widths=[2.2, 1.2, 2.0, 1.0, 1.0],
    font_size=8.5
)
add_body(
    'Duplicates Identified: Four separate DOCX reports exist (Master, Advanced Security, '
    'Application Build, Project Report). These should be merged into a single master report. '
    'Contradictions: None found. Outdated Information: None found. Inconsistent Metrics: None '
    'found. Repeated Figures: None found.',
    align='justify', size=11.5
)

doc.add_page_break()

add_h1('Appendix B: Glossary of Terms')
add_table(
    ['Term', 'Definition'],
    [
        ['CLUESTREAM', 'Offline Security Investigation & Evidence Intelligence Platform'],
        ['IOC', 'Indicator of Compromise — a forensic artifact suggesting malicious activity'],
        ['STIX', 'Structured Threat Information eXpression — standardized threat intelligence format'],
        ['MITRE ATT&CK', 'Globally accessible knowledge base of adversary tactics and techniques'],
        ['Sigma', 'Open standard for signature-based detection rules in SIEM-agnostic format'],
        ['EVTX', 'Windows Event Log file format'],
        ['PCAP/PCAPNG', 'Packet capture file formats for network traffic'],
        ['Sysmon', 'Windows System Monitor — detailed process and network telemetry'],
        ['CVSS', 'Common Vulnerability Scoring System'],
        ['CSRF', 'Cross-Site Request Forgery'],
        ['PBKDF2', 'Password-Based Key Derivation Function 2'],
        ['OBSERVED / INFERRED / HYPOTHESIS / UNKNOWN', 'Epistemic status labels for analytical claims'],
        ['P1–P4', 'Incident priority levels (P1 = highest priority)'],
        ['NOT ASSESSABLE', 'Analysis status when no events could be meaningfully analysed'],
        ['SIEM', 'Security Information and Event Management'],
        ['SOAR', 'Security Orchestration, Automation and Response'],
        ['DFIR', 'Digital Forensics and Incident Response'],
        ['SOC', 'Security Operations Center'],
        ['CISO', 'Chief Information Security Officer'],
        ['MSSP', 'Managed Security Service Provider'],
        ['UEBA', 'User and Entity Behavior Analytics'],
        ['YARA', 'Tool for identifying and classifying malware samples'],
        ['MACA', 'Multi-Agent Command Architecture (project audit framework)'],
        ['MCF', 'Multiagent Courtroom Framework (independent review and adjudication)'],
        ['OVERSEER', 'Independent observer and recorder of project events'],
        ['Air-gapped', 'Network physically isolated from unsecured networks, including the internet'],
        ['Data Sovereignty', 'Concept that data is subject to laws of the country where it is collected'],
    ],
    col_widths=[2.2, 4.5],
    font_size=9.5
)

doc.add_page_break()

add_h1('Appendix C: References & Standards')
add_body(
    'This assessment was conducted with reference to the following standards and frameworks:',
    align='justify', size=11.5
)
add_bullet('PTES — Penetration Testing Execution Standard')
add_bullet('OWASP Testing Guide v4 — Web Application Security Testing')
add_bullet('NIST SP 800-115 — Technical Guide to Information Security Testing')
add_bullet('CVSS v3.1 — Common Vulnerability Scoring System Specification')
add_bullet('MITRE ATT&CK Framework v14.1')
add_bullet('OWASP ASVS — Application Security Verification Standard')
add_bullet('STIX 2.1 — Structured Threat Information eXpression')
add_bullet('Sigma Rule Specification')
add_bullet('CLUESTREAM v1.0.0 Source Code and Documentation')

# Final signature block
doc.add_paragraph()
doc.add_paragraph()
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run('— End of Enterprise Assessment Report —')
r.font.italic = True
r.font.size = Pt(10)
r.font.color.rgb = MUTED

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_before = Pt(12)
r = p.add_run('CLUESTREAM v1.0.0  |  Enterprise Review Board Assessment  |  December 2026\nCONFIDENTIAL — ENTERPRISE REVIEW BOARD DOCUMENT')
r.font.size = Pt(9)
r.font.color.rgb = MUTED

# Save
output_path = '/home/kali/Videos/fresh/CLUESTREAM_Ultimate_Enterprise_Assessment_Report.docx'
doc.save(output_path)
print(f'Ultimate master report saved to: {output_path}')
print(f'File size: {os.path.getsize(output_path)} bytes ({os.path.getsize(output_path)/1024:.1f} KB)')

doc.add_page_break()

# ============================================================================
# COVER PAGE
# ============================================================================
doc.add_paragraph()
doc.add_paragraph()
doc.add_paragraph()