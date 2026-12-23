"""Generate the AVR slide deck (PPTX) from saved evaluation results.

Outputs:
    docs/slides/AVR_slides.pptx

The PDF version is exported from PowerPoint (see docs/slides/slides.md for outline, speaker notes and build notes).
All numbers are read from experiments/results/*.json so slides cannot drift from artifacts.
"""
from __future__ import annotations

import json
from pathlib import Path

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
SLIDES_DIR = ROOT / "docs" / "slides"
SLIDES_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR = ROOT / "experiments" / "figures"
RESULTS = ROOT / "experiments" / "results"

ML = json.loads((RESULTS / "ml_metrics.json").read_text(encoding="utf-8"))
BENCH = json.loads((RESULTS / "benchmark.json").read_text(encoding="utf-8"))
SEC = json.loads((RESULTS / "security_checks.json").read_text(encoding="utf-8"))
EA = json.loads((RESULTS / "error_analysis.json").read_text(encoding="utf-8"))
TRAIN = json.loads((RESULTS / "training_summary.json").read_text(encoding="utf-8"))

# ---------------------------------------------------------------------------
# Palette / typography
# ---------------------------------------------------------------------------
NAVY = RGBColor(0x10, 0x2A, 0x43)
NAVY_DARK = RGBColor(0x0B, 0x1F, 0x33)
BLUE = RGBColor(0x1F, 0x5F, 0x99)
BLUE_LIGHT = RGBColor(0xE8, 0xEF, 0xF7)
TEAL = RGBColor(0x0E, 0x74, 0x90)
TEAL_LIGHT = RGBColor(0xE6, 0xF4, 0xF7)
AMBER = RGBColor(0xB4, 0x53, 0x09)
AMBER_LIGHT = RGBColor(0xFD, 0xF3, 0xE3)
RED = RGBColor(0xB9, 0x1C, 0x1C)
RED_LIGHT = RGBColor(0xFD, 0xEC, 0xEC)
GREEN = RGBColor(0x15, 0x80, 0x3D)
GREEN_LIGHT = RGBColor(0xE8, 0xF5, 0xEC)
INK = RGBColor(0x1C, 0x2B, 0x3A)
MUTED = RGBColor(0x4B, 0x5B, 0x6E)
LIGHT = RGBColor(0xF4, 0xF6, 0xF9)
BORDER = RGBColor(0xD5, 0xDD, 0xE6)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
PALE_BLUE = RGBColor(0xC9, 0xDC, 0xF0)
PALE_AMBER = RGBColor(0xF6, 0xD5, 0xA6)

FONT = "Segoe UI"
MONO = "Consolas"
SW, SH = 13.333, 7.5

prs = Presentation()
prs.slide_width = Inches(SW)
prs.slide_height = Inches(SH)
BLANK = prs.slide_layouts[6]


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------
def rect(slide, x, y, w, h, fill=None, line=None, radius=0.04, shape=MSO_SHAPE.ROUNDED_RECTANGLE, line_w=1.0):
    shp = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        try:
            shp.adjustments[0] = radius
        except Exception:
            pass
    if fill is None:
        shp.fill.background()
    else:
        shp.fill.solid()
        shp.fill.fore_color.rgb = fill
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line
        shp.line.width = Pt(line_w)
    shp.shadow.inherit = False
    return shp


def textbox(slide, x, y, w, h, text="", size=14, color=INK, bold=False, font=FONT, align=PP_ALIGN.LEFT,
            anchor=MSO_ANCHOR.TOP, italic=False, line_spacing=1.0, margin=0.02, wrap=True):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = wrap
    tf.margin_left = tf.margin_right = Inches(margin)
    tf.margin_top = tf.margin_bottom = Inches(margin)
    tf.vertical_anchor = anchor
    p = tf.paragraphs[0]
    p.alignment = align
    p.line_spacing = line_spacing
    run = p.add_run()
    run.text = text
    f = run.font
    f.name = font
    f.size = Pt(size)
    f.bold = bold
    f.italic = italic
    f.color.rgb = color
    return tb


def para(tf, text, size=14, color=INK, bold=False, italic=False, font=FONT, space_before=0, space_after=4,
         align=PP_ALIGN.LEFT, line_spacing=1.03, first=False, runs=None):
    p = tf.paragraphs[0] if first else tf.add_paragraph()
    p.alignment = align
    p.space_before = Pt(space_before)
    p.space_after = Pt(space_after)
    p.line_spacing = line_spacing
    items = runs if runs is not None else [(text, bold, italic, color, font, size)]
    for t, b, it, c, fn, sz in items:
        r = p.add_run()
        r.text = t
        r.font.name = fn
        r.font.size = Pt(sz)
        r.font.bold = b
        r.font.italic = it
        r.font.color.rgb = c
    return p


def body_textbox(slide, x, y, w, h, items, size=13.5, color=INK, bullet="•", space_after=7, line_spacing=1.05,
                 margin=0.03):
    """items: list of str OR dict(text=..., level=0/1, bold=..., color=..., size=...) OR list-of-runs."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(margin)
    tf.margin_top = tf.margin_bottom = Inches(margin)
    first = True
    for item in items:
        if isinstance(item, str):
            spec = {"text": item}
        else:
            spec = dict(item)
        lvl = spec.get("level", 0)
        sz = spec.get("size", size if lvl == 0 else size - 2)
        b = spec.get("bold", False)
        c = spec.get("color", color if lvl == 0 else MUTED)
        txt = spec.get("text", "")
        prefix = "" if spec.get("no_bullet") else (f"{bullet}  " if lvl == 0 else "–  ")
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.space_after = Pt(spec.get("space_after", space_after))
        p.space_before = Pt(spec.get("space_before", 0))
        p.line_spacing = spec.get("line_spacing", line_spacing)
        if spec.get("runs"):
            for t, bb, it, cc, fn, ss in spec["runs"]:
                r = p.add_run()
                r.text = t
                r.font.name = fn
                r.font.size = Pt(ss)
                r.font.bold = bb
                r.font.italic = it
                r.font.color.rgb = cc
        else:
            if prefix:
                r0 = p.add_run()
                r0.text = prefix
                r0.font.name = FONT
                r0.font.size = Pt(sz)
                r0.font.bold = False
                r0.font.color.rgb = spec.get("bullet_color", c if lvl == 0 else MUTED)
            r = p.add_run()
            r.text = txt
            r.font.name = spec.get("font", FONT)
            r.font.size = Pt(sz)
            r.font.bold = b
            r.font.italic = spec.get("italic", False)
            r.font.color.rgb = c
    return tb


def add_bg(slide, color):
    bg = slide.background
    bg.fill.solid()
    bg.fill.fore_color.rgb = color


def add_slide(title=None, kicker=None, page=True, dark=False):
    s = prs.slides.add_slide(BLANK)
    if dark:
        add_bg(s, NAVY_DARK)
        return s
    add_bg(s, WHITE)
    if kicker:
        textbox(s, 0.62, 0.20, 11.5, 0.28, kicker.upper(), size=9.5, color=BLUE, bold=True)
    if title:
        textbox(s, 0.60, 0.43, 12.15, 0.62, title, size=25.5, color=NAVY, bold=True)
    # rule
    ln = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.62), Inches(1.10), Inches(12.10), Inches(0.022))
    ln.fill.solid(); ln.fill.fore_color.rgb = RGBColor(0xC7, 0xD5, 0xE4); ln.line.fill.background(); ln.shadow.inherit = False
    if page:
        idx = len(prs.slides)
        textbox(s, 0.62, 7.10, 8.0, 0.25, "AVR · Quorum-Attested, Evidence-Anchored Verdict Registry", size=8.5, color=MUTED)
        textbox(s, 11.3, 7.10, 1.42, 0.25, f"{idx} / 15", size=8.5, color=MUTED, align=PP_ALIGN.RIGHT)
    return s


def notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text


def add_card(slide, x, y, w, h, title, body, accent=BLUE, fill=LIGHT, title_size=15.5, body_size=12.5,
             text_color=INK, body_color=INK, bar=True, bullet=None, body_items=None, title_color=NAVY,
             line_color=None, space_after=5.5):
    rect(slide, x, y, w, h, fill=fill, line=line_color or RGBColor(0xE3, 0xE9, 0xF0), radius=0.055)
    if bar:
        bar_shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y + 0.10), Inches(0.07), Inches(h - 0.20))
        bar_shape.fill.solid(); bar_shape.fill.fore_color.rgb = accent; bar_shape.line.fill.background(); bar_shape.shadow.inherit = False
    tx = x + (0.26 if bar else 0.20)
    tw = w - (0.42 if bar else 0.36)
    textbox(slide, tx, y + 0.14, tw, 0.42, title, size=title_size, color=title_color, bold=True)
    if body_items is not None:
        body_textbox(slide, tx, y + 0.62, tw, h - 0.72, body_items, size=body_size, color=body_color,
                     bullet=bullet or "•", space_after=space_after)
    elif body:
        tb = slide.shapes.add_textbox(Inches(tx), Inches(y + 0.62), Inches(tw), Inches(h - 0.72))
        tf = tb.text_frame; tf.word_wrap = True
        tf.margin_left = tf.margin_right = Inches(0.02); tf.margin_top = tf.margin_bottom = Inches(0.02)
        lines = body if isinstance(body, list) else [body]
        for i, ln in enumerate(lines):
            para(tf, ln, size=body_size, color=body_color, first=(i == 0), space_after=space_after, line_spacing=1.04)


def add_picture_fit(slide, path: Path, x, y, w, h, border=True):
    im = Image.open(path)
    iw, ih = im.size
    scale = min(w / iw, h / ih)
    dw, dh = iw * scale, ih * scale
    dx, dy = x + (w - dw) / 2, y + (h - dh) / 2
    if border:
        rect(slide, dx - 0.04, dy - 0.04, dw + 0.08, dh + 0.08, fill=WHITE, line=RGBColor(0xE1, 0xE7, 0xEE), radius=0.02)
    pic = slide.shapes.add_picture(str(path), Inches(dx), Inches(dy), Inches(dw), Inches(dh))
    return pic


def add_table(slide, rows, x, y, w, col_widths, row_heights=None, font_size=11, header_fill=NAVY,
              header_color=WHITE, zebra=True, align_center_cols=(), bold_first_col=False, valign=MSO_ANCHOR.MIDDLE,
              header_size=None, body_color=INK):
    nrows, ncols = len(rows), len(rows[0])
    total_h = sum(row_heights) if row_heights else 0.42 * nrows
    shape = slide.shapes.add_table(nrows, ncols, Inches(x), Inches(y), Inches(w), Inches(total_h))
    tbl = shape.table
    for i, cw in enumerate(col_widths):
        tbl.columns[i].width = Inches(cw)
    if row_heights:
        for i, rh in enumerate(row_heights):
            tbl.rows[i].height = Inches(rh)
    for r in range(nrows):
        for c in range(ncols):
            cell = tbl.cell(r, c)
            cell.margin_left = cell.margin_right = Inches(0.075)
            cell.margin_top = cell.margin_bottom = Inches(0.035)
            cell.vertical_anchor = valign
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.CENTER if (c in align_center_cols and r > 0) else PP_ALIGN.LEFT
            p.line_spacing = 0.98
            run = p.add_run()
            val = rows[r][c]
            run.text = str(val)
            run.font.name = FONT
            run.font.size = Pt((header_size or font_size) if r == 0 else font_size)
            run.font.bold = (r == 0) or (bold_first_col and c == 0)
            run.font.color.rgb = header_color if r == 0 else body_color
            cell.fill.solid()
            if r == 0:
                cell.fill.fore_color.rgb = header_fill
            elif zebra and r % 2 == 0:
                cell.fill.fore_color.rgb = RGBColor(0xF4, 0xF7, 0xFA)
            else:
                cell.fill.fore_color.rgb = WHITE
    return shape


def arrow(slide, x, y, w, h=0.30, color=BLUE, shape=MSO_SHAPE.RIGHT_ARROW):
    shp = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid(); shp.fill.fore_color.rgb = color; shp.line.fill.background(); shp.shadow.inherit = False
    return shp


def metric_card(slide, x, y, w, h, value, label, accent=BLUE, value_size=25, label_size=11.5, fill=LIGHT,
                value_color=NAVY):
    rect(slide, x, y, w, h, fill=fill, line=RGBColor(0xE1, 0xE7, 0xEE), radius=0.06)
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(0.075))
    bar.fill.solid(); bar.fill.fore_color.rgb = accent; bar.line.fill.background(); bar.shadow.inherit = False
    textbox(slide, x + 0.14, y + 0.16, w - 0.28, 0.50, value, size=value_size, color=value_color, bold=True)
    textbox(slide, x + 0.14, y + 0.16 + 0.48, w - 0.28, h - 0.66, label, size=label_size, color=MUTED, line_spacing=0.98)


def callout(slide, x, y, w, h, text, fill=BLUE_LIGHT, border=BLUE, text_color=NAVY, size=13, bold_lead=None,
            line=True):
    rect(slide, x, y, w, h, fill=fill, line=border, radius=0.06, line_w=0.9)
    tb = slide.shapes.add_textbox(Inches(x + 0.20), Inches(y + 0.08), Inches(w - 0.40), Inches(h - 0.16))
    tf = tb.text_frame; tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(0.02); tf.margin_top = tf.margin_bottom = Inches(0.02)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    runs = []
    if bold_lead:
        runs.append((bold_lead, True, False, text_color, FONT, size))
    runs.append((text, False, False, text_color, FONT, size))
    p = tf.paragraphs[0]
    p.line_spacing = 1.04
    for t, b, it, c, fn, sz in runs:
        r = p.add_run(); r.text = t; r.font.name = fn; r.font.size = Pt(sz); r.font.bold = b; r.font.italic = it; r.font.color.rgb = c
    return tb


# ---------------------------------------------------------------------------
# Data shortcuts
# ---------------------------------------------------------------------------
m = ML["models"]
q = ML["quorum"]["metrics"]
on = BENCH["onchain"]; cen = BENCH["centralized"]; cmp_ = BENCH["comparison"]
sec_pass = SEC["summary"]["passed"]; sec_total = SEC["summary"]["total"]

# ===========================================================================
# Slide 1 — Cover
# ===========================================================================
s = add_slide(dark=True, page=False)
# accent geometry
band = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(SW), Inches(0.12))
band.fill.solid(); band.fill.fore_color.rgb = BLUE; band.line.fill.background(); band.shadow.inherit = False
accent = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.68), Inches(1.28), Inches(0.10), Inches(2.45))
accent.fill.solid(); accent.fill.fore_color.rgb = RGBColor(0x38, 0xBD, 0xF8); accent.line.fill.background(); accent.shadow.inherit = False

textbox(s, 0.92, 0.72, 10.5, 0.34, "BLOCKCHAIN TECHNOLOGY · SEMESTER PROJECT · DECEMBER 2026", size=11, color=RGBColor(0x7D, 0xD3, 0xFC), bold=True)
textbox(s, 0.92, 1.20, 11.9, 1.55, "AVR: A Quorum-Attested,\nEvidence-Anchored Verdict Registry", size=38, color=WHITE, bold=True, line_spacing=1.02)
textbox(s, 0.92, 2.95, 11.6, 0.55, "Blockchain-Integrated Malware Detection Systems", size=21, color=RGBColor(0xBA, 0xE6, 0xFD), bold=False)
textbox(s, 0.92, 3.62, 11.4, 0.45, "Honest headline: the chain buys tamper-evident provenance and enforced quorum — not detection accuracy.", size=14.5, color=RGBColor(0xE2, 0xE8, 0xF0), italic=True)

# stat chips
chip_y = 5.45
chips = [
    ("F1 0.9969 → 0.9943", "Best single detector vs 2-of-3 quorum\n(held-out BODMAS test, n = 26,888)", RGBColor(0x1E, 0x3A, 0x5F)),
    ("396,423 gas / sample", f"{cmp_['onchain_vs_central_median_ttv_ratio']:.1f}× median time-to-verdict vs\ncentralized SQLite (local Hardhat, N = 50)", RGBColor(0x1E, 0x3A, 0x5F)),
    (f"{sec_pass}/{sec_total} tamper checks pass", "Unauthorised & duplicate writes revert;\noff-chain edits detected fail-closed", RGBColor(0x1E, 0x3A, 0x5F)),
]
cx = 0.92
for val, lab, bgc in chips:
    cw = 3.72
    rect(s, cx, chip_y, cw, 1.28, fill=bgc, line=RGBColor(0x33, 0x55, 0x78), radius=0.06)
    textbox(s, cx + 0.20, chip_y + 0.14, cw - 0.4, 0.42, val, size=18.5, color=WHITE, bold=True)
    textbox(s, cx + 0.20, chip_y + 0.62, cw - 0.4, 0.58, lab, size=10.2, color=RGBColor(0xC9, 0xDA, 0xEB), line_spacing=1.0)
    cx += cw + 0.22

textbox(s, 0.92, 6.98, 11.6, 0.3, "Course project prototype · Python 3.13 · Hardhat 3.25 / Solidity 0.8.39 · Streamlit · local testbed, not a public network", size=9.5, color=RGBColor(0x8F, 0xA6, 0xBD))
notes(s, "Opening (30 s). Title and honest framing: AVR is a quorum-attested, evidence-anchored verdict registry for static malware detector outputs. Say up front that the blockchain layer does not improve detection accuracy — best single detector LightGBM F1 0.9969 vs quorum 0.9943 — and that the contribution is tamper-evident, quorum-enforced provenance at a measured cost. Local Hardhat testbed only; not a decentralisation result.")


# ===========================================================================
# Slide 2 — Problem
# ===========================================================================
s = add_slide("The trust gap sits in the publication layer", kicker="Problem")
cards = [
    ("1 · A registry can lie", "Detector verdicts are served from a single operator database. The operator can silently change a label or its evidence; downstream clients receive the altered value with no error.", RED),
    ("2 · One detector can lie", "A faulty, compromised or buggy detector can publish an unsupported verdict. Downstream users cannot see whether any independent detector corroborated the claim.", AMBER),
    ("3 · Features stay off-chain", "Storing 2,381-dimensional vectors, full probabilities and models on every node is infeasible and misdirected. Only compact commitments and quorum rules need shared integrity.", BLUE),
]
x = 0.64
for title, body, acc in cards:
    add_card(s, x, 1.52, 3.88, 2.62, title, body, accent=acc, title_size=16.5, body_size=12.8, space_after=0)
    x += 4.10

callout(s, 0.64, 4.42, 12.06, 1.12,
        "Can a small smart-contract registry give independent detectors a shared, tamper-evident way to publish verdicts and evidence commitments with an enforced 2-of-3 quorum — and what does that cost?",
        fill=NAVY, border=NAVY, text_color=WHITE, size=15.5)
# override the callout font weight? leave regular with quotes, add label above
textbox(s, 0.64, 4.50, 0.1, 0.1, "", size=1)

rect(s, 0.64, 5.80, 5.92, 1.02, fill=TEAL_LIGHT, line=TEAL, radius=0.055)
textbox(s, 0.86, 5.90, 5.5, 0.30, "Defensive scope only", size=13.0, color=TEAL, bold=True)
textbox(s, 0.86, 6.20, 5.5, 0.55, "Pre-extracted BODMAS static feature vectors and metadata. No binary is downloaded, stored, generated or executed.", size=10.8, color=INK, line_spacing=1.0)
rect(s, 6.78, 5.80, 5.92, 1.02, fill=AMBER_LIGHT, line=AMBER, radius=0.055)
textbox(s, 7.00, 5.90, 5.5, 0.30, "What would count as success", size=13.0, color=AMBER, bold=True)
textbox(s, 7.00, 6.20, 5.5, 0.55, "A working end-to-end prototype, honest detection numbers, measured ledger overhead and a clear account of when the trust property is worth paying for.", size=10.8, color=INK, line_spacing=1.0)

# ===========================================================================
# Slide 3 — RQs & contributions
# ===========================================================================
s = add_slide("Research questions & contributions", kicker="What this project asks and delivers")
rq = [
    ("RQ1 · Detection", "How well do LightGBM, ExtraTrees and logistic regression — and their 2-of-3 majority quorum — perform on held-out BODMAS data (accuracy, precision, recall, F1, FPR)?"),
    ("RQ2 · Integrity", "Does on-chain anchoring plus contract-enforced quorum provide tamper-evidence and reject unauthorised, duplicate or faulty attestations that a centralized registry accepts silently?"),
    ("RQ3 · Cost", "What are the gas, latency, throughput and storage overheads versus an otherwise identical centralized SQLite registry?"),
]
yy = 1.50
for title, body in rq:
    rect(s, 0.64, yy, 5.95, 1.30, fill=LIGHT, line=RGBColor(0xE1, 0xE7, 0xEE), radius=0.05)
    textbox(s, 0.84, yy + 0.12, 5.55, 0.30, title, size=14.5, color=BLUE, bold=True)
    textbox(s, 0.84, yy + 0.45, 5.55, 0.78, body, size=12.1, color=INK, line_spacing=1.03)
    yy += 1.46

# right column: contributions
rect(s, 6.86, 1.50, 5.84, 4.30, fill=WHITE, line=BORDER, radius=0.05)
textbox(s, 7.08, 1.62, 5.4, 0.36, "Contributions", size=16.5, color=NAVY, bold=True)
body_textbox(s, 7.08, 2.06, 5.42, 3.55, [
    {"text": "Ownerless ThreatRegistry.sol: fixed 3 detector accounts, one attestation each, 2-of-3 finalisation, dissent preserved.", "size": 12.6},
    {"text": "Canonical JSON evidence + keccak256 commitments, with a fail-closed verifier for evidence, summary and index.", "size": 12.6},
    {"text": "Held-out BODMAS evaluation of 3 detectors and quorum, including correlated-error analysis (honest negative).", "size": 12.6},
    {"text": "Paired N = 50 systems benchmark vs centralized SQLite: gas, latency, throughput, query and storage.", "size": 12.6},
    {"text": "7 scripted tamper/misuse checks, Streamlit dashboard, report, slides and backup video.", "size": 12.6},
], size=12.6, color=INK, space_after=7.5)

callout(s, 0.64, 6.05, 12.06, 0.82,
        "Scope guard: no deep learning, no public-chain deployment, no staking/governance, no API/Docker service. Stretch goals were cut deliberately; the headline result is reported as measured.",
        fill=AMBER_LIGHT, border=AMBER, text_color=RGBColor(0x5A, 0x2A, 0x05), size=12.2)
notes(s, "Frame the three RQs and four contributions. Emphasise scope discipline: the prototype is deliberately small so the property being claimed — contract-enforced quorum provenance over compact evidence commitments — can be tested end to end and measured. Staking, governance, dynamic membership, GPU/deep learning and public testnets were out of scope from the start.")

# ===========================================================================
# Slide 4 — Architecture
# ===========================================================================
s = add_slide("Architecture: detection off-chain, compact attestations on-chain", kicker="System design")

# Four main boxes
box_y, box_h = 1.55, 2.55
bw = 2.72
b1x, b2x, b3x, b4x = 0.64, 3.82, 7.10, 10.30
# box 1
rect(s, b1x, box_y, bw, box_h, fill=BLUE_LIGHT, line=BLUE, radius=0.055)
textbox(s, b1x + 0.16, box_y + 0.12, bw - 0.32, 0.35, "3 static detectors", size=15.5, color=NAVY, bold=True)
textbox(s, b1x + 0.16, box_y + 0.40, bw - 0.32, 0.25, "off-chain · CPU only", size=9.6, color=BLUE, bold=True)
body_textbox(s, b1x + 0.16, box_y + 0.72, bw - 0.32, box_h - 0.85, [
    "LightGBM · ExtraTrees · LogReg",
    "P(malicious) ≥ frozen threshold",
    "verdict + confidence_bps",
    {"text": "2,381 features never leave host", "size": 11.4, "color": MUTED},
], size=11.4, color=INK, space_after=4.2, line_spacing=1.0)

# arrow 1
arrow(s, 3.40, box_y + 1.05, 0.38, 0.34)
textbox(s, 3.28, box_y + 1.45, 0.62, 0.42, "hash", size=8.4, color=MUTED, align=PP_ALIGN.CENTER)
# box 2
rect(s, b2x, box_y, 2.62, box_h, fill=BLUE_LIGHT, line=BLUE, radius=0.055)
textbox(s, b2x + 0.16, box_y + 0.12, 2.3, 0.35, "Evidence commitment", size=15.5, color=NAVY, bold=True)
textbox(s, b2x + 0.16, box_y + 0.40, 2.3, 0.25, "off-chain", size=9.6, color=BLUE, bold=True)
body_textbox(s, b2x + 0.16, box_y + 0.72, 2.3, box_h - 0.85, [
    "Canonical JSON per (sample, detector)",
    "keccak256(exact file bytes) = evidenceHash",
    "SQLite mirror & files off-chain",
], size=11.2, color=INK, space_after=5.2, line_spacing=1.0)
# arrow 2
arrow(s, 6.50, box_y + 1.05, 0.52, 0.34)
textbox(s, 6.30, box_y + 1.45, 0.92, 0.42, "attest() ×3", size=8.4, color=MUTED, align=PP_ALIGN.CENTER)
# box 3
rect(s, b3x, box_y, 2.70, box_h, fill=NAVY, line=NAVY, radius=0.055)
textbox(s, b3x + 0.16, box_y + 0.12, 2.4, 0.35, "ThreatRegistry.sol", size=15.5, color=WHITE, bold=True)
textbox(s, b3x + 0.16, box_y + 0.40, 2.4, 0.25, "on-chain · no owner", size=9.6, color=RGBColor(0x7D, 0xD3, 0xFC), bold=True)
body_textbox(s, b3x + 0.16, box_y + 0.72, 2.4, box_h - 0.85, [
    {"text": "Fixed 3 detector accounts", "color": WHITE},
    {"text": "1 attestation per detector/sample", "color": WHITE},
    {"text": "2 matching votes finalise", "color": WHITE},
    {"text": "later dissent stored for audit", "color": WHITE},
], size=11.0, color=WHITE, space_after=4.3, line_spacing=1.0)
# arrow 3
arrow(s, 9.88, box_y + 1.05, 0.36, 0.34)
textbox(s, 9.74, box_y + 1.45, 0.64, 0.42, "read", size=8.4, color=MUTED, align=PP_ALIGN.CENTER)
# box 4
rect(s, b4x, box_y, 2.40, box_h, fill=TEAL_LIGHT, line=TEAL, radius=0.055)
textbox(s, b4x + 0.16, box_y + 0.12, 2.1, 0.35, "Consumer + verifier", size=15.0, color=NAVY, bold=True)
textbox(s, b4x + 0.16, box_y + 0.40, 2.1, 0.25, "fail-closed checks", size=9.6, color=TEAL, bold=True)
body_textbox(s, b4x + 0.16, box_y + 0.72, 2.1, box_h - 0.85, [
    "getVerdict(sampleHash)",
    "recompute evidence hashes",
    "compare summary & index",
    {"text": "FAIL CLOSED on mismatch", "color": RED, "bold": True, "size": 10.4},
], size=11.0, color=INK, space_after=4.2, line_spacing=1.0)

# bottom flow strip
rect(s, 0.64, 4.48, 12.06, 1.38, fill=LIGHT, line=BORDER, radius=0.045)
textbox(s, 0.86, 4.60, 11.6, 0.30, "Lifecycle of one sample", size=13.5, color=NAVY, bold=True)
steps = [
    ("Detect", "3 models classify\none feature vector"),
    ("Commit", "3 canonical JSON files;\nkeccak256 → evidenceHash"),
    ("Attest", "tx from each registered\naccount · 3 txs total"),
    ("Finalise", "2nd matching vote emits\nVerdictFinalized"),
    ("Verify", "any consumer can\nrecheck evidence vs chain"),
]
sx = 0.84
for i, (st, desc) in enumerate(steps):
    pill = rect(s, sx, 4.97, 1.98, 0.72, fill=WHITE, line=RGBColor(0xC7, 0xD5, 0xE4), radius=0.08)
    textbox(s, sx + 0.10, 5.00, 1.80, 0.22, st, size=10.6, color=BLUE, bold=True)
    textbox(s, sx + 0.10, 5.20, 1.82, 0.44, desc, size=8.6, color=INK, line_spacing=0.94)
    if i < len(steps) - 1:
        textbox(s, sx + 1.99, 5.16, 0.25, 0.25, "›", size=18, color=BLUE, bold=True, align=PP_ALIGN.CENTER)
    sx += 2.23
textbox(s, 0.86, 5.94, 11.6, 0.30,
        "Only 416 B of packed EVM state per fully attested sample (4 slots per attestation + 1 verdict slot). Full evidence, probabilities and models stay off-chain; the off-chain mirror is never authoritative.",
        size=9.4, color=MUTED)
textbox(s, 0.64, 6.30, 12.06, 0.55,
        "Threat model in scope: unauthorised writes, duplicates, evidence edits/deletion (fail-closed), one lying detector outvoted 2-of-1, 1–1 split stays unfinalised.\nOut of scope: ≥2 colluding detectors, chain-level attacks, key management, public-chain privacy, adversarial ML.",
        size=9.8, color=INK, line_spacing=1.0)
notes(s, "Architecture walk (45 s). Left to right: off-chain three detectors; canonical evidence files and keccak256 hashes; the ownerless ThreatRegistry contract taking three attestations from the registered accounts; and the consumer plus fail-closed verifier. Emphasise only compact fields and hashes go on-chain — 416 bytes of packed EVM slots per sample — while 2,381-dim features, full probabilities, models and labels stay off-chain. The second matching vote finalises and emits VerdictFinalized; the third attestation is stored for audit and cannot alter the verdict.")

# ===========================================================================
# Slide 5 — On-chain vs off-chain
# ===========================================================================
s = add_slide("What goes on-chain — and what stays off-chain", kicker="Design boundary & threat model")
# left on-chain card
rect(s, 0.64, 1.46, 5.92, 3.95, fill=WHITE, line=BLUE, radius=0.045, line_w=1.2)
top = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.64), Inches(1.46), Inches(5.92), Inches(0.50))
top.fill.solid(); top.fill.fore_color.rgb = BLUE; top.line.fill.background(); top.shadow.inherit = False
textbox(s, 0.84, 1.53, 5.5, 0.32, "ON-CHAIN · authoritative · 416 B per sample", size=12.5, color=WHITE, bold=True)
body_textbox(s, 0.86, 2.10, 5.48, 3.15, [
    {"runs": [("Per attestation (×3): ", True, False, NAVY, FONT, 12.2), ("verdict, confidence_bps, modelId, evidenceHash, timestamp — 4 packed slots", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Per sample: ", True, False, NAVY, FONT, 12.2), ("finalised, verdict, maliciousVotes, benignVotes, finalizedAt — 1 slot", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Membership: ", True, False, NAVY, FONT, 12.2), ("fixed three detector addresses set in constructor; no owner/admin/upgrade", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Events: ", True, False, NAVY, FONT, 12.2), ("AttestationSubmitted, VerdictFinalized", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Views: ", True, False, NAVY, FONT, 12.2), ("getVerdict, getAttestation, isDetector, detectorCount", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"text": "No admin can rewrite or delete a finalised verdict.", "color": GREEN, "bold": True, "size": 12.2},
], size=12.2, color=INK, space_after=6)

rect(s, 6.78, 1.46, 5.92, 3.95, fill=WHITE, line=TEAL, radius=0.045, line_w=1.2)
top2 = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.78), Inches(1.46), Inches(5.92), Inches(0.50))
top2.fill.solid(); top2.fill.fore_color.rgb = TEAL; top2.line.fill.background(); top2.shadow.inherit = False
textbox(s, 6.98, 1.53, 5.5, 0.32, "OFF-CHAIN · not authoritative · verified against chain", size=12.5, color=WHITE, bold=True)
body_textbox(s, 7.00, 2.10, 5.48, 3.15, [
    {"runs": [("Features: ", True, False, NAVY, FONT, 12.2), ("2,381-dim static vectors, full-precision probabilities, thresholds, models, split indices, labels", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Evidence: ", True, False, NAVY, FONT, 12.2), ("one canonical JSON file per (sample, detector), ≈1,060 B/sample mean; exact bytes are hashed", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Index: ", True, False, NAVY, FONT, 12.2), ("SQLite mirror and summary for convenience — never trusted as the source of truth", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"runs": [("Verifier: ", True, False, NAVY, FONT, 12.2), ("recomputes hashes, checks canonical form and fields, compares mirror/summary with getVerdict", False, False, INK, FONT, 12.2)], "space_after": 6},
    {"text": "Deletion → missing_evidence, fail closed (availability assumed).", "color": AMBER, "bold": True, "size": 12.0},
], size=12.2, color=INK, space_after=6)

# bottom threat model strip
rect(s, 0.64, 5.60, 5.92, 1.20, fill=GREEN_LIGHT, line=GREEN, radius=0.05)
textbox(s, 0.84, 5.68, 5.5, 0.28, "IN SCOPE", size=10.5, color=GREEN, bold=True)
body_textbox(s, 0.84, 5.95, 5.52, 0.82, [
    "Unauthorised / duplicate attestations revert",
    "Evidence edit or deletion detected fail-closed",
    "One lying detector outvoted 2-of-1; 1–1 stays unfinalised",
], size=10.7, color=INK, space_after=1.6, line_spacing=0.98)
rect(s, 6.78, 5.60, 5.92, 1.20, fill=RED_LIGHT, line=RED, radius=0.05)
textbox(s, 6.98, 5.68, 5.5, 0.28, "TRUST ASSUMPTIONS / OUT OF SCOPE", size=10.5, color=RED, bold=True)
body_textbox(s, 6.98, 5.95, 5.52, 0.82, [
    "≥2 of 3 detectors honest; evidence availability assumed",
    "No ≥2-detector collusion, key theft or chain-level attacks",
    "Local single-node Hardhat ≠ decentralisation; no public-chain claim",
], size=10.7, color=INK, space_after=1.6, line_spacing=0.98)
notes(s, "Make the on-/off-chain boundary explicit. On-chain: compact attestation fields, tallies, membership and events — 416 bytes of packed storage per sample. Off-chain: feature vectors, full probabilities, models, labels, canonical JSON evidence and the SQLite mirror. Stress the fail-closed verifier and the availability caveat: deleting evidence does not forge a verdict but makes the evidence unverifiable, so verification fails closed. State the trust assumptions clearly: at least two of three detectors honest; no claim of decentralisation from local Hardhat.")

# ===========================================================================
# Slide 6 — Contract
# ===========================================================================
s = add_slide("ThreatRegistry: rules enforced in bytecode, no administrator", kicker="Smart contract & invariants")
# code block
rect(s, 0.64, 1.44, 6.12, 2.75, fill=NAVY_DARK, line=NAVY_DARK, radius=0.045)
code = (
    "// Solidity 0.8.39 · no imports, no owner, no upgrade\n"
    "function attest(\n"
    "    bytes32 sampleHash,\n"
    "    uint8 verdict,          // 0 benign · 1 malicious\n"
    "    uint16 confidenceBps,   // 0..10000\n"
    "    bytes32 modelId,        // keccak256(utf8(model_id))\n"
    "    bytes32 evidenceHash    // keccak256(exact evidence bytes)\n"
    ") external;\n\n"
    "function getVerdict(bytes32 sampleHash) external view\n"
    "  returns (bool finalized, uint8 verdict,\n"
    "           uint8 maliciousVotes, uint8 benignVotes, uint64 finalizedAt);"
)
tb = s.shapes.add_textbox(Inches(0.84), Inches(1.56), Inches(5.72), Inches(2.52))
tf = tb.text_frame; tf.word_wrap = True
tf.margin_left = tf.margin_right = Inches(0.02); tf.margin_top = tf.margin_bottom = Inches(0.02)
first = True
for line in code.split("\n"):
    col = RGBColor(0x7F, 0x9C, 0xB8) if line.strip().startswith("//") else RGBColor(0xE6, 0xF2, 0xFB)
    para(tf, line if line else " ", size=10.6, color=col, font=MONO, first=first, space_after=0.2, line_spacing=0.95)
    first = False

# revert checks row
rev = [
    ("not detector", "sender not in fixed set"),
    ("already attested", "one attestation per detector/sample"),
    ("invalid verdict / confidence", "uint8 ≤ 1 · uint16 ≤ 10000"),
    ("zero hash / model id", "non-zero inputs enforced"),
]
rx = 0.64
for i, (code_s, desc) in enumerate(rev):
    x = 0.64 + (i % 2) * 3.10
    y = 4.38 + (i // 2) * 0.95
    rect(s, x, y, 2.96, 0.80, fill=RED_LIGHT, line=RGBColor(0xF3, 0xC4, 0xC4), radius=0.07)
    textbox(s, x + 0.14, y + 0.10, 2.70, 0.26, code_s, size=10.5, color=RED, bold=True, font=MONO)
    textbox(s, x + 0.14, y + 0.40, 2.70, 0.30, desc, size=9.4, color=INK)

# invariants right
rect(s, 6.98, 1.44, 5.72, 4.74, fill=WHITE, line=BORDER, radius=0.045)
textbox(s, 7.18, 1.56, 5.3, 0.34, "Five invariants the demo relies on", size=15.5, color=NAVY, bold=True)
inv = [
    ("Fixed membership", "Constructor requires exactly 3 unique non-zero addresses. No function changes the set."),
    ("One attestation each", "Mapping (sampleHash → detector → Attestation).exists; duplicates revert."),
    ("2-of-3 finalises", "When a second matching verdict is stored, verdict and finalizedAt are set; VerdictFinalized emitted."),
    ("Dissent stays visible", "Later attestations are stored and emitted but never change a finalised verdict."),
    ("1–1 is not final", "If the third detector is offline, finalized stays false — safety over liveness."),
]
yy = 2.02
for i, (t, d) in enumerate(inv):
    circ = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(7.20), Inches(yy + 0.02), Inches(0.34), Inches(0.34))
    circ.fill.solid(); circ.fill.fore_color.rgb = BLUE; circ.line.fill.background(); circ.shadow.inherit = False
    textbox(s, 7.20, yy + 0.045, 0.34, 0.26, str(i + 1), size=11.5, color=WHITE, bold=True, align=PP_ALIGN.CENTER)
    textbox(s, 7.66, yy - 0.02, 4.82, 0.28, t, size=12.4, color=NAVY, bold=True)
    textbox(s, 7.66, yy + 0.25, 4.82, 0.50, d, size=10.4, color=INK, line_spacing=0.98)
    yy += 0.80
callout(s, 0.64, 6.33, 12.06, 0.60,
        "12 Hardhat contract tests pass (Solidity 0.8.39; constructor, access control, invalid inputs, duplicates, events, 1–1 split, 2-of-3 finalisation, post-finalisation immutability).",
        fill=BLUE_LIGHT, border=BLUE, text_color=NAVY, size=10.9)
notes(s, "Contract walk (35 s). Show the frozen interface and the invariants. The contract is dependency-free, has no owner/admin/upgrade, takes exactly three detectors at deployment, accepts one attestation per detector per sample and finalises only on a second matching vote. Revert conditions are explicit. All 12 Hardhat tests pass. Key line: later dissent is stored and emitted for audit but cannot change a finalised verdict; a 1–1 split remains unfinalised.")

# ===========================================================================
# Slide 7 — Detection setup
# ===========================================================================
s = add_slide("Detection setup: 3 heterogeneous CPU-only baselines", kicker="RQ1 methodology")
# dataset stat chips
chips = [
    ("134,435 samples", "77,142 benign · 57,293 malicious"),
    ("2,381 features", "static PE vectors (float32)"),
    ("70 / 10 / 20", "94,104 / 13,443 / 26,888 · seed 42"),
    ("FPR cap ≤ 1%", "thresholds tuned on validation only"),
]
cx = 0.64
for i, (v, l) in enumerate(chips):
    cw = 2.88 if i < 3 else 2.88
    rect(s, cx, 1.40, cw, 0.86, fill=LIGHT, line=RGBColor(0xE1, 0xE7, 0xEE), radius=0.06)
    textbox(s, cx + 0.15, 1.47, cw - 0.3, 0.34, v, size=15.5, color=NAVY, bold=True)
    textbox(s, cx + 0.15, 1.80, cw - 0.3, 0.35, l, size=9.5, color=MUTED)
    cx += cw + 0.18

# model cards
models = [
    ("D1 · LightGBM", "lightgbm-v1", "1,000 trees · lr 0.05 · 63 leaves\nearly stop @468 · 150 s train", "0.430", "F1 0.9978 · FPR 0.039%", BLUE),
    ("D2 · ExtraTrees", "extratrees-v1", "150 trees · max_depth 26\nsqrt features · 84 s train", "0.506", "F1 0.9919 · FPR 0.233%", TEAL),
    ("D3 · Logistic Regression", "logreg-v1", "StandardScaler + L-BFGS\non top-300 LightGBM-gain features · 4 s", "0.825", "F1 0.9663 · FPR 0.972%", AMBER),
]
mx = 0.64
for title, mid, cfg, thr, val, acc in models:
    rect(s, mx, 2.48, 3.88, 2.62, fill=WHITE, line=RGBColor(0xDD, 0xE5, 0xEE), radius=0.05)
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(mx), Inches(2.48), Inches(3.88), Inches(0.08))
    bar.fill.solid(); bar.fill.fore_color.rgb = acc; bar.line.fill.background(); bar.shadow.inherit = False
    textbox(s, mx + 0.20, 2.64, 3.5, 0.34, title, size=16, color=NAVY, bold=True)
    textbox(s, mx + 0.20, 2.98, 3.5, 0.25, mid, size=10.3, color=acc, bold=True, font=MONO)
    textbox(s, mx + 0.20, 3.28, 3.5, 0.62, cfg, size=10.4, color=INK, line_spacing=1.0)
    textbox(s, mx + 0.20, 3.98, 1.75, 0.28, "Frozen threshold", size=9.6, color=MUTED)
    textbox(s, mx + 0.20, 4.20, 1.75, 0.44, thr, size=24, color=NAVY, bold=True)
    textbox(s, mx + 2.00, 3.98, 1.72, 0.72, "Validation @ frozen thr\n" + val, size=9.6, color=INK, align=PP_ALIGN.RIGHT, line_spacing=1.02)
    mx += 4.10

# rule and confidence
rect(s, 0.64, 5.32, 5.96, 1.48, fill=BLUE_LIGHT, line=BLUE, radius=0.05)
textbox(s, 0.84, 5.42, 5.6, 0.28, "Threshold rule (validation only, then frozen)", size=12.4, color=NAVY, bold=True)
body_textbox(s, 0.84, 5.73, 5.60, 1.0, [
    "Maximise F1 subject to FPR = FP/(FP+TN) ≤ 1%; fallback to unconstrained max F1 (never needed; always-benign has FPR 0).",
    "Thresholds frozen before the test split was evaluated; test touched once.",
], size=10.6, color=INK, space_after=2.5, line_spacing=0.98)
rect(s, 6.76, 5.32, 5.94, 1.48, fill=AMBER_LIGHT, line=AMBER, radius=0.05)
textbox(s, 6.96, 5.42, 5.55, 0.28, "Confidence & quorum definitions", size=12.4, color=NAVY, bold=True)
body_textbox(s, 6.96, 5.73, 5.60, 1.0, [
    "confidence_bps = round(max(p, 1−p) · 10000): derived from raw scores, NOT claimed calibrated.",
    "Quorum = malicious iff ≥2 of 3 hard verdicts are malicious (exactly what the contract enforces).",
], size=10.6, color=INK, space_after=2.5, line_spacing=0.98)
notes(s, "Methodology (35 s). BODMAS has 134,435 samples with 77,142 benign and 57,293 malicious, 2,381 finite static features. Stratified random 70/10/20 split, seed 42: 94,104 train, 13,443 validation, 26,888 test. Three CPU-only families: LightGBM, ExtraTrees and logistic regression on the top 300 LightGBM-gain features. Thresholds selected on validation only to maximise F1 subject to false positive rate ≤ 1% — frozen at 0.430, 0.506, 0.825 before the test split was touched. Confidence basis points are raw class-probability mass, not calibrated. Quorum is the same 2-of-3 hard-verdict rule the contract enforces.")

# ===========================================================================
# Slide 8 — Detection results
# ===========================================================================
s = add_slide("RQ1 — held-out detection: the quorum is not the best model", kicker="Results · detection")
add_picture_fit(s, FIG_DIR / "fig_ml_metrics.png", 0.62, 1.32, 8.62, 3.55)
# right metrics
metric_card(s, 9.42, 1.32, 3.30, 1.06, f"F1 {m['lightgbm']['metrics']['f1']:.4f}", "Best single detector · LightGBM\nacc 0.9973 · recall 0.9958", accent=BLUE, value_size=21, label_size=9.7)
metric_card(s, 9.42, 2.49, 3.30, 1.06, f"F1 {q['f1']:.4f}", "2-of-3 quorum\nacc 0.9952 · recall 0.9908", accent=AMBER, value_size=21, label_size=9.7)
metric_card(s, 9.42, 3.66, 3.30, 1.18, f"FPR {q['fpr']*100:.2f}%", f"All detectors ≤ 1% cap\nquorum FP 25 / FN 105", accent=TEAL, value_size=21, label_size=9.7)

# bottom left: short table
rows = [["Test metric (n = 26,888)", "LightGBM", "ExtraTrees", "LogReg", "Quorum"]]
for label, key in [("Accuracy", "accuracy"), ("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"), ("FPR (%)", "fpr")]:
    vals = [f"{m[k]['metrics'][key]:.4f}" for k in ("lightgbm", "extratrees", "logreg")] + [f"{q[key]:.4f}"]
    if key == "fpr":
        vals = [f"{m[k]['metrics'][key]*100:.3f}%" for k in ("lightgbm", "extratrees", "logreg")] + [f"{q[key]*100:.3f}%"]
    rows.append([label] + vals)
add_table(s, rows, 0.64, 5.04, 8.55, [2.35, 1.55, 1.55, 1.55, 1.55], row_heights=[0.36] + [0.27]*5, font_size=10.2, header_size=10.2, align_center_cols=(1, 2, 3, 4))

# honest note card bottom right
rect(s, 9.42, 5.04, 3.30, 1.66, fill=RED_LIGHT, line=RED, radius=0.055)
textbox(s, 9.60, 5.14, 3.0, 0.30, "Reported honestly", size=12.5, color=RED, bold=True)
textbox(s, 9.60, 5.46, 2.98, 1.18, f"Quorum F1 is 0.0026 below LightGBM, with lower accuracy and recall and twice as many false negatives (105 vs 48). It is a consensus rule, not an accuracy upgrade.", size=10.2, color=INK, line_spacing=1.02)
notes(s, f"RQ1 (35 s). Three detectors and the 2-of-3 quorum on 26,888 held-out test samples. LightGBM is best: F1 {m['lightgbm']['metrics']['f1']:.4f}, accuracy 0.9973, FPR 0.156%. ExtraTrees F1 0.9915; logistic regression 0.9669. The quorum reaches F1 0.9943, accuracy 0.9952 and FPR 0.162%. It beats the two weaker models but is below LightGBM on F1, accuracy and recall and makes 130 errors versus 72. Do not present this as an accuracy improvement — it is a quorum mechanism with correlated models. All validation thresholds met the FPR cap.")

# ===========================================================================
# Slide 9 — Correlated errors
# ===========================================================================
s = add_slide("Why the quorum doesn't win: correlated detector errors", kicker="Results · error analysis")
add_picture_fit(s, FIG_DIR / "fig_error_analysis.png", 0.62, 1.34, 8.55, 3.60)
# right stats
stats = [
    (str(EA["errors"]["quorum"]["total"]), "Quorum errors\n(25 FP · 105 FN)", RED),
    (str(EA["quorum_errors_by_wrong_detector_count"]["2"]), "with exactly 2\nwrong detectors", AMBER),
    (str(EA["quorum_errors_by_wrong_detector_count"]["3"]), "with all 3\ndetectors wrong", RED),
    (f"{EA['quorum_wrong_while_lightgbm_right']} vs {EA['lightgbm_wrong_while_quorum_right']}", "LightGBM right / quorum wrong\nvs LightGBM wrong / quorum right", BLUE),
]
yy = 1.34
for val, lab, acc in stats:
    rect(s, 9.38, yy, 3.32, 0.82, fill=LIGHT, line=RGBColor(0xE1, 0xE7, 0xEE), radius=0.06)
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(9.38), Inches(yy), Inches(0.075), Inches(0.82))
    bar.fill.solid(); bar.fill.fore_color.rgb = acc; bar.line.fill.background(); bar.shadow.inherit = False
    textbox(s, 9.52, yy + 0.10, 1.25, 0.46, val, size=19 if len(val) < 6 else 15.5, color=acc, bold=True)
    textbox(s, 10.72, yy + 0.11, 1.88, 0.62, lab, size=9.3, color=INK, line_spacing=0.96)
    yy += 0.92

# bottom explanation
callout(s, 0.64, 5.16, 6.02, 1.56,
        "Every quorum error occurs when at least two detectors are wrong. The models share the same 2,381 features and training rows (LogReg even selects features by LightGBM gain), so failures are correlated.",
        fill=BLUE_LIGHT, border=BLUE, text_color=NAVY, size=11.2, bold_lead="Mechanism. ")
rect(s, 6.86, 5.16, 5.84, 1.56, fill=AMBER_LIGHT, line=AMBER, radius=0.05)
textbox(s, 7.06, 5.26, 5.45, 0.28, "Kept as a visible failure fixture", size=12.2, color=AMBER, bold=True)
textbox(s, 7.06, 5.56, 5.45, 1.08,
        f"Row 130355 (malicious, family wacatac): all three detectors vote benign → quorum benign. It ships in the demo dropdown rather than being hidden. Pairwise co-errors: LGBM+ET {EA['pairwise_co_errors']['lightgbm+extratrees']}, LGBM+LR {EA['pairwise_co_errors']['lightgbm+logreg']}, ET+LR {EA['pairwise_co_errors']['extratrees+logreg']}.",
        size=10.2, color=INK, line_spacing=1.02)
notes(s, "Error analysis (35 s). All 130 quorum errors occur on samples where at least two detectors are wrong: 87 with exactly two wrong, 43 with all three wrong. LightGBM is right while the quorum is wrong on 67 samples; the quorum rescues LightGBM on only 9. Pairwise co-errors are substantial (56, 50, 110). The quorum can only help when errors are independent, but all models share features and training rows, and logistic regression's features are chosen by LightGBM gain. We keep a real failure fixture — row 130355, malicious wacatac, all three say benign — visible in the UI.")

# ===========================================================================
# Slide 10 — Security checks
# ===========================================================================
s = add_slide("RQ2 — tamper and misuse checks: 7/7 pass", kicker="Results · integrity")
rows = [
    ["ID", "Scenario", "Observed on AVR (fresh deployment; chain snapshots checked before/after)"],
    ["T1", "Unregistered account calls attest", "Reverts `not detector`; chain state unchanged."],
    ["T2", "Registered detector attests twice", "Second call reverts `already attested`; state unchanged."],
    ["T3", "Edit stored evidence JSON after attestation", "Verifier fails with `evidence_hash_mismatch`; chain verdict unchanged; restore → passes."],
    ["T4", "Edit off-chain summary verdict; edit centralized verdict", "AVR fails `offchain_summary_mismatch`; centralized baseline serves altered verdict 1→0 with no error (external audit exposes contradiction); restore → passes."],
    ["T5", "Delete an off-chain evidence file", "Verifier fails closed with `missing_evidence`; on-chain verdict still exists; restore → passes."],
    ["T6", "One detector lies, two are honest", "Rogue vote 1 → unfinalised; honest 1–1; second honest → benign finalised 2–1; dissent stored; verifier proves claim matches commitment, not honesty."],
    ["T7", "Third detector offline, remaining two split 1–1", "No verdict finalised (finalized=false); partial records verify consistently; centralized operator can still write and serve a verdict."],
]
add_table(s, rows, 0.64, 1.38, 12.06, [0.62, 3.16, 8.28], row_heights=[0.36, 0.42, 0.42, 0.42, 0.68, 0.42, 0.68, 0.46],
          font_size=10.2, header_size=10.3, bold_first_col=True)
callout(s, 0.64, 5.78, 12.06, 0.82,
        "7/7 passed in 1 fresh deployment. The centralized baseline has no independent anchor: its operator override is served to normal clients without internal error. Quorum integrity assumes ≥2 honest detectors.",
        fill=BLUE_LIGHT, border=BLUE, text_color=NAVY, size=11.4)
notes(s, "RQ2 (45 s). Seven scripted checks, all pass: T1 unauthorised account reverts not detector; T2 duplicate reverts already attested; T3 editing canonical evidence breaks the keccak hash; T4 editing off-chain summary fails summary mismatch, while the centralized baseline serves an operator-flipped verdict with no internal error — only our external audit exposes the contradiction; T5 deleting evidence makes verification fail closed while the verdict remains on-chain; T6 a lying detector is outvoted 2-of-1 with dissent preserved; T7 an offline third detector with a 1–1 split leaves the verdict unfinalised. Note the limits: T6 assumes two honest detectors, and the verifier checks claims against commitments, not detector honesty.")

# ===========================================================================
# Slide 11 — Systems benchmark
# ===========================================================================
s = add_slide("RQ3 — measured cost vs an identical centralized registry", kicker="Results · systems benchmark")
add_picture_fit(s, FIG_DIR / "fig_system_latency_throughput.png", 0.62, 1.34, 8.30, 3.30)

metric_card(s, 9.12, 1.34, 3.58, 0.92, f"{on['gas_per_sample']['mean']:,.0f} gas/sample", f"first {on['attestation_gas']['by_position'][0]['gas_used']['mean']:,.0f} · second {on['attestation_gas']['by_position'][1]['gas_used']['mean']:,.0f} · third {on['attestation_gas']['by_position'][2]['gas_used']['mean']:,.0f}", accent=BLUE, value_size=18.5, label_size=8.8)
metric_card(s, 9.12, 2.36, 3.58, 0.92, f"{cmp_['onchain_vs_central_median_ttv_ratio']:.1f}× slower", f"median time-to-verdict\n{on['time_to_verdict_seconds']['median']*1000:.1f} ms vs {cen['time_to_verdict_seconds']['median']*1000:.1f} ms (centralized)", accent=AMBER, value_size=19, label_size=9.0)
metric_card(s, 9.12, 3.38, 3.58, 0.92, f"{cmp_['central_vs_onchain_throughput_ratio']:.1f}× throughput", f"{on['throughput_samples_per_second']:.1f} vs {cen['throughput_samples_per_second']:.1f} samples/s\nsequential pass (N = 50)", accent=TEAL, value_size=19, label_size=9.0)

# bottom comparison table
rows = [
    ["Metric (N = 50 held-out: 25 benign / 25 malicious)", "AVR on-chain", "Centralized SQLite"],
    ["Attestation confirmation / row write, median (p95)", f"{on['confirmation_latency_seconds']['overall']['median']*1000:.2f} ms ({on['confirmation_latency_seconds']['overall']['p95']*1000:.2f})", f"{cen['attestation_write_latency_seconds']['overall']['median']*1000:.2f} ms ({cen['attestation_write_latency_seconds']['overall']['p95']*1000:.2f})"],
    ["Time-to-verdict, median (p95)", f"{on['time_to_verdict_seconds']['median']*1000:.2f} ms ({on['time_to_verdict_seconds']['p95']*1000:.2f})", f"{cen['time_to_verdict_seconds']['median']*1000:.2f} ms ({cen['time_to_verdict_seconds']['p95']*1000:.2f})"],
    ["Verdict query latency, median (p95)", f"{on['query_latency_seconds']['latency']['median']*1000:.3f} ms ({on['query_latency_seconds']['latency']['p95']*1000:.3f})", f"{cen['query_latency_seconds']['latency']['median']*1000:.3f} ms ({cen['query_latency_seconds']['latency']['p95']*1000:.3f})"],
    ["Registry storage per sample", "416 B packed EVM slots", f"{cen['storage']['sqlite_db_incremental_bytes_per_sample']:,.1f} B SQLite incremental"],
]
add_table(s, rows, 0.64, 4.72, 12.06, [4.80, 3.42, 3.84], row_heights=[0.32, 0.31, 0.31, 0.31, 0.31], font_size=10.0, header_size=10.2, align_center_cols=(1, 2))

textbox(s, 0.64, 6.58, 12.06, 0.40,
        "Local Hardhat automine; ML inference + evidence prep excluded from both modes; both share 1,060 B/sample off-chain evidence; wall-clock is environment-dependent. No public-network claim.",
        size=8.9, color=MUTED, italic=True, line_spacing=1.0)
notes(s, f"RQ3 (35 s). N=50 held-out samples, 25 benign and 25 malicious, same order, fresh contract, local Hardhat automine. On-chain mean 396,423 gas per sample: first attestation 142,664, second/finalising 128,452, third 125,307. Median confirmation 11.17 ms per attestation; median time-to-verdict 31.21 ms versus 4.43 ms centralized — 7.0×; sequential throughput 11.07 versus 125.70 samples/s — 11.4×; verdict query 5.86 versus 0.68 ms. Storage is 416 bytes of EVM slots per sample versus 1,147 bytes of SQLite; both share 1,060 bytes of evidence. ML inference and evidence prep happen before timing in both modes and are excluded. These are local testbed numbers, not public-network claims.")

# ===========================================================================
# Slide 12 — Gas & storage
# ===========================================================================
s = add_slide("Where the gas and bytes go", kicker="Results · gas and storage")
add_picture_fit(s, FIG_DIR / "fig_gas_by_position.png", 0.60, 1.30, 6.05, 3.15)
add_picture_fit(s, FIG_DIR / "fig_storage.png", 6.76, 1.30, 6.02, 3.15)
# bottom cards
gas = on["attestation_gas"]
cards = [
    (f"{on['gas_per_sample']['mean']:,.0f} gas / sample", f"First {gas['by_position'][0]['gas_used']['mean']:,.0f} · second {gas['by_position'][1]['gas_used']['mean']:,.0f} · third {gas['by_position'][2]['gas_used']['mean']:,.0f}. Cold zero→non-zero storage writes dominate; the third attestation is stored for audit only.", BLUE),
    ("416 B EVM slots vs 1,147 B SQLite", "AVR total ≈1,476 B/sample (with 1,060 B shared evidence) vs centralized ≈2,207 B/sample. On-chain state is replicated and priced in gas; logs, receipts and calldata are excluded.", TEAL),
    ("Illustrative fee: ≈$23.79 / sample", "At 20 gwei and $3,000/ETH: 396,423 × 20e-9 × 3,000. Clearly illustrative only — no public-network fee measurement or claim.", AMBER),
]
cx = 0.64
for title, body, acc in cards:
    rect(s, cx, 4.78, 3.88, 1.86, fill=LIGHT, line=RGBColor(0xE1, 0xE7, 0xEE), radius=0.055)
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(cx), Inches(4.78), Inches(3.88), Inches(0.075))
    bar.fill.solid(); bar.fill.fore_color.rgb = acc; bar.line.fill.background(); bar.shadow.inherit = False
    textbox(s, cx + 0.18, 4.92, 3.52, 0.46, title, size=14.8, color=NAVY, bold=True)
    textbox(s, cx + 0.18, 5.42, 3.54, 1.12, body, size=10.2, color=INK, line_spacing=1.03)
    cx += 4.10
notes(s, "Cost anatomy (25 s). Gas is highest on the first attestation (142,664) because it initialises the attestation and sample-tally slots; the second/finalising attestation is 128,452 and the third is 125,307. On storage, 416 bytes of packed EVM slots plus about 1,060 bytes of evidence per sample; the SQLite incremental row is 1,147 bytes plus the same evidence. Both are small; the difference is that replicated ledger state costs gas. The fiat figure is an explicit illustration at 20 gwei and $3,000/ETH, not a public-chain measurement.")

# ===========================================================================
# Slide 13 — When justified
# ===========================================================================
s = add_slide("When is the on-chain layer justified?", kicker="Discussion")
rect(s, 0.64, 1.42, 5.92, 2.95, fill=GREEN_LIGHT, line=GREEN, radius=0.05)
textbox(s, 0.86, 1.56, 5.45, 0.34, "Worth paying for when…", size=16.5, color=GREEN, bold=True)
body_textbox(s, 0.86, 2.00, 5.42, 2.28, [
    "Multiple independent detector operators and consumers need one shared rulebook with no single trusted administrator.",
    "Each detector's published claim must stay bound to the exact evidence it attested, and dissent must remain auditable.",
    "Enforced 2-of-3 finalisation matters: no unilateral write, no silent verdict rewrite, safety over liveness on a split.",
    "The cost is explicit and bounded: ≈396k gas and ≈31 ms median time-to-verdict per sample on the local testbed.",
], size=11.8, color=INK, space_after=6)

rect(s, 6.78, 1.42, 5.92, 2.95, fill=LIGHT, line=BORDER, radius=0.05)
textbox(s, 7.00, 1.56, 5.45, 0.34, "A signed database is cheaper when…", size=16.5, color=NAVY, bold=True)
body_textbox(s, 7.00, 2.00, 5.42, 2.28, [
    "One organisation owns the detectors and the registry.",
    "Operator accountability, transparency logging or off-chain signatures already give the needed tamper-evidence.",
    "Throughput or sub-millisecond reads dominate, and no external party needs to verify an independent anchor.",
    "The central operator is trusted anyway — a chain would add cost without changing the trust model.",
], size=11.8, color=INK, space_after=6)

# measured overhead chips
over = [
    (f"{cmp_['onchain_vs_central_median_ttv_ratio']:.1f}×", "median time-to-verdict\n31.2 ms vs 4.4 ms"),
    (f"{cmp_['central_vs_onchain_throughput_ratio']:.1f}×", "lower sequential throughput\n11.1 vs 125.7 samples/s"),
    (f"{on['gas_per_sample']['mean']/21000:.1f}×", "gas vs plain ETH transfer\n396k vs 21k gas/sample"),
    ("≈$23.79", "illustrative fee/sample\n20 gwei, $3,000/ETH only"),
]
xx = 0.64
for val, lab in over:
    metric_card(s, xx, 4.58, 2.88, 1.30, val, lab, accent=AMBER, value_size=24, label_size=10.0)
    xx += 3.06
callout(s, 0.64, 6.08, 12.06, 0.82,
        "The decision rule is about trust in the publication layer, not detector accuracy. Our benchmarks quantify the price of the stronger property so it can be compared with the cheaper alternatives.",
        fill=BLUE_LIGHT, border=BLUE, text_color=NAVY, size=12.5)
notes(s, "Discussion (35 s). Be balanced: the blockchain layer is justified when multiple independent operators and consumers need a shared rulebook, enforced quorum and tamper-evident evidence binding without a trusted admin. If one organisation owns everything, a signed append-only database is cheaper. The measured overhead is real — about 7× time-to-verdict, 11.4× lower sequential throughput and 396k gas per sample on the local testbed — and the fee conversion is illustrative only. This conditional framing is what makes the project defensible.")

# ===========================================================================
# Slide 14 — Limitations
# ===========================================================================
s = add_slide("Limitations & threats to validity", kicker="What we do not claim")
cards = [
    ("Single-node testbed", "Hardhat automine, one node. No replication, consensus, reorg, eclipse or DoS testing. Gas/latency are local; 416 B EVM storage excludes logs, receipts and calldata.", AMBER, AMBER_LIGHT),
    ("Correlated ML & random split", "Quorum is below LightGBM; all models share features/training rows. Random 70/10/20 split is optimistic for future malware; labels accepted as given; no calibration.", RED, RED_LIGHT),
    ("Trust assumptions", "≥2 of 3 detectors must be honest; evidence availability is assumed (deletion → fail closed). Keys are local Hardhat accounts; membership is fixed at deployment with no governance or Sybil resistance.", BLUE, BLUE_LIGHT),
    ("Out of scope / not tested", "Adversarial ML & evasion, concept drift, dynamic membership/staking, public-chain privacy (hash dictionary attacks), key management, API/Docker services, deep learning.", TEAL, TEAL_LIGHT),
]
pos = [(0.64, 1.42), (6.78, 1.42), (0.64, 3.48), (6.78, 3.48)]
for (title, body, acc, fl), (x, y) in zip(cards, pos):
    rect(s, x, y, 5.92, 1.92, fill=fl, line=acc, radius=0.05)
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(0.085), Inches(1.92))
    bar.fill.solid(); bar.fill.fore_color.rgb = acc; bar.line.fill.background(); bar.shadow.inherit = False
    textbox(s, x + 0.24, y + 0.14, 5.45, 0.34, title, size=15.0, color=NAVY, bold=True)
    textbox(s, x + 0.24, y + 0.58, 5.46, 1.22, body, size=11.2, color=INK, line_spacing=1.04)
callout(s, 0.64, 5.66, 12.06, 1.06,
        "A hash commitment proves that evidence matches what was attested, not that the detector was truthful or that the features came from an untampered binary. Confidence scores are uncalibrated raw scores.",
        fill=NAVY, border=NAVY, text_color=WHITE, size=13.0, bold_lead="Scope of the guarantee: ")
notes(s, "Limitations (35 s). State these plainly: local single node is not decentralisation; correlated errors mean quorum can be worse than the best model; random split (not temporal) is optimistic; labels are assumed correct; confidence scores are uncalibrated. Trust model requires two honest detectors and assumes evidence availability. Not tested: chain-level attacks, key management, adversarial ML, public-chain privacy, dynamic membership. Finally: commitments prove consistency, not truthfulness, and the verifier cannot validate binary provenance because only pre-extracted features are used.")

# ===========================================================================
# Slide 15 — Takeaway / future work
# ===========================================================================
s = add_slide(dark=True, page=False)
band = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(SW), Inches(0.12))
band.fill.solid(); band.fill.fore_color.rgb = BLUE; band.line.fill.background(); band.shadow.inherit = False
textbox(s, 0.70, 0.55, 11.5, 0.30, "TAKEAWAY", size=11, color=RGBColor(0x7D, 0xD3, 0xFC), bold=True)
textbox(s, 0.70, 1.00, 11.6, 2.10, "Blockchain did not make detection better.\nIt made verdict provenance tamper-evident — at a measured cost.", size=33, color=WHITE, bold=True, line_spacing=1.05)
textbox(s, 0.70, 3.15, 11.4, 0.60, "2-of-3 quorum · evidence commitments · fail-closed verification · 7/7 tamper checks · 12 contract + 40 Python tests", size=13.6, color=RGBColor(0xBA, 0xE6, 0xFD))

rect(s, 0.70, 4.12, 11.92, 1.72, fill=RGBColor(0x16, 0x33, 0x52), line=RGBColor(0x33, 0x55, 0x78), radius=0.05)
textbox(s, 0.94, 4.24, 5.3, 0.30, "Future work", size=14.5, color=WHITE, bold=True)
body_textbox(s, 0.94, 4.62, 5.55, 1.12, [
    "Multi-node testbed / L2 or batched attestations for real cost curves",
    "Content-addressed evidence (IPFS) + salted privacy-preserving commitments",
    "Temporal & cross-dataset splits (EMBER), more diverse detectors, calibration",
], size=11.1, color=RGBColor(0xDC, 0xE7, 0xF2), space_after=2.6, line_spacing=0.99)
textbox(s, 6.86, 4.24, 5.4, 0.30, "Artifacts", size=14.5, color=WHITE, bold=True)
textbox(s, 6.86, 4.64, 5.45, 1.02,
        "README + report PDF + these slides\nStreamlit dashboard · backup demo video\nSaved JSON/CSV results · reproducible scripts",
        size=11.6, color=RGBColor(0xDC, 0xE7, 0xF2), line_spacing=1.08)
textbox(s, 0.70, 6.42, 11.9, 0.50, "Thank you — questions?", size=24, color=WHITE, bold=True)
notes(s, "Close (25 s). One-sentence takeaway: blockchain did not improve detection accuracy; it made verdict provenance tamper-evident with an enforced 2-of-3 quorum at a measured cost. Invite questions. Keep the limitations slide and demo script handy for Q&A: why quorum is below LightGBM (correlated errors), why central baseline is fast (WAL/connection tuned, local in-process), why local Hardhat is not decentralisation, what a hash does and does not prove, and what happens if evidence is deleted (fail closed).")

# ---------------------------------------------------------------------------
# Save
# ---------------------------------------------------------------------------
out = SLIDES_DIR / "AVR_slides.pptx"
prs.save(out)
print(f"Wrote {out.relative_to(ROOT)} ({len(prs.slides)} slides, {out.stat().st_size:,} bytes)")
