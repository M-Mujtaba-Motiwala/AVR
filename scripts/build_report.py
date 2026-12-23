"""Build the academic report: Markdown -> styled HTML -> PDF (Edge headless).

Outputs:
    docs/report/report.html
    docs/report/report.pdf

Requires Microsoft Edge for the HTML->PDF step (present on Windows) and
pymupdf only for stamping page footers. No network access is used.
"""
from __future__ import annotations

import html
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = ROOT / "docs" / "report"
MD_PATH = REPORT_DIR / "report.md"
HTML_PATH = REPORT_DIR / "report.html"
PDF_PATH = REPORT_DIR / "report.pdf"

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def find_edge() -> str:
    for c in EDGE_CANDIDATES:
        if Path(c).exists():
            return c
    raise SystemExit("Microsoft Edge not found; cannot render PDF.")


CSS = r"""
@page { size: A4; margin: 19mm 17mm 20mm 17mm; }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body {
  font-family: "Cambria", "Georgia", "Times New Roman", serif;
  font-size: 10.3pt; line-height: 1.46; color: #1c2430; margin: 0;
}
h1, h2, h3, h4, h5 {
  font-family: "Segoe UI", "Calibri", Arial, sans-serif; color: #102a43;
  line-height: 1.22; break-after: avoid;
}
h2 {
  font-size: 16pt; margin: 1.55rem 0 0.65rem 0; padding-bottom: 0.28rem;
  border-bottom: 2px solid #1f5f99;
}
h3 { font-size: 12.3pt; margin: 1.2rem 0 0.45rem 0; color: #173f66; }
h4 { font-size: 10.8pt; margin: 1rem 0 0.35rem 0; color: #23486b; }
p { margin: 0 0 0.62rem 0; text-align: justify; hyphens: auto; }
ul, ol { margin: 0.2rem 0 0.7rem 1.25rem; padding-left: 0.6rem; }
li { margin-bottom: 0.22rem; }
strong { color: #0f1f33; }
a { color: #14558f; text-decoration: none; }
code {
  font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono", monospace;
  font-size: 0.83em; background: #f1f4f8; color: #0b3a66;
  padding: 0.07em 0.28em; border-radius: 3px; word-break: break-word;
}
pre {
  background: #f4f6f9; border: 1px solid #dbe2ea; border-left: 3px solid #1f5f99;
  border-radius: 4px; padding: 0.65rem 0.8rem; font-size: 8.4pt; line-height: 1.38;
  white-space: pre-wrap; word-break: break-word; break-inside: avoid;
}
pre code { background: transparent; padding: 0; color: #17263a; font-size: 1em; }
hr { border: none; border-top: 1px solid #cfd8e3; margin: 1.2rem 0; }
blockquote {
  margin: 0.7rem 0; padding: 0.55rem 0.85rem; border-left: 3px solid #1f5f99;
  background: #f5f8fb; color: #24364b;
}

/* Tables */
table {
  width: 100%; border-collapse: collapse; margin: 0.55rem 0 0.95rem 0;
  font-family: "Segoe UI", "Calibri", Arial, sans-serif; font-size: 8.0pt;
  line-height: 1.32; break-inside: auto;
}
thead { display: table-header-group; }
tr { break-inside: avoid; }
th {
  background: #e8eef5; color: #102a43; font-weight: 700; text-align: left;
  border-top: 1.5px solid #1f5f99; border-bottom: 1px solid #9fb3c8;
  padding: 0.32rem 0.38rem; vertical-align: bottom;
}
td { border-bottom: 0.5px solid #d5dde6; padding: 0.30rem 0.38rem; vertical-align: top; }
tbody tr:nth-child(even) td { background: #f8fafc; }

/* Figures */
figure { margin: 0.85rem 0 1.0rem 0; text-align: center; break-inside: avoid; }
figure img { max-width: 100%; height: auto; border: 1px solid #e1e7ee; border-radius: 3px; }
figcaption {
  font-family: "Segoe UI", "Calibri", Arial, sans-serif; font-size: 8.4pt;
  color: #4b5b6e; margin-top: 0.35rem; text-align: center; line-height: 1.35;
}

/* Cover */
section.cover { min-height: 250mm; display: flex; flex-direction: column; page-break-after: always; }
.cover-top { height: 7mm; background: linear-gradient(90deg, #102a43, #1f5f99 55%, #0e7490); border-radius: 2px; margin-bottom: 16mm; }
.cover h1 {
  font-size: 25pt; line-height: 1.18; margin: 0 0 8mm 0; color: #102a43; letter-spacing: -0.01em;
}
.cover p { text-align: left; font-size: 10.6pt; margin-bottom: 0.4rem; }
.cover .kicker {
  font-family: "Segoe UI", Arial, sans-serif; text-transform: uppercase; letter-spacing: 0.14em;
  font-size: 9pt; color: #1f5f99; font-weight: 700; margin-bottom: 4mm;
}
.cover .meta { color: #3b4b5e; margin-bottom: 11mm; }
.cover h2 {
  font-size: 12.5pt; border-bottom: 1.5px solid #1f5f99; margin: 2mm 0 4mm 0; padding-bottom: 1.5mm;
}
.cover .abstract p { font-size: 10.0pt; line-height: 1.48; margin-bottom: 0.52rem; }
.cover .keywords { margin-top: 3mm; font-size: 9.4pt; color: #36475a; text-align: left; }

/* Table of contents */
section.toc { page-break-after: always; }
section.toc h2 { border-bottom: 2px solid #1f5f99; }
nav.toc ol { list-style: none; margin: 0; padding: 0; }
nav.toc ol ol { margin-left: 1.15rem; }
nav.toc li { margin: 0.02rem 0; line-height: 1.16; font-family: "Segoe UI", Arial, sans-serif; font-size: 8.2pt; }
nav.toc li > a { color: #173f66; }
nav.toc > ol > li { margin-top: 0.2rem; font-weight: 700; font-size: 9.0pt; }
nav.toc ol ol li { font-weight: 400; color: #33475c; }
section.toc h2 { margin-top: 0; margin-bottom: 0.5rem; }

section.body { }
section.body > h2:first-child { margin-top: 0; }
"""


def figureize(html_body: str) -> str:
    pattern = re.compile(r'<p>\s*<img alt="([^"]*)" src="([^"]*)"\s*/?>\s*</p>')

    def repl(m: re.Match[str]) -> str:
        alt, src = html.unescape(m.group(1)), m.group(2)
        return (
            f'<figure><img src="{src}" alt="{html.escape(alt)}" />'
            f"<figcaption>{html.escape(alt)}</figcaption></figure>"
        )

    return pattern.sub(repl, html_body)


def build_toc(tokens: list[dict], include_h2: bool = True) -> str:
    items: list[str] = []
    for tok in tokens:
        if tok.get("level") == 1:
            # title token: descend
            items.append(build_toc(tok.get("children", []), include_h2))
        elif tok.get("level") == 2:
            children = tok.get("children", [])
            sub = "".join(
                f'<li><a href="#{c["id"]}">{html.escape(c["name"])}</a></li>'
                for c in children
                if c.get("level") == 3
            )
            inner = f"<ol>{sub}</ol>" if sub else ""
            items.append(f'<li><a href="#{tok["id"]}">{html.escape(tok["name"])}</a>{inner}</li>')
        elif tok.get("level") == 3:
            items.append(f'<li><a href="#{tok["id"]}">{html.escape(tok["name"])}</a></li>')
    return f"<ol>{''.join(items)}</ol>"


def main() -> None:
    import markdown
    import fitz

    text = MD_PATH.read_text(encoding="utf-8")
    md = markdown.Markdown(
        extensions=["tables", "fenced_code", "sane_lists", "attr_list", "toc", "md_in_html"],
        extension_configs={"toc": {"permalink": False, "toc_depth": "2-3"}},
    )
    body = md.convert(text)
    body = figureize(body)
    toc_html = build_toc(md.toc_tokens)

    # Locate the first two h2 boundaries: Abstract (cover) and the first numbered section.
    matches = list(re.finditer(r'<h2 id="([^"]+)">', body))
    if len(matches) < 2:
        raise SystemExit("Report does not contain the expected headings.")
    abstract_start = matches[0].start()
    intro_start = matches[1].start()
    title_block = body[:abstract_start]
    abstract_block = body[abstract_start:intro_start]
    rest = body[intro_start:]
    title_block = title_block.replace("<hr />", "")
    # Title block begins with the h1 and metadata paragraphs. Add kicker/top band.
    title_block = '<div class="cover-top"></div>\n<div class="kicker">Blockchain Technology — Semester Project</div>\n' + title_block
    cover = f'<section class="cover">{title_block}{abstract_block}</section>'
    toc_section = f'<section class="toc"><h2>Contents</h2><nav class="toc">{toc_html}</nav></section>'
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AVR — Quorum-Attested, Evidence-Anchored Verdict Registry for Blockchain-Integrated Malware Detection</title>
<style>{CSS}</style>
</head>
<body>
{cover}
{toc_section}
<section class="body">
{rest}
</section>
</body>
</html>
"""
    HTML_PATH.write_text(doc, encoding="utf-8")
    print(f"Wrote {HTML_PATH.relative_to(ROOT)} ({len(doc):,} chars)")

    edge = find_edge()
    if PDF_PATH.exists():
        PDF_PATH.unlink()
    cmd = [
        edge,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=10000",
        f"--print-to-pdf={PDF_PATH}",
        HTML_PATH.resolve().as_uri(),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0 or not PDF_PATH.exists():
        print(proc.stdout)
        print(proc.stderr)
        raise SystemExit(f"Edge PDF render failed (exit {proc.returncode})")

    # Wait until the file is complete/non-empty, then stamp footers with page numbers.
    for _ in range(40):
        if PDF_PATH.exists() and PDF_PATH.stat().st_size > 10_000:
            break
        time.sleep(0.25)
    time.sleep(0.5)
    pdf = fitz.open(PDF_PATH)
    n = pdf.page_count
    font = "helv"
    for i, page in enumerate(pdf):
        if i == 0:
            continue  # no footer on cover
        rect = page.rect
        footer_y = rect.height - 24
        page.draw_line(fitz.Point(48, footer_y - 7), fitz.Point(rect.width - 48, footer_y - 7), color=(0.80, 0.84, 0.89), width=0.5)
        page.insert_text(
            fitz.Point(48, footer_y + 1),
            "AVR — Quorum-Attested, Evidence-Anchored Verdict Registry",
            fontsize=7.2, fontname=font, color=(0.38, 0.44, 0.52),
        )
        page.insert_text(
            fitz.Point(rect.width - 92, footer_y + 1),
            f"Page {i + 1} of {n}",
            fontsize=7.4, fontname=font, color=(0.25, 0.32, 0.40),
        )
    tmp = PDF_PATH.with_suffix(".tmp.pdf")
    pdf.save(tmp, garbage=4, deflate=True)
    pdf.close()
    tmp.replace(PDF_PATH)
    print(f"Wrote {PDF_PATH.relative_to(ROOT)} ({n} pages, {PDF_PATH.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
