#!/usr/bin/env python3
"""Site and portfolio link-preview cards (1200x630), in the site's look.

    python3 -I design/cards.py

Writes design/site-card.html and design/portfolio-card.html, then renders
them with headless Brave into static/images/site-card.png and
static/images/portfolio-card.png. Edit LINES when the home page or the
portfolio's opening lines change.
"""
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
SITE = HERE.parent
FONTS = "../static/fonts/geist"

FACES = f"""
@font-face{{font-family:G;src:url({FONTS}/geist-sans-latin-400-normal.woff2);font-weight:400}}
@font-face{{font-family:G;src:url({FONTS}/geist-sans-latin-500-normal.woff2);font-weight:500}}
@font-face{{font-family:G;src:url({FONTS}/geist-sans-latin-600-normal.woff2);font-weight:600}}
"""

# name: (top-left, top-right, lines as (bright, dim), last line, gap before last)
CARDS = {
    "site-card": ("navedkhan.dev", "Security research notes", [
        ("I find bugs ", "in other people's code."),
        ("I build the tools ", "to find more."),
    ], "Every miss stays on the record."),
    "portfolio-card": ("navedkhan.dev / portfolio", "", [
        ("Found 6 high-severity vulnerabilities in AI infrastructure.", ""),
        ("Built a kernel threat sensor ", "and published the 4 attacks that beat it."),
        ("Building a disassembler ", "that admits when it's guessing."),
    ], "Still an undergraduate."),
}


def page(top_l, top_r, lines, last):
    size = 58 if len(lines) < 3 else 34
    rows = "".join(f"<div>{b}<span>{d}</span></div>" for b, d in lines)
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{FACES}
html,body{{margin:0;width:1200px;height:630px;background:#0b0b0c;overflow:hidden}}
.w{{position:absolute;inset:0;padding:56px 73px;font-family:G}}
.top{{display:flex;justify-content:space-between;font-size:21px;color:#8b8b90}}
.mid{{position:absolute;left:73px;right:60px;top:50%;transform:translateY(-55%);font-weight:500;font-size:{size}px;line-height:1.3;color:#f2f2f2;letter-spacing:-.5px;white-space:nowrap}}
.mid span,.last{{color:#7c7c82}}.last{{margin-top:.45em}}
.by{{position:absolute;left:73px;bottom:62px;font-size:21px;color:#8b8b90}}.by b{{color:#f2f2f2;font-weight:600}}
</style></head><body><div class="w">
<div class="top"><span>{top_l}</span><span>{top_r}</span></div>
<div class="mid">{rows}<div class="last">{last}</div></div>
<div class="by"><b>MD Naved Raja Khan</b>, security research and systems engineering</div>
</div></body></html>"""


for name, (tl, tr, lines, last) in CARDS.items():
    src = HERE / f"{name}.html"
    src.write_text(page(tl, tr, lines, last))
    out = SITE / "static" / "images" / f"{name}.png"
    subprocess.run(["brave", "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--force-device-scale-factor=1", "--window-size=1200,630",
                    f"--screenshot={out}", src.as_uri()], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(out)
