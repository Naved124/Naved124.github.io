#!/usr/bin/env python3
"""Bug-post images: link-preview cards (1200x630) and in-post diagrams
(1200x1200), in the site's look (Geist, dark palette).

    python3 -I design/bugs/make.py
"""
import html
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
SITE = HERE.parent.parent
IMAGES = SITE / "static" / "images"
FONTS = "../../static/fonts/geist"
BROWSER = "brave"

FACES = f"""
@font-face{{font-family:G;src:url({FONTS}/geist-sans-latin-400-normal.woff2);font-weight:400}}
@font-face{{font-family:G;src:url({FONTS}/geist-sans-latin-500-normal.woff2);font-weight:500}}
@font-face{{font-family:G;src:url({FONTS}/geist-sans-latin-600-normal.woff2);font-weight:600}}
@font-face{{font-family:GM;src:url({FONTS}/geist-mono-latin-400-normal.woff2)}}
"""

CARDS = {
    "sillytavern-symlink": (
        "Bugs · GHSA-qh6h-wq93-533x",
        "Symlinks in a user extension<br>read files and forge admin",
        [
            ("ok", "target", "SillyTavern <= 1.19.1"),
            ("ok", "patched in", "1.20.0 (CVSS 8.1)"),
            ("ok", "chain", "symlink -> Keygrip admin"),
            ("warn", "status", "duplicate, credited"),
        ],
    ),
}

DIAGRAM_CSS = """
html,body{margin:0;width:1200px;height:1200px;background:#0b1120;overflow:hidden}
.w{padding:76px 80px;font-family:G;color:#e8ecf3}
.eb{color:#38bdf8;font-weight:600;font-size:24px;letter-spacing:2px}
h1{margin:10px 0 40px;font-size:46px;font-weight:600;line-height:1.15;letter-spacing:-.5px}
.b{border:2px solid #2a3448;background:#111a2e;border-radius:16px;padding:24px 34px}
.l{font-weight:600;font-size:21px;letter-spacing:1.4px;color:#9aa6bb;display:flex;justify-content:space-between;gap:24px}
.l small{font-weight:400;letter-spacing:0;font-size:19px;color:#7d889c;text-align:right}
.m{font-family:GM;font-size:21px;margin-top:14px;line-height:1.7;white-space:pre}
.t{font-size:23px;margin-top:12px;line-height:1.42}.t small{display:block;font-size:19px;margin-top:6px;opacity:.85}
.arrow{height:40px;display:flex;justify-content:center;align-items:center;color:#8a96ab;font-size:28px}
.blue{border-color:#0ea5e9;background:#0f2a3a}.blue .l{color:#7dd3fc}
.green{border-color:#34d399;background:#0f2f23}.green .l{color:#6ee7b7}
.amb{border-color:#f59e0b;background:#2a1f0b}.amb .l{color:#fbbf24}.amb small{color:#fcd34d}
.c{color:#4ade80}.s{color:#7dd3fc}.wk{color:#fbbf24}.x{color:#f87171}
"""

DIAGRAMS = {
    "sillytavern-symlink": (
        "chain",
        "GHSA-qh6h-wq93-533x · SILLYTAVERN <= 1.19.1",
        "From a user extension install<br>to a forged admin cookie",
        [
            ("plain", "1. NON-ADMIN INSTALL", "POST /api/extensions/install",
             "m", 'global omitted      <span class="s">no admin check (extensions.js:96)</span>\n'
                  'mode 120000 links   <span class="s">preserved by git + isomorphic-git</span>\n'
                  'leak_cookie         -> ../../../cookie-secret.txt'),
            ("arrow",),
            ("amb", "2. LEXICAL PATH CHECK", "src/users.js:1092-1120",
             "m", 'isPathUnderParent(dir, path.resolve(localPath))  <span class="wk">strings only</span>\n'
                  'res.sendFile(filePath, { root: dir })            <span class="x">follows symlink</span>'),
            ("arrow",),
            ("blue", "3. OFFLINE KEYGRIP FORGERY", "cookie-session 2.1.1",
             "m", 'cookie name   session-sha256(/etc/hostname)[:8]\n'
                  'payload       {"handle":"default-user","csrfToken":"..."}\n'
                  'no version    hits upgrade branch -> <span class="c">admin HTTP 200</span>'),
            ("arrow",),
            ("green", "4. FIXED IN 1.20.0", "#6369 + #6371",
             "t", '<code>resolveFileInDirectory</code> checks <code>fs.realpathSync</code> before serving, '
                  'and every session must carry a matching account <code>version</code>.'
                  '<small>Multi-user operators: delete data/cookie-secret.txt and rotate stored API keys.</small>'),
        ],
    ),
}


def card(slug):
    kicker, title, rows = CARDS[slug]
    lines = "".join(
        f'<div class="r"><span class="{s}">{"✓" if s == "ok" else "!"}</span>'
        f'<span class="k">{html.escape(k)}</span><span class="v {s}v">{html.escape(v)}</span></div>'
        for s, k, v in rows)
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{FACES}
html,body{{margin:0;width:1200px;height:630px;background:#0b0b0c;overflow:hidden}}
.w{{position:absolute;inset:0;padding:56px 73px;font-family:G}}
.top{{display:flex;justify-content:space-between;font-size:21px;color:#8b8b90}}
h1{{position:absolute;top:205px;left:73px;margin:0;font-weight:500;font-size:58px;line-height:1.12;color:#f2f2f2;letter-spacing:-.5px;max-width:1050px}}
.res{{position:absolute;left:73px;right:73px;top:484px;border-top:1px solid #1f2023;padding-top:18px;display:grid;grid-template-columns:1fr 1fr;column-gap:52px;row-gap:14px;font-family:GM;font-size:19px}}
.r{{display:flex;gap:14px;white-space:nowrap}}.k{{color:#8b8b90}}.v{{margin-left:auto;color:#f2f2f2}}
.ok{{color:#4fbf7f}}.warn{{color:#f0a63c}}.okv{{color:#f2f2f2}}.warnv{{color:#f0a63c}}
</style></head><body><div class="w">
<div class="top"><span>navedkhan.dev</span><span>{kicker}</span></div>
<h1>{title}</h1><div class="res">{lines}</div></div></body></html>"""


def diagram(slug):
    suffix, eyebrow, title, boxes = DIAGRAMS[slug]
    out = []
    for b in boxes:
        if b[0] == "arrow":
            out.append('<div class="arrow">↓</div>')
            continue
        style, label, note, kind, body = b
        out.append(f'<div class="b {style}"><div class="l">{label}<small>{note}</small></div>'
                   f'<div class="{kind}">{body}</div></div>')
    return suffix, f"""<!doctype html><html><head><meta charset="utf-8"><style>{FACES}{DIAGRAM_CSS}
code{{font-family:GM;font-size:.92em}}</style></head><body><div class="w">
<div class="eb">{eyebrow}</div><h1>{title}</h1>{''.join(out)}</div></body></html>"""


def render(src, png, h):
    subprocess.run([BROWSER, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--allow-file-access-from-files", "--force-device-scale-factor=1",
                    f"--window-size=1200,{h}", f"--screenshot={png}", src.as_uri()],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(png.name)


def main():
    for slug in CARDS:
        src = HERE / f"{slug}-card.html"
        src.write_text(card(slug))
        render(src, IMAGES / f"{slug}-card.png", 630)
        if slug in DIAGRAMS:
            suffix, page = diagram(slug)
            dsrc = HERE / f"{slug}-{suffix}.html"
            dsrc.write_text(page)
            render(dsrc, IMAGES / f"{slug}-{suffix}.png", 1200)


if __name__ == "__main__":
    main()
