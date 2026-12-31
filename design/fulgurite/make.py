#!/usr/bin/env python3
"""Fulgurite post images: link-preview cards (1200x630) and in-post diagrams
(1200x1200), in the site's look (Geist, dark palette).

    python3 -I design/fulgurite/make.py            # every image
    python3 -I design/fulgurite/make.py 3          # part 3 only

Writes design/fulgurite/<n>-card.html and <n>-<name>.html, then renders each
with headless Brave into static/images/fulgurite-<n>-card.png and
fulgurite-<n>-<name>.png. 1-confidence.html is hand-written and only rendered.
"""
import html
import pathlib
import subprocess
import sys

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

# Card: headline, then results lines (s = ok or warn, k = what, v = value).
CARDS = {
    1: ("A disassembler that admits<br>when it's guessing", [
        ("ok", "every claim", "confidence + evidence"),
        ("warn", "code vs data", "undecidable"),
        ("ok", "ships only if", "≥ best tool measured"),
        ("warn", "weaker on", "decompiler polish"),
    ]),
    2: ("Reading ELF and PE<br>the way the OS does", [
        ("ok", "relocations vs readelf", "4,936, 34 files"),
        ("ok", "PE vs llvm-readobj", "62 files"),
        ("ok", "named anomalies", "80 ELF, 96 PE"),
        ("warn", "flag-letter bug", "found by CI, not me"),
    ]),
    3: ("I didn't write the ARM64<br>decoder, I generated it", [
        ("ok", "encodings", "4,393"),
        ("ok", "words compared", "all 2³²"),
        ("warn", "unexplained, first pass", "4,357 → 0"),
        ("warn", "newer than the spec", "37 left out"),
    ]),
    4: ("Not grading<br>my own homework", [
        ("ok", "x86 vs objdump", "4,996,181 insns"),
        ("ok", "unwind vs readelf", "265,111 FDEs"),
        ("ok", "xrefs vs the linker", "10 builds, 0 wrong"),
        ("warn", "first oracle", "froze my machine"),
    ]),
    5: ("A claim can't exist<br>without its evidence", [
        ("ok", "glibc functions found", "99.91%"),
        ("ok", "no-return precision", "99.44% → 100%"),
        ("warn", "rules I threw away", "5, measured wrong"),
        ("warn", "unresolved jumps", "561 → 260"),
    ]),
    6: ("Going open source<br>as a company of one", [
        ("ok", "licence", "Apache-2.0"),
        ("ok", "into main", "PR, signed, 3 checks"),
        ("ok", "releases", "signed tags + DOI"),
        ("warn", "first release", "waits for a benchmark"),
    ]),
    7: ("Measured against four<br>other tools, fairly", [
        ("ok", "M1 gate, recall", "99.96%, best of 5"),
        ("ok", "M1 gate, precision", "99.99%"),
        ("warn", "no unwind tables", "66–72% recall"),
        ("warn", "Go binaries", "89–91% recall"),
    ]),
    8: ("Shipping 0.1.0, and the DOI<br>I almost minted for a test", [
        ("ok", "builds, each run", "5 systems"),
        ("ok", "downloads verified", "5 of 5, 3 checks"),
        ("ok", "archived", "DOI on Zenodo"),
        ("warn", "macOS, Windows signing", "not yet"),
    ]),
    9: ("When jump tables look<br>like 360 fake functions", [
        ("ok", "64-bit PE probe, precision", "85.7% → 96.6%"),
        ("ok", "32-bit PE probe, precision", "85.0% → 98.6%"),
        ("ok", "no-unwind probe, precision", "54–57% → 100%"),
        ("warn", "32-bit PE probe, recall", "80.95%, next"),
    ]),
    10: ("Stripped Go binaries carry<br>their own function list", [
        ("ok", "stripped gofmt (Go 1.27)", "3,228 / 3,228"),
        ("ok", "gofmt false functions", "191 → 0"),
        ("ok", "Go 1.2 to 1.27+, 4 targets", "100% recall"),
        ("warn", "obfuscated pclntab", "not covered"),
    ]),
    11: ("The linker rewrote the first<br>instruction of my functions", [
        ("ok", "gnulib probe, recall", "33.3% → 100%"),
        ("ok", "gnulib probe, precision", "25.0% → 100%"),
        ("ok", "zlib get_crc_table probe", "33.3% → 100%"),
        ("warn", "full AArch64 rerun", "waits for 0.2.0"),
    ]),
    12: ("All 28 false positives were<br>shrink-wrapped functions", [
        ("ok", "clang-O2-nounwind recall", "87.7% → 92.7%"),
        ("ok", "gcc-O2-nounwind recall", "89.6% → 93.4%"),
        ("ok", "mingw32-O2 recall", "89.2% → 95.4%"),
        ("ok", "cfg.sweep (35-binary slice)", "491 / 491"),
    ]),
    13: ("v0.2.0: 99.46% recall and<br>99.79% precision across 4,154 binaries", [
        ("ok", "overall recall (4,154)", "98.2% → 99.5% (#1)"),
        ("ok", "overall precision", "99.1% → 99.8% (#1)"),
        ("ok", "regressions (36 configs)", "0"),
        ("warn", "clang-O2-nounwind recall", "79.9%"),
    ]),
    14: ("Building an IR core with<br>zero new dependencies", [
        ("ok", "new external deps", "0 (forbid unsafe)"),
        ("ok", "Inst & Origin size", "≤ 32 B each (SoA)"),
        ("ok", "fg-ir test suite", "3/3 + 13/13 pass"),
        ("warn", "bugs caught pre-merge", "7, all fixed"),
    ]),
    15: ("Checking an x86 lifter<br>against real silicon", [
        ("ok", "x86-64 ptrace checks", "8,348 (0 miss)"),
        ("ok", "x86-32 ptrace checks", "16 (0.97 s total)"),
        ("ok", "lift libFuzzer runs", "192,838 (0 crash)"),
        ("warn", "silicon & audit catches", "FMA3 NaN, TF + 7"),
    ]),
    16: ("Testing an ARM64 lifter<br>on real Graviton4 silicon", [
        ("ok", "Graviton4 ptrace", "5,728 (1.37 s)"),
        ("ok", "local QEMU trampoline", "5,936 (0.65 s)"),
        ("ok", "lift libFuzzer (60 s)", "60,045 (0 crash)"),
        ("ok", "native ARM64 CI job", "ubuntu-24.04-arm"),
    ]),
    17: ("Braun et al. SSA and what<br>three audits caught", [
        ("ok", "workspace tests", "266 / 266 (49 suites)"),
        ("ok", "compiled fns verified", "224 / 224 (5 targets)"),
        ("ok", "deep CFG chain", "20,000 blocks"),
        ("warn", "audit catches", "write_back, barriers"),
    ]),
    18: ("Cross-checking stack frames against<br>.eh_frame and .pdata", [
        ("ok", "workspace tests", "283 / 283 (50 suites)"),
        ("ok", "stack & ABI targets", "ELF, PE, Go (x86/ARM64)"),
        ("ok", "fg-store cache schema", "v2 (3 new fact kinds)"),
        ("warn", "@fastcall_fn@12 pops", "4 B, not 12 B"),
    ]),
    19: ("9,288 concrete LIR-vs-MIR runs<br>(and why NaN polarity matters)", [
        ("ok", "concrete LIR = MIR", "9,288 / 9,288 (0 diff)"),
        ("ok", "-O0 IR reduction", "-84.5% to -86.6%"),
        ("ok", "-O2 IR reduction", "-62.0% to -78.3%"),
        ("ok", "workspace tests", "292 / 292 (51 suites)"),
    ]),
    20: ("Milestone M2 complete: fulg ir,<br>3.2M insns lifted, and a DCE bug", [
        ("ok", "multi-arch IR stress", "31,114 fns · 99.51% exact"),
        ("ok", "Graviton4 ptrace", "5,728 / 5,728 (1.36 s)"),
        ("ok", "60 s fuzz (lift + ir)", "67,796 + 644 (0 crash)"),
        ("ok", "M1 v0.2.0 CFG diff", "0 lines changed"),
    ]),
    21: ("Building a native Rust + QML GUI<br>foundation (zero Electron, zero C++)", [
        ("ok", "new external deps", "0 (forbid unsafe)"),
        ("ok", "large CFG stress", "1,200 blks · 3 modes"),
        ("ok", "new unit + int tests", "12 + 2 + 15 + 3 pass"),
        ("ok", "workspace + MSRV", "10 crates · Rust 1.88"),
    ]),
    22: ("24 built-in themes and a zero-dep<br>VS Code .vsix importer in Rust", [
        ("ok", "built-in palettes", "24 (18 dark · 6 light)"),
        ("ok", "new external deps", "0 (forbid unsafe)"),
        ("ok", "fg-theme tests", "12 unit + 7 int (0.00 s)"),
        ("ok", "workspace + MSRV", "11 crates · Rust 1.88"),
    ]),
    23: ("A native Rust + QML<br>RE workbench (zero Electron)", [
        ("ok", "hand-written C++", "0 (cxx-qt + Qt Quick 6)"),
        ("ok", "GUI tests & qmllint", "23/23 · 22 QML clean"),
        ("ok", "core crates", "11 · forbid(unsafe)"),
        ("warn", "real-binary catches", "CFG drift + QT_ROOT_DIR"),
    ]),
    24: ("Shipping v0.3.0: Qt 6.8 bundles,<br>$0 diagnostics &amp; link.exe", [
        ("ok", "release assets", "20 signed (5 targets)"),
        ("ok", "Zenodo DOI", "10.5281/zenodo.25819177"),
        ("ok", "diagnostics backend", "$0/mo (CF Worker + D1)"),
        ("warn", "Windows dry-run", "Git Bash hijacked link"),
    ]),
    25: ("Driving my GUI with xdotool<br>across 10 real binaries", [
        ("ok", "10 binaries (→ 21.9 MB)", "0 crash · 0.0% idle CPU"),
        ("ok", "Settings font RSS", "+333 MB → +6.8 MB"),
        ("ok", "warm cache speedup", "bash 1.75× · git 2.26×"),
        ("ok", "GUI tests & stderr", "32/32 · 0 stderr lines"),
    ]),
}


def card(n):
    title, rows = CARDS[n]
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
<div class="top"><span>navedkhan.dev</span><span>Fulgurite, part {n}</span></div>
<h1>{title}</h1><div class="res">{lines}</div></div></body></html>"""


# Diagram: eyebrow, title, then boxes (style, label, note, body html).
DIAGRAM_CSS = """
html,body{margin:0;width:1200px;height:1200px;background:#0b1120;overflow:hidden}
.w{padding:80px;font-family:G;color:#e8ecf3}
.eb{color:#38bdf8;font-weight:600;font-size:26px;letter-spacing:2px}
h1{margin:10px 0 48px;font-size:50px;font-weight:600;line-height:1.15;letter-spacing:-.5px}
.b{border:2px solid #2a3448;background:#111a2e;border-radius:16px;padding:28px 36px}
.l{font-weight:600;font-size:22px;letter-spacing:1.5px;color:#9aa6bb;display:flex;justify-content:space-between;gap:24px}
.l small{font-weight:400;letter-spacing:0;font-size:20px;color:#7d889c;text-align:right}
.m{font-family:GM;font-size:22px;margin-top:16px;line-height:1.75;white-space:pre}
.t{font-size:25px;margin-top:14px;line-height:1.4}.t small{display:block;font-size:20px;margin-top:6px;opacity:.85}
.arrow{height:50px;display:flex;justify-content:center;align-items:center;color:#8a96ab;font-size:30px}
.gap{height:22px}
.blue{border-color:#0ea5e9;background:#0f2a3a}.blue .l{color:#7dd3fc}
.green{border-color:#34d399;background:#0f2f23}.green .l{color:#6ee7b7}
.amb{border-color:#f59e0b;background:#2a1f0b}.amb .l{color:#fbbf24}.amb small{color:#fcd34d}
.c{color:#4ade80}.s{color:#7dd3fc}.wk{color:#fbbf24}.d{color:#7d889c}.x{color:#f87171}
"""

DIAGRAMS = {
    2: ("provenance", "Every answer says<br>which bytes it came from", [
        ("blue", "FULG INFO /BIN/TRUE", "real output, abridged",
         'm', 'Type    PIE executable  (e_type DYN)  <span class="s">@0x10..0x11</span>\n'
              'Entry   0x2590                        <span class="s">@0x18..0x1f</span>\n'
              'NX      yes  PT_GNU_STACK flags RW-   <span class="s">@0x31c..0x31f</span>'),
        ("arrow",),
        ("plain", "CHECKED AGAINST", "on every test run",
         'm', 'ELF   readelf, checksec      <span class="c">relocations 4,936 / 4,936</span>\n'
              'PE    llvm-readobj, objdump  <span class="c">62 files</span>\n'
              'bad   hostile + mutated      <span class="c">load or fail cleanly</span>'),
        ("arrow",),
        ("amb", "THE BUG MY MACHINE COULDN'T SHOW", "",
         't', 'A retained section is <code>R</code> on a GNU file and <code>o</code> on a System V one. '
              'Fulgurite always printed <code>R</code>.'
              '<small>No file on my machine had one. Ubuntu\'s /bin/cat does, so CI caught it.</small>'),
    ]),
    3: ("generated", "The ARM64 decoder<br>is generated, then checked", [
        ("plain", "ARM'S MACHINE-READABLE SPECIFICATION", "JSON and the A64 XML",
         'm', 'encodings, fields, aliases, decode pseudocode'),
        ("arrow",),
        ("blue", "TOOLS/ARM64/GEN.PY", "writes Rust tables",
         'm', '<span class="c">4,393</span> encodings   <span class="c">314</span> aliases\n'
              '<span class="c">1,800</span> UNDEFINED / UNPREDICTABLE checks'),
        ("arrow",),
        ("green", "EVERY 32-BIT WORD", "4,294,967,296 words",
         'm', 'compared with LLVM 23 and GNU binutils 2.47\n'
              '99.70%  same text, or both invalid\n'
              'rest    in a category checked against the spec'),
        ("arrow",),
        ("amb", "WHAT IT FOUND", "",
         't', '4,357 words nothing explained: real bugs, all fixed, then 0.'
              '<small>Encodings newer than the spec (37) are left out, not guessed.</small>'),
    ]),
    4: ("oracles", "Every piece is compared<br>with a tool people trust", [
        ("plain", "WHAT", "AGAINST · HOW MUCH",
         'm', 'ELF loader     readelf, checksec   <span class="c">4,936 relocations</span>\n'
              'PE loader      llvm-readobj        <span class="c">62 files</span>\n'
              'x86 decoder    objdump             <span class="c">4,996,181 instructions</span>\n'
              'ARM64 decoder  LLVM, binutils      <span class="c">all 2³² words</span>\n'
              'unwind tables  readelf             <span class="c">265,111 FDEs</span>\n'
              'xrefs          the linker\'s record <span class="c">10 builds</span>'),
        ("arrow",),
        ("blue", "THE RULE", "",
         't', 'Every difference is either explained and listed, or it is a failure.'
              '<small>Where objdump and the CPU disagree, Fulgurite follows the CPU, and only those documented cases pass.</small>'),
        ("arrow",),
        ("amb", "THE FIRST ORACLE", "",
         't', 'Held all of objdump\'s output in memory: several GB on a 172 MB library, and my machine froze.'
              '<small>Now streamed, line by line: 94 MB peak.</small>'),
    ]),
    5: ("facts", "A claim can't exist<br>without its evidence", [
        ("blue", "ONE FACT", "fulg functions --json, stripped /bin/true",
         'm', 'claim       a function starts at 0x25f0\n'
              'status      inferred\n'
              'confidence  <span class="wk">0.76, weak</span>\n'
              'found by    cfg.tailcalls\n'
              'evidence    jump from 0x2684 in the function\n'
              '            at 0x2680 leaves it'),
        ("arrow",),
        ("plain", "WHAT FOLLOWS FROM THAT", "",
         't', 'Change an input and only what depends on it is recomputed. '
              'Reject a claim and it stays rejected.'),
        ("gap",),
        ("amb", "RULES I MEASURED AND THREW AWAY", "5",
         'm', '<span class="x">✗</span> an FDE reached by a jump is a split-off part\n'
              '<span class="x">✗</span> a jump out of the caller\'s FDE is a tail call\n'
              '<span class="x">✗</span> a backward jump before the entry is a tail call\n'
              '<span class="x">✗</span> a thunk is at most two instructions\n'
              '<span class="x">✗</span> any lea of code is a function pointer'),
    ]),
    6: ("workflow", "How a change reaches main", [
        ("plain", "A BRANCH", "type/short-description",
         'm', 'fix/readelf-flags   docs/repo-url   ci/pr-bot'),
        ("arrow",),
        ("blue", "A PULL REQUEST, THREE REQUIRED CHECKS", "",
         'm', '<span class="c">✓</span> fmt, clippy, test, layers\n'
              '<span class="c">✓</span> minimum supported Rust (1.88)\n'
              '<span class="c">✓</span> branch name and attribution'),
        ("arrow",),
        ("green", "SQUASH AND MERGE", "",
         't', 'One signed commit per change, linear history, no force-push.'
              '<small>Release tags (v*) can never be moved or deleted.</small>'),
        ("arrow",),
        ("amb", "v0.1.0", "not yet",
         't', 'Ships when one specific job is declared, and benchmarked against existing tools.'
              '<small>Signed binaries, archived with a DOI on Zenodo.</small>'),
    ]),
    7: ("results", "Function starts found,<br>4,154 binaries", [
        ("blue", "ALL BINARIES", "recall · precision",
         'm', 'fulgurite     <span class="c">98.17%</span>   <span class="c">99.09%</span>\n'
              'binary ninja  97.69%   91.94%\n'
              'angr          <span class="c">98.52%</span>   72.33%\n'
              'ghidra        63.42%   98.09%\n'
              'rizin         57.20%   97.30%'),
        ("gap",),
        ("green", "M1 GATE: GCC AND CLANG -O2", "308 binaries",
         'm', 'fulgurite     <span class="c">99.96%</span>   99.99%\n'
              'binary ninja  97.38%   94.30%\n'
              'angr          99.35%   88.54%\n'
              'ghidra        49.81%   96.97%\n'
              'rizin         48.36%   <span class="c">100.00%</span>'),
        ("gap",),
        ("amb", "WHERE FULGURITE LOSES", "",
         'm', 'no unwind tables   <span class="wk">66–72%</span>  others up to 99%\n'
              'Go                 <span class="wk">89–91%</span>  others up to 100%\n'
              '32-bit Windows     <span class="wk">91% · 76%</span> precision lowest'),
    ]),
    8: ("release", "From a tag to a citable release", [
        ("plain", "CHECK", "git tag -s v0.1.0",
         't', 'The tag matches the code\'s version; the changelog section becomes the notes.'),
        ("arrow",),
        ("blue", "FIVE BUILDS", "each run where it was built",
         'm', '<span class="c">✓</span> linux x86-64, static     ubuntu x86-64\n'
              '<span class="c">✓</span> linux aarch64, static    ubuntu arm\n'
              '<span class="c">✓</span> macos apple silicon      macos arm\n'
              '<span class="c">✓</span> macos intel              macos intel\n'
              '<span class="c">✓</span> windows x86-64           windows server'),
        ("arrow",),
        ("green", "SIGN AND PUBLISH", "only if all five passed",
         'm', 'SHA256SUMS       checksums\n'
              '.sigstore.json   cosign, no key: release.yml @ v0.1.0\n'
              'attestation      which run, which commit'),
        ("arrow",),
        ("amb", "ZENODO", "archives every published release",
         't', 'DOI 10.5281/zenodo.25066194, permanent. Pre-releases count too.'),
    ]),
    9: ("tables", "Keeping internal jump targets<br>inside their function", [
        ("amb", "WHY PRECISION DROPPED IN 0.1.0", "Lua & switch loops",
         'm', 'PE .pdata        ignored by unwind_ranges  → 360 Lua labels\n'
              'reloc pointers   scanned before main CFG   → disptab beat owner\n'
              '32-bit x86       switch bound spilled      → reload lost bound'),
        ("arrow",),
        ("blue", "FOUR FIXES IN CFG RECOVERY", "PR #31",
         'm', '<span class="c">✓</span> .pdata exception ranges block interior pointer promotion\n'
              '<span class="c">✓</span> code pointers settle before relocated data arrays\n'
              '<span class="c">✓</span> indexed dispatch tables verified against owning function\n'
              '<span class="c">✓</span> frame-slot [rsp/rbp + disp] spills preserve switch bounds'),
        ("arrow",),
        ("green", "LOCAL PROBE: COMPUTED-GOTO VM + SPILLED SWITCH", "precision",
         'm', 'mingw64 -O2     85.71% → <span class="c">96.55%</span>   (100.00% recall)\n'
              'mingw32 -O2     85.00% → <span class="c">98.55%</span>   (<span class="wk">80.95%</span> recall)\n'
              'gcc/clang -O2   54.17% / 56.52% → <span class="c">100.00%</span>  (no unwind)'),
    ]),
    10: ("pclntab", "Reading Go's runtime table,<br>and two traps inside Go code", [
        ("blue", "FG-LOADER: GO 1.2 TO 1.27+ PCLNTAB", "ELF & PE, stripped or sectionless",
         'm', 'magics    0xfffffffb · 0xfffffffa · 0xfffffff0 · 0xfffffff1\n'
              'Go 1.26+  pcHeader.textStart is 0 → read runtime.moduledata\n'
              'output    SeedKind::GoPclntab + names, 5 tested anomaly codes'),
        ("arrow",),
        ("amb", "WHY 37 FALSE FUNCTIONS REMAINED ON 386", "",
         't', '36 were real CALL instructions — straight into the middle of '
              '<code>runtime.duffzero</code> (Duff\'s device). The 37th was zero padding '
              '(<code>00 00</code>) read as x86 <code>add [eax], al</code>.'
              '<small>Calls strictly inside a Go pclntab range now stay xrefs, not new functions.</small>'),
        ("arrow",),
        ("green", "STRIPPED GO BINARIES, MEASURED AGAINST SYMBOLS", "recall · precision",
         'm', 'gofmt (Go 1.27.5)   <span class="c">100.00%</span>   <span class="c">100.00%</span>   3,228 / 3,228 (191 → 0)\n'
              'linux amd64 · 386   <span class="c">100.00%</span>   <span class="c">100.00%</span>   1,798 &amp; 1,824, 0 extra\n'
              'linux arm64         <span class="c">100.00%</span>   <span class="c">100.00%</span>   1,759 / 1,759, 0 extra\n'
              'windows amd64 PE    <span class="c">100.00%</span>    99.95%   1,888 / 1,888, 1 extra'),
    ]),
    11: ("relaxed", "When the linker edits<br>the first instruction", [
        ("blue", "WHAT ld.lld DOES TO A FRAMELESS FUNCTION", "AArch64, within ±1 MiB",
         'm', 'compiled   adrp x0, sym ; add x0, x0, :lo12:sym\n'
              'linked     <span class="s">nop</span> ; adr x0, sym        <span class="d">← at func + 0</span>'),
        ("arrow",),
        ("amb", "WHY EVERY -O0 BINARY LOST THE SAME FUNCTIONS", "",
         't', 'Fulgurite skipped leading <code>nop</code>s at an FDE start, so the function '
              'was recorded at <code>+4</code>. That is one miss and one extra, and a '
              'second <code>+4</code> copy appeared inside functions already called.'
              '<small>Now an FDE whose start is already known is never shifted.</small>'),
        ("arrow",),
        ("green", "LOCAL AARCH64 PROBES (CLANG + LD.LLD)", "recall · precision",
         'm', 'gnulib.c            <span class="wk">33.33%</span>  <span class="wk">25.00%</span>  →  <span class="c">100.00%</span>  <span class="c">100.00%</span>\n'
              'zlib get_crc_table  <span class="wk">33.33%</span>  <span class="wk">33.33%</span>  →  <span class="c">100.00%</span>  <span class="c">100.00%</span>'),
    ]),
    12: ("sweep", "Recovering unwindless code<br>without chasing prologues", [
        ("amb", "FIRST RUN: 28 FALSE POSITIVES", "463 / 491 (94.30%)",
         't', 'Every single false positive was shrink-wrapped: an early-exit check '
              '<code>if (!p) return 0;</code> placed before the prologue. The gap sweep '
              'found <code>push rbp; mov rbp, rsp</code> after the padding.'
              '<small>Backtracking forward branches turned 28/28 into true entries (30/30).</small>'),
        ("arrow",),
        ("blue", "GUARDS &amp; CALIBRATION", "feat/nounwind-recovery",
         'm', '<span class="c">✓</span> CRT FDE trap     skip if ≥50% .eh_frame, not !empty\n'
              '<span class="c">✓</span> tail calls       epilogue + 0–3 arg insns (0 FPs)\n'
              '<span class="x">✗</span> push rax         dropped after measuring 8/9 (88.9%)'),
        ("arrow",),
        ("green", "LOCAL 35-BINARY SLICE (ZLIB, BZIP2, LUA, SQLITE)", "recall · sweep",
         'm', 'clang-O2-nounwind   87.69% → <span class="c">92.70%</span>   136 / 136\n'
              'gcc-O2-nounwind     89.56% → <span class="c">93.36%</span>   105 / 105\n'
              'mingw32-O2          89.20% → <span class="c">95.43%</span>   250 / 250\n'
              'gcc-O2 / clang-O2   unchanged           <span class="d">0 / 0 emitted</span>'),
    ]),
    13: ("benchmark", "v0.2.0: 4,154 stripped binaries,<br>five tools, zero regressions", [
        ("blue", "ALL 4,154 BINARIES (1,219,006 FUNCTIONS)", "recall · precision",
         'm', 'fulgurite     <span class="c">99.46%</span>   <span class="c">99.79%</span>   <span class="d">0 errors</span>\n'
              'binary ninja  97.70%   91.90%   <span class="d">0 errors</span>\n'
              'angr          98.52%   72.30%   <span class="wk">2 errors</span>\n'
              'ghidra        63.47%   98.09%   <span class="d">0 errors</span>\n'
              'rizin         57.17%   97.18%   <span class="d">0 errors</span>'),
        ("gap",),
        ("green", "WHAT THE FOUR PRS MOVED (v0.1.0 → v0.2.0)", "recall · precision",
         'm', 'go-arm64           90.91% → <span class="c">100.00%</span>   80.98% → <span class="c">100.00%</span>\n'
              'aarch64-clang-O2   97.06% → <span class="c">100.00%</span>   95.80% → <span class="c">100.00%</span>\n'
              'gcc-O2-nounwind    72.14% → <span class="c"> 98.60%</span>   99.05% → <span class="c"> 99.88%</span>\n'
              'mingw64-O2         99.70% → <span class="c"> 99.91%</span>   94.19% → <span class="c"> 98.98%</span>'),
        ("gap",),
        ("amb", "STILL BEHIND", "honest gaps left for M2+",
         'm', 'clang-O2-nounwind  <span class="wk">79.89% recall</span>     <span class="d">vs BN 95.36%, angr 97.76%</span>\n'
              'mingw32-O2         <span class="wk">81.75% precision</span>  <span class="d">vs BN 90.82%, Ghidra 99.63%</span>'),
    ]),
    14: ("ircore", "A compact, host-independent<br>IR core (PR #38)", [
        ("blue", "FG-IR · LAYER 1 · ZERO NEW DEPS", "#![forbid(unsafe_code)]",
         'm', 'arena.rs     SoA insts[] / origins[]  <span class="c">≤ 32 B each</span> (2 B PassIdx)\n'
              'storage.rs   dense 0..N slots         <span class="c">O(1)</span> slot_table fast path\n'
              'op.rs        integer, flags, IEEE FP  explicit NaN / Round / CvtMode\n'
              'pass.rs      IrPass&lt;Ctx&gt;              layer-clean, zero-alloc log'),
        ("arrow",),
        ("green", "VERIFIER &amp; CONCRETE EVALUATOR", "3/3 unit · 13/13 integration",
         'm', 'eval.rs      per-bit undef · 4 KiB PagedMemory · total 128-bit div\n'
              'format.rs    canonical flat + human folding mode\n'
              'verify.rs    SoA bounds, widths, terminators, tier/Phi rules'),
        ("arrow",),
        ("amb", "SEVEN BUGS CAUGHT BEFORE MERGE", "pre-merge audit",
         'm', '<span class="x">✗</span> 128-bit min_signed panic     <span class="x">✗</span> human folded Read past Write\n'
              '<span class="x">✗</span> dead-flag cross-block drop   <span class="x">✗</span> O(N) RegisterFile::slot_of\n'
              '<span class="x">✗</span> O(blocks × insts) alloc      <span class="x">✗</span> stale state.vals &amp; verifier\n'
              '<span class="x">✗</span> Load / Phi marked pure'),
    ]),
    15: ("x86oracle", "Checking x86-64 / x86-32<br>against real Intel silicon", [
        ("blue", "FG-ARCH-X86 LIFTER (PR #39)", "zero-INFO hot path",
         'm', 'dispatch     iced_x86::Mnemonic  →  <span class="c">no heap alloc</span> on fast path\n'
              'coverage     int, flags, shifts, atomics, rep, BMI1/2, ADX, SSE, FMA3\n'
              'fallbacks    upfront validation  →  strictly 1 Op::Intrinsic node'),
        ("arrow",),
        ("green", "PERSISTENT C PTRACE ORACLE", "0 unsafe in Rust · 0.97 s",
         'm', 'x86-64 (features=0xff)   <span class="c">8,348 / 8,348</span>   0 mismatches\n'
              'x86-32 (gcc -m32)        <span class="c">   16 /    16</span>   0 mismatches\n'
              'libFuzzer lift target    <span class="c">192,838 runs</span>    0 crashes'),
        ("arrow",),
        ("amb", "WHAT HARDWARE, FUZZING &amp; AUDIT CAUGHT", "",
         'm', 'FMA3 NaNs   <span class="s">132/213/231</span> port order, no sign flip on vfnmadd/vfnmsub\n'
              'pushfq      TF bit masked 0 instead of Undef (<span class="wk">!0x0DD7 → !0x0CD7</span>)\n'
              '66 ff d4    call sp in 32-bit emitted 16-bit indirect target\n'
              'audit (7)   fallback leaks, vcmpss 8..31, cmpxchg/bsf, 0x67, FLAG_MASK'),
    ]),
    16: ("arm64oracle", "Verified on real Graviton4<br>silicon and local QEMU", [
        ("blue", "FG-ARCH-ARM64 + OP::FROUND (PR #40)", "Inst ≤ 32 B",
         'm', 'dispatch     bitfield decoder, zero alloc on fast path\n'
              'coverage     int, bitfields, NZCV, PAC, pairs, LSE, scalar FP, float2fix\n'
              'tables       64 regs, [u16; 64] slot_table, 3 calling conventions'),
        ("arrow",),
        ("green", "DUAL-MODE C ORACLE &amp; FUZZER", "0 mismatches",
         'm', 'AWS Graviton4 (ptrace)      <span class="c">5,728 / 5,728</span>   1.37 s  <span class="d">0x800000000000003d</span>\n'
              'local QEMU (trampoline)     <span class="c">5,936 / 5,936</span>   0.65 s  <span class="d">features=0x3f</span>\n'
              'libFuzzer lift (60 s)       <span class="c">60,045 runs</span>     0 crashes\n'
              'CI native job               <span class="s">ubuntu-24.04-arm</span>  (FG_ARM64_REQUIRE_PTRACE=1)'),
        ("arrow",),
        ("amb", "QUIRKS &amp; 4 AUDIT FIXES", "3 metadata items deferred → Step 4",
         'm', '<span class="wk">!</span> QEMU 11.2.0 SME SVE_MAGIC breaks rt_sigreturn (-cpu max,sve=off,sme=off)\n'
              '<span class="x">✗</span> lift_ldstpair whitelist (STGP/LSUI)   <span class="x">✗</span> RET Xn (rn ≠ 30)\n'
              '<span class="x">✗</span> ldapstl width bit (w&gt;&gt;30 == 3)        <span class="x">✗</span> PACIASP/PACIBSP sp arg'),
    ]),
    17: ("ssa", "Single-arena lifting and<br>iterative Braun et al. SSA", [
        ("blue", "PIPELINE (PR #41 · FEAT/M2-SSA-LIFT)", "0 new deps · Inst ≤ 32 B",
         'm', 'ExecImage → Arch::lift_block → micro-block flatten → Op::Switch\n'
              '→ iterative Braun SSA + Tarjan SCC §3.2 → compact → verify_ssa\n'
              'policies: CallEffect &amp; ExitLiveOut (Conservative now, Abi ready)'),
        ("arrow",),
        ("green", "224 / 224 COMPILED FUNCTIONS VERIFIED", "24 SCC phis removed",
         'm', 'x86_64-O0   17 fns ·  37 phis · 7 SCC   <span class="c">bit-exact LIR = SSA</span>\n'
              'x86_64-O2   18 fns ·  41 phis · 6 SCC   <span class="c">bit-exact LIR = SSA</span>\n'
              'aarch64-O2  21 fns ·  23 phis · 0 SCC   <span class="c">bit-exact LIR = SSA</span>\n'
              'pe64 / pe32 85 &amp; 83 fns · 1,316 phis · 11 SCC · 266/266 tests'),
        ("arrow",),
        ("amb", "CAUGHT BY THREE PRE-MERGE AUDITS", "",
         'm', '<span class="x">✗</span> cfg::Image::new per function   <span class="x">✗</span> cond tail-call exit writes\n'
              '<span class="x">✗</span> read_variable recursion (20k)  <span class="x">✗</span> malformed-CFG intersect panic\n'
              '<span class="x">✗</span> FinishPhi write_back clobber   <span class="x">✗</span> barrier restore dropped Write'),
    ]),
    18: ("stackabi", "Whole-SSA stack tracking,<br>CFA checks, and ABI lowering", [
        ("blue", "PIPELINE (FEAT/M2-STACK-ABI)", "0 new deps · Inst ≤ 32 B",
         'm', 'detect_convention → PerSite SSA + SsaRegTrace → lower_calls\n'
              '→ whole-SSA StackVal + .eh_frame/.pdata CFA → prune_dead_ssa\n'
              '→ CallingConv + StackFrame + StackSlot facts (fg-store v2)'),
        ("arrow",),
        ("green", "VERIFIED ACROSS ELF, PE &amp; GO", "283 / 283 tests (50 suites)",
         'm', 'ELF x86_64/x86_32/AArch64  <span class="c">EhFrameCfi O(log F)</span>  DW_CFA_* eval\n'
              'PE  x64 / x86-32 / ARM64   <span class="c">X64Unwind · Packed · .xdata opcodes</span>\n'
              'Go  amd64 &amp; arm64          <span class="c">go-abi-internal</span>  via .gopclntab\n'
              'CallData args/rets/sp_val  <span class="c">eval_function</span>  LIR = lowered SSA'),
        ("arrow",),
        ("amb", "CAUGHT BY TESTING &amp; AUDITS", "24 real fixes before merge",
         'm', '<span class="x">✗</span> @fastcall_fn@12 pops 4 B, not 12  <span class="x">✗</span> pop ebp; ret vs ret imm16\n'
              '<span class="x">✗</span> frameless ARM64 leaf sp=Bottom    <span class="x">✗</span> .eh_frame_hdr O(F²) miss\n'
              '<span class="x">✗</span> coalesced ARM64 -funwind-tables   <span class="x">✗</span> paciasp fake entry Params'),
    ]),
    19: ("mirsccp", "MIR stack promotion, flag folding,<br>SCCP, and concrete equivalence", [
        ("blue", "MIR PIPELINE (PR #44 · FEAT/M2-MIR-SCCP)", "0 new deps · eval_pure_op",
         'm', 'mir.stack_promote (Braun + Tarjan) → 2× (mir.flag_fold → mir.sccp)\n'
              '→ mir.dce + compact  (plus --tier mir --no-ssa &amp; ExplainLog)\n'
              'RodataImage folds non-relocated R &amp;&amp; !W loads (16 B reloc guard)'),
        ("arrow",),
        ("green", "9,288 CONCRETE LIR = MIR EXECUTIONS", "43 fns × 216 inputs · 0 diff",
         'm', 'x86_64-O0   2,530 → 393 insts  <span class="c">-84.5%</span>  40 slots · 237 folds\n'
              'x86_64-O2   1,145 → 320 insts  <span class="c">-72.1%</span>   1 slot  ·  55 folds\n'
              'aarch64-O2    600 → 228 insts  <span class="c">-62.0%</span>   1 slot  ·  62 folds\n'
              'pe64-O0/O2  -86.6% / -73.8%  ·  x86_32-O2 <span class="c">-78.3%</span> · 292/292 tests'),
        ("arrow",),
        ("amb", "REAL EDGE CASES THAT MATTERED", "",
         'm', '<span class="s">ARM64</span> SUBS/CMP = AddWithCarry(a, ~b, 1), not Op::Sub\n'
              '<span class="wk">NaN</span>   x86 ja/jae → FCmp(Gt/Ge); jb (uno|lt) NEVER → FCmp(Lt)\n'
              '<span class="s">SSE</span>   unwrap Trunc(Concat(_, lo)) before SCCP avoids lane poison\n'
              '<span class="wk">SSA</span>   move folded Op::Phi consts after remaining block-head phis'),
    ]),
    20: ("m2exit", "Milestone M2 complete: fulg ir,<br>invariant fuzzing &amp; silicon checks", [
        ("blue", "FG-SERVICE::IR + FULG IR (STEP 7)", "O(1) peak IR RAM · OnceLock CFG",
         'm', 'fulg ir &lt;FILE&gt; [&lt;WHAT&gt; | --all] [--tier mir|lir] [--ssa|--no-ssa]\n'
              '  [--fold] [--origins] [--explain] [--stack] [--json] (v1 schema)\n'
              'PLT/Go + 1-hop callee summaries · &lt;symbol&gt; calls · AmbiguousName'),
        ("arrow",),
        ("green", "M2 EXIT VERIFICATION", "0 lines changed in M1 v0.2.0 CFG",
         'm', '33-bin IR stress   <span class="c">31,114 fns · 3,236,600 insns</span>  <span class="c">99.51% exact</span> (75.6 s)\n'
              'Graviton4 ptrace   <span class="c"> 5,728 / 5,728</span> (1.36 s) · QEMU <span class="c">5,936</span> · x86 OK\n'
              '60 s libFuzzer     <span class="c">67,796 lift</span> + <span class="c">644 ir_pipeline</span> (0 crashes)\n'
              'workspace CI       <span class="c">297 / 297</span> (+5 regressions) · MSRV 1.88 · 0 deps'),
        ("arrow",),
        ("amb", "CAUGHT BY JSON, FUZZING &amp; AUDIT", "fixed before merge",
         'm', '<span class="x">✗</span> fuzzer #320: mir.dce dropped pure Op::Intrinsic, stranding Write\n'
              '<span class="x">✗</span> serde internal-tag fail on Storage/VaSpan/JumpTarget/CallTarget\n'
              '<span class="x">✗</span> 6 audit fixes: stripped names, post-SCCP block_sp, ANSI sanitize'),
    ]),
    21: ("guifoundation", "GUI v1 Step 1: MVCC Session,<br>3-mode CFG layout &amp; user edits", [
        ("blue", "NATIVE STACK (RUST + QML · CXX-QT 0.10)", "0 Electron · 0 C++ glue",
         'm', 'gui/ (standalone Qt Quick 6.12) → fg-service (MVCC Send + Sync)\n'
              '  Arc&lt;(FactStore, Cfg)&gt; + cached Arc&lt;Xrefs&gt; + lazy Sha256\n'
              '  virtualized disasm_window · loader-truth hex_slice (.bss aware)'),
        ("arrow",),
        ("green", "3-MODE SUGIYAMA CFG &amp; PERSISTENCE", "0 new deps · forbid(unsafe)",
         'm', 'graph_layout.rs  <span class="c">Auto Neighborhood</span> (&gt;1k blks) · <span class="c">Fast</span> · <span class="c">Full + Cancel</span>\n'
              'cfg::project     <span class="c">1-pass rebuild</span> after cache load or Status::Rejected\n'
              'strings.rs       <span class="c">ASCII + UTF-16LE/BE</span> over mapped segments + xrefs\n'
              'user_layer.rs    <span class="c">atomic VA-sorted JSONL</span> + SQLite (~/.local/share)'),
        ("arrow",),
        ("amb", "VERIFIED &amp; CAUGHT BEFORE MERGE", "merged to main (3a24bc9)",
         'm', '<span class="c">✓</span> 1,200-block stress test · fg-core 12/12 · fg-analysis 15/15\n'
              '<span class="c">✓</span> fg-store 2/2 · gui_foundation 3/3 · 10 crates · MSRV 1.88\n'
              '<span class="x">✗</span> cfg::recover Inserted::Unchanged guard stops MAX_ROUNDS spin'),
    ]),
    22: ("themes", "Layer 0 fg-theme: 24 palettes,<br>pure-Rust .vsix &amp; WCAG guard", [
        ("blue", "FG-THEME (LAYER 0 · FEAT/GUI-THEMES)", "0 new deps · forbid(unsafe)",
         'm', '24 built-ins (18 dark, 6 light) · 37 semantic RE syntax/UI tokens\n'
              'Color: to_css_hex (#rrggbbaa) + to_qt_hex (#aarrggbb for QML)\n'
              'HTTPS transport stays in gui/ (Step 3) → CLI &amp; MSRV stay lean'),
        ("arrow",),
        ("green", "PURE-RUST .VSIX + JSONC + WCAG 2.1", "12 unit + 7 int (0.00 s)",
         'm', 'zip.rs      <span class="c">Stored + Fixed/Dynamic Inflate</span> · bit-3 descriptors · CRC-32\n'
              'caps        <span class="c">32 MiB</span> zip · <span class="c">1024</span> files · <span class="c">4 MiB</span>/entry · <span class="c">16 MiB</span> total\n'
              'vscode.rs   <span class="c">string-safe JSONC</span> · include cycle/depth-8 · TextMate map\n'
              'contrast.rs <span class="c">WCAG 2.1 (0.04045)</span> · HSL lightness repair (&gt;= 4.5:1)'),
        ("arrow",),
        ("amb", "SECURITY &amp; STORAGE GUARANTEES", "11 crates · MSRV 1.88",
         'm', '<span class="c">✓</span> 34 B → 16 KiB RLE zip bomb aborted cleanly at output cap\n'
              '<span class="c">✓</span> Open VSX allowlist blocks http://, file://, @ userinfo, IPs\n'
              '<span class="c">✓</span> atomic XDG ThemeRegistry (~/.local/share/fulgurite/themes)'),
    ]),
    23: ("workbench", "Native Rust + QML workbench<br>(GUI Steps 3–6, PRs #48–#52)", [
        ("blue", "4-ZONE WORKBENCH (CXX-QT 0.10 · QT QUICK 6)", "0 C++ files · 0 Electron",
         'm', 'Functions  Disasm (Intel/AT&amp;T) ↔ LIR/MIR (SSA/Fold) ↔ 1 KiB Hex\n'
              'Xrefs      O(log N + K) IN/OUT · Facts &amp; Evidence + Stack Frame\n'
              'Live edits Rename (N) · Comment (;) · sticky Reject · SQLite/JSONL'),
        ("arrow",),
        ("green", "GPU CFG GRAPH + OVERVIEW &amp; KEYBINDS", "23/23 tests · 22 QML clean",
         'm', 'CFG Graph  <span class="c">Shape.CurveRenderer</span> · 5 PathSvg layers · GraphWorker\n'
              '&gt;1k blocks <span class="c">Neighborhood</span> · <span class="c">Fast</span> · cancellable <span class="c">Full</span> + minimap\n'
              'Overview   Checksec + 1-click Hex offsets · RWX · Strings/Symbols\n'
              'Presets    Fulgurite · IDA-like · Binja-like · Ghidra-like'),
        ("arrow",),
        ("amb", "REAL CATCHES FIXED BEFORE MERGE", "Linux Qt6 6.8.3 CI green",
         'm', '<span class="x">✗</span> 828-blk addr2line CFG drifted right → O(k) cluster centering\n'
              '<span class="x">✗</span> CI /bin/qmllint missing → install-qt-action uses QT_ROOT_DIR'),
    ]),
    24: ("v030", "v0.3.0: 5 desktop targets,<br>$0 diagnostics &amp; link.exe", [
        ("blue", "20 SIGNED ASSETS ACROSS 5 TARGETS (17m17s)", "DOI 10.5281/zenodo.25819177",
         'm', 'Linux x86-64 &amp; ARM64   <span class="c">.deb</span> · <span class="c">.rpm (dnf)</span> · <span class="c">.tar.gz</span> (Qt 6.8.3)\n'
              'macOS ARM64 &amp; Intel    <span class="c">.tar.gz</span> (.app) · Windows x64 <span class="c">.zip</span>\n'
              'Policy: GUI public (fulgurite) · CLI moved to private licensed repo'),
        ("arrow",),
        ("green", "$0/MO ZERO-PII CONFIDENCE DIAGNOSTICS", "stats.navedkhan.dev/report",
         'm', 'Payload    binary_sha256 + confidence/pass histograms + Reject/Rename\n'
              'Privacy    0 machine/OS/IP/path/symbol/string PII · coarse YYYY-MM-DD\n'
              'Pipeline   CF Worker + D1 Free → 02:00 UTC NDJSON → private repo'),
        ("arrow",),
        ("amb", "TWO CATCHES BEFORE TAGGING", "workflow_dispatch dry run",
         'm', '<span class="x">✗</span> windows-2025 bash put Git /usr/bin/link ahead of MSVC link.exe\n'
              '  <span class="c">→</span> fixed with shell: pwsh + fail-fast: false (5/5 green)\n'
              '<span class="x">✗</span> CF D1 rejected @param (Error 1101) → positional ?1..?15 fixed it'),
    ]),
    25: ("guibench", "10-binary xdotool benchmark<br>&amp; 5 Qt Quick 6 fixes (v0.3.1)", [
        ("blue", "XVFB + XDOTOOL BENCHMARK (10 REAL BINARIES)", "0 crash · 0.0% idle CPU",
         'm', 'a64.elf (0.9 KB)        4.21 s   297.9 MB   Graph 403 ms\n'
              'bash (1.17 MB, 1,796)   7.14 s → <span class="c">4.09 s warm (1.75×)</span>  477.9 MB\n'
              'Go PE64 (3.67 MB)       <span class="c">3.94 s</span>   379.3 MB   3,373 Go fns\n'
              'git (4.91 MB, 5,367)   16.41 s → <span class="c">7.27 s warm (2.26×)</span>  440.1 MB\n'
              'fulgurite (21.93 MB)   37.87 s   826.7 MB   Graph 604 ms'),
        ("arrow",),
        ("green", "5 REAL BUGS CAUGHT &amp; FIXED FOR v0.3.1", "32/32 tests · 0 stderr",
         'm', 'Settings font RSS   <span class="wk">+333 MB</span> → <span class="c">+6.8 MB</span>  (fc-list :mono + lazy)\n'
              'CFG wheel zoom      <span class="wk">0 px</span> → <span class="c">25,948 px</span>   (WheelHandler mask)\n'
              'Zoomed IR overlap   <span class="c">clip: true</span> + Layout.minimumWidth: 0\n'
              'TopBar / Linux UI   Settings visible · no dup title · 0 warnings'),
    ]),
}


def diagram(n):
    name, title, boxes = DIAGRAMS[n]
    out = []
    for b in boxes:
        if b[0] in ("arrow", "gap"):
            out.append('<div class="arrow">↓</div>' if b[0] == "arrow" else '<div class="gap"></div>')
            continue
        style, label, note, kind, body = b
        out.append(f'<div class="b {style}"><div class="l">{label}<small>{note}</small></div>'
                   f'<div class="{kind}">{body}</div></div>')
    return name, f"""<!doctype html><html><head><meta charset="utf-8"><style>{FACES}{DIAGRAM_CSS}
code{{font-family:GM;font-size:.92em}}</style></head><body><div class="w">
<div class="eb">FULGURITE · PART {n}</div><h1>{title}</h1>{''.join(out)}</div></body></html>"""


def render(src, png, h):
    subprocess.run([BROWSER, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--allow-file-access-from-files", "--force-device-scale-factor=1",
                    f"--window-size=1200,{h}", f"--screenshot={png}", src.as_uri()],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(png.name)


def main():
    parts = [int(a) for a in sys.argv[1:]] or sorted(CARDS)
    for n in parts:
        src = HERE / f"{n}-card.html"
        src.write_text(card(n))
        render(src, IMAGES / f"fulgurite-{n}-card.png", 630)
        if n in DIAGRAMS:
            name, page = diagram(n)
            src = HERE / f"{n}-{name}.html"
            src.write_text(page)
        else:
            name, src = "confidence", HERE / "1-confidence.html"
        render(src, IMAGES / f"fulgurite-{n}-{name}.png", 1200)


if __name__ == "__main__":
    main()
