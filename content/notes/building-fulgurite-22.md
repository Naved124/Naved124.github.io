---
title: "Building fulgurite, part 22: 24 built-in themes and a zero-dependency VS Code .vsix importer (with its own RFC 1951 Inflate)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - rust
  - gui
  - security
  - vscode
description: "GUI v1 step 2 (feat/gui-themes): Layer 0 fg-theme crate with 24 built-in dark and light palettes, exact WCAG 2.1 contrast repair, pure-Rust ZIP + RFC 1951 Inflate + CRC-32 .vsix reader, string-safe JSONC + recursive include importer, Open VSX SSRF-safe allowlist, and atomic XDG theme persistence — with 0 new external crates."
image: images/fulgurite-22-card.png
results_where: "feat/gui-themes, 2026-12-30"
results:
  - {s: ok, k: "built-in palettes", v: "24 (18 dark · 6 light)"}
  - {s: ok, k: "new external deps", v: "0 (forbid unsafe)"}
  - {s: ok, k: "fg-theme tests", v: "12 unit + 7 int (0.00 s)"}
  - {s: ok, k: "workspace + MSRV", v: "11 crates · Rust 1.88"}
---

![fg-theme Layer 0 architecture: 24 built-ins, pure-Rust ZIP/Inflate + JSONC importer, WCAG 2.1 contrast guard, Open VSX allowlist, and XDG store](/images/fulgurite-22-themes.png)

In [Part 21](/notes/building-fulgurite-21/), Step 1 laid down the service, layout, string,
and persistence engine for `fulg-gui`. Step 2 (`feat/gui-themes`) adds **`crates/fg-theme`**
at Layer 0: 24 curated built-in themes, full VS Code `.vsix` / JSONC import, an automatic
WCAG 2.1 contrast guard, and the Open VSX registry protocol — with **0 new external crates**
added to `Cargo.lock`.

## Why keep HTTP/TLS and ZIP crates out of `fg-theme`?

Fulgurite's root `Cargo.lock` currently has 69 packages total. Pulling an HTTP + TLS stack
(`ureq`, `rustls`, native crypto) into a root workspace crate would add ~40–60 crates to
headless `fg-cli` builds and MSRV 1.88 CI even though `fg-cli` never uses themes.

Instead, `fg-theme` depends only on workspace `serde` + `serde_json` (`#![forbid(unsafe_code)]`):
- Every parser, decompressor, contrast check, URL validator, and disk store runs 100%
  deterministically offline in milliseconds.
- `fg-theme::openvsx` defines a tiny 1-method `HttpTransport` trait; `gui/` (Step 3) plugs
  in one shared HTTPS client for both opt-in Open VSX searches and opt-in diagnostics, with
  zero startup network calls.

## What `fg-theme` ships

- **24 curated built-in palettes (`builtin.rs`):** 18 dark and 6 light themes covering all
  37 semantic RE IDE tokens (chrome, disassembly & LIR/MIR syntax, CFG branch edges, basic
  block cards, confidence badges). Led by **Fulgurite Obsidian** (default) and **Fulgurite
  Light**, plus Catppuccin (Mocha, Macchiato, Frappé, Latte), Tokyo Night & Storm, Gruvbox
  Dark & Light, Dracula, Nord, One Dark Pro, Rosé Pine & Moon, Kanagawa Wave, Everforest
  Dark, GitHub Dark & Light, Solarized Dark & Light, Monokai Pro, Ayu Mirage, and Vesper.
- **CSS vs Qt hex alpha trap caught up front (`lib.rs`):** CSS puts alpha last
  (`#RRGGBBAA`), while Qt/QML `color` literals put alpha first (`#AARRGGBB`). `Color`
  exposes both `to_css_hex` and `to_qt_hex` explicitly and tests translucent colors against
  both formats.
- **Exact WCAG 2.1 contrast guard (`contrast.rs`):** uses the exact `0.04045` sRGB
  linearization threshold. When an imported VS Code theme has unreadable pairs (for
  instance, `#151515` text on `#121212` background), `ensure_contrast` preserves hue and
  saturation in HSL space and binary-searches lightness until contrast reaches the target
  minimum (`>= 4.5` for primary text/code, `>= 3.0` for subtle metadata and graph edges).
- **Pure-Rust `.vsix` (ZIP + RFC 1951 Inflate + IEEE CRC-32) reader (`zip.rs`):**
  - Supports `Stored` (method 0) and `Deflate` (method 8: stored `BTYPE=00`, fixed Huffman
    `BTYPE=01`, dynamic Huffman `BTYPE=10`), overlapping LZ77 RLE (`distance < length`), and
    single-symbol distance trees.
  - Reads sizes and CRC-32 from the Central Directory so `vsce`'s streaming bit-3 data
    descriptors (`size == 0` in Local File Header) work cleanly.
  - Rejects ZIP64, encrypted entries, CRC mismatches, and path traversal (`../`, leading
    `/`, Windows drive prefixes), and enforces hard caps (`32 MiB` archive, `1024` entries,
    `4 MiB` per entry, `16 MiB` total extracted).
  - Tested against real zlib fixed & dynamic Huffman `.vsix` streams plus a 34-byte →
    16 KiB RLE zip bomb that aborts immediately when the cap is smaller than output.
- **JSONC & VS Code theme mapper (`vscode.rs`):** strips UTF-8 BOM, `//` and `/* */`
  comments, and trailing commas without corrupting URLs inside strings; resolves recursive
  `"include"` chains with cycle detection and `MAX_INCLUDE_DEPTH = 8`; maps workbench
  `colors`, TextMate `tokenColors` (longest dot-prefix specificity), and
  `semanticTokenColors` onto all 37 Fulgurite tokens.
- **Open VSX protocol & SSRF-safe allowlist (`openvsx.rs`):** builds RFC 3986
  percent-encoded `/api/-/search` URLs and restricts `.vsix` downloads strictly to
  `https://` on allowlisted hosts (`open-vsx.org`, `*.open-vsx.org`,
  `openvsxorg.blob.core.windows.net`, `github.com`, `objects.githubusercontent.com`,
  `release-assets.githubusercontent.com`), rejecting `http://`, `file://`, `@` userinfo,
  IP literals, and non-443 ports.
- **Atomic XDG theme library (`store.rs`):** persists user themes to
  `$XDG_DATA_HOME/fulgurite/themes/<id>.json` via `.json.tmp` + `sync_all` + `rename` with
  strict `[a-z0-9_-]` slug validation.

## Verification

| Check | Result |
|---|---|
| `fg-theme` unit + integration tests (`theme_engine.rs`) | **12 unit + 7 integration passed** (`0.00 s`) |
| `fmt`, `clippy -D warnings`, `doc -D warnings`, `xtask layers`, MSRV `1.88` | All pass (`11 crates`, `0` new external crates) |
| Full workspace (`FG_REQUIRE_M32_ORACLE=1 cargo test --workspace --locked`) | All suites pass |

Next up (Step 3): the standalone `gui/` (`fulg-gui`) Rust + QML workbench shell, live
`Theme.qml` + Theme Store dialog, startup zero-PII diagnostics prompt, and virtualized
Functions / Disassembly / IR panes.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
