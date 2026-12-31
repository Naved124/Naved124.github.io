---
title: "Building fulgurite, part 23: a native Rust + QML reverse-engineering workbench (zero Electron, zero C++)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - rust
  - gui
  - qt
  - qml
description: "GUI v1 steps 3 to 6 (PRs #48 to #52): a standalone pure-Rust and Qt Quick 6 workbench via cxx-qt 0.10 with synchronized Disassembly, LIR/MIR, 1 KiB sliding-window Hex, Xrefs, Facts & Evidence, GPU-rendered Sugiyama CFG, Binary Overview & Checksec, 4 keybind presets, and Linux Qt6 CI."
image: images/fulgurite-23-card.png
results_where: "PRs #48–#52, 2026-12-30"
results:
  - {s: ok, k: "hand-written C++ files", v: "0 (Rust + QML via cxx-qt)"}
  - {s: ok, k: "GUI unit tests & qmllint", v: "23/23 · 22 QML files clean"}
  - {s: ok, k: "core crates", v: "11 crates · forbid(unsafe)"}
  - {s: warn, k: "real-binary catches", v: "CFG drift + QT_ROOT_DIR CI"}
---

![Native Rust + QML workbench architecture: 4-zone synced Workbench, GPU-rendered Sugiyama CFG in 5 batched PathSvg layers, Binary Overview & Checksec, and Linux Qt6 CI](/images/fulgurite-23-workbench.png)

In [Part 21](/notes/building-fulgurite-21/) and [Part 22](/notes/building-fulgurite-22/),
the pure-Rust service layer, 3-mode CFG layout engine, and Layer-0 theme engine landed with
zero new dependencies. Steps 3 through 6 (PRs #48–#52) build the desktop application on top
of them: a native Rust + Qt Quick 6 workbench with **zero Electron**, **zero WebKit**, and
**zero hand-written C++ files**.

## Why a separate `gui/` workspace

The `gui/` package sits in its own `[workspace]` using `cxx-qt 0.10` and Qt Quick 6. Core
crates (`fg-core` through `fg-service` and `fg-theme`) stay `#![forbid(unsafe_code)]`, keep
MSRV 1.88, and never require Qt6 installed for headless builds or core CI.

Inside `gui/`, all application state lives behind a thread-safe `OnceLock<AppHub>`, with
two dedicated background worker threads:
- `AnalysisWorker` handles binary loading, CFG recovery, and an LRU-cached (32-entry)
  on-demand IR lifter with generation-counter cancellation.
- `GraphWorker` runs heavy Sugiyama layouts independently so computing a large graph never
  blocks Disassembly, IR, Hex, Xrefs, or clicking Cancel.
- `NetWorker` handles explicit-action Open VSX theme searches and opt-in diagnostics
  uploads via `ureq` + OS `native-tls`, with zero network calls on startup.

## The synchronized 4-zone Workbench (PRs #48 & #49)

Six pure-Rust `QAbstractListModel` bridges drive virtualized views that keep UI memory
bounded regardless of binary size:

- **Functions sidebar:** searchable, sortable function list with calibrated confidence
  badges and quick filtering.
- **Linear Disassembly & IR Inspector:** `Intel`/`AT&T` disassembly synced side by side
  with `LIR`/`MIR`, `SSA`/`no-SSA`, `Flat`/`Fold`, and `Origins` toggles. Every IR line
  parses its originating instruction VAs (`origin_vas`) so cursor sync stays exact even when
  `Origins` text is hidden or expressions are folded.
- **1 KiB sliding-window Hex View:** 64 rows (`VA | File Offset | 16 Bytes | ASCII`) backed
  by `Session::hex_slice`, highlighting the exact source bytes of the selected instruction
  or MIR op, distinguishing mapped bytes from `.bss` zero-fill, and jumping by VA or
  `off:0x...` file offset.
- **Xrefs & Facts Inspector:** `O(log N + K)` incoming/outgoing xrefs (`Fn | Cursor` scope)
  plus the right-hand **Facts & Evidence Inspector** showing the winning fact, producing
  pass, confidence badge, competing slots, instruction provenance, and a visual **Stack
  Frame** layout with clickable slot jumps.
- **Live edits with persistence:** Rename (`N`), inline Comment (`;`, rendered directly in
  Disassembly), and sticky Function Rejection wired to Undo (`Ctrl+Z`), Redo
  (`Ctrl+Shift+Z`), and Save (`Ctrl+S` writing `fg-store` SQLite cache + sorted plain-text
  JSONL user layer).

## GPU-rendered interactive CFG Graph (PRs #50 & #51)

The CFG Graph tab renders basic blocks and Bezier edges on the GPU via `QtQuick.Shapes`
(`Shape.CurveRenderer`). Instead of spawning one scene-graph item per edge, `graph_model.rs`
batches all cubic Bezier curves and exact arrival-tangent arrowheads into **5 style-grouped
`PathSvg` strings** (`True`, `False`, `Unconditional`, `LoopBack`, `Indirect` + jump-table
stub connectors) plus a selected-block incident-edge overlay. Hundreds of edges render in
`O(1)` scene nodes and recolor immediately on theme switch.

Each `BasicBlockCard` supports `Asm | MIR` toggling, fixed-height line hit-testing synced
to the Workbench, a floating interactive minimap, and the 3-mode large-function banner for
functions over 1,000 blocks (**Neighborhood** default, **Fast Layout**, and cancellable
**Full** layout).

Testing on real binaries (`aarch64-linux-gnu-ar` and `aarch64-linux-gnu-addr2line`, 828
blocks) caught two visual bugs fixed immediately in PR #51:
1. Wide fan-out CFGs drifted steadily rightward under the initial one-way `refine_row_x`
   pass. Replacing it with `O(k)` 1D contiguous-cluster least-squares centering and
   unconditional left-margin normalization kept wide graphs centered and compact.
2. Large-graph camera framing and hidden `ListView` scroll guards were tightened, eliminating
   frame jumps on entry.

## Binary Overview, Keybind Presets & Linux Qt6 CI (PR #52)

Step 6 finished GUI v1 with:
- **Binary Overview & Checksec:** populates immediately after `Session::open` (before CFG
  recovery finishes) with binary identity, clickable entry VA, SHA-256 copy, full
  `MitigationReport` (`PIE`, `NX`, `RELRO`, `Canary`, `FORTIFY`, `CFI`, `SepCode`,
  `LibPath`, PE `SafeSEH`) with verbatim evidence and 1-click file-offset jumps into Hex
  View, loader-truth segments vs advisory sections (red **RWX** highlights), header fields
  with byte spans, and severity-sorted anomalies.
- **Virtualized Strings & Symbols:** index-filtered `Vec<usize>` models (`StringsListModel`
  and `SymbolsListModel`) that filter large binaries without cloning strings, with incoming
  xref counts and 1-click jumps to code or Hex.
- **Four Keybinding Presets & Settings (`Ctrl+,`):** *Fulgurite*, *IDA-like*, *Binja-like*,
  and *Ghidra-like* driven from one Rust `KeybindMap`, with single-key shortcuts gated so
  dialogs and text fields are never interrupted.
- **Dedicated `gui (Linux Qt6)` CI job:** runs `cargo fmt --check`, `qmllint`,
  `cargo clippy -D warnings`, unit tests, and headless `QT_QPA_PLATFORM=offscreen`
  `--smoke-test` against Qt 6.8.3 LTS without altering any existing required ruleset check.
  The first CI run failed with `/bin/qmllint: No such file or directory` because
  `jurplel/install-qt-action@v4.5.0` exports `QT_ROOT_DIR`, not `Qt6_DIR` — caught and
  fixed in `fca7830`.

## Verification

| Check | Result |
|---|---|
| Hand-written C++ files under `gui/` | **0** (100% pure Rust + QML) |
| `cargo test --manifest-path gui/Cargo.toml --locked` | **23 / 23 passed** |
| `qmllint` across `gui/qml/*.qml` | **22 / 22 files clean** (exit 0) |
| `QT_QPA_PLATFORM=offscreen` `--smoke-test` (`/bin/true`, `aarch64-linux-gnu-addr2line`) | **Both exit 0**, 0 QML warnings |
| Root workspace (`fmt`, `clippy -D warnings`, `xtask layers`, MSRV `1.88`) | **All pass** (`11 crates`) |

Next up: turning this into the `v0.3.0` cross-platform desktop release, moving the CLI to a
private licensed track, and deploying a `$0`/month zero-PII confidence diagnostics backend.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
