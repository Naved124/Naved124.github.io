---
title: "Building fulgurite, part 21: building a native Rust + QML GUI foundation — zero Electron, zero C++, and a 3-mode graph layout"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - rust
  - gui
  - qt-quick
  - static-analysis
description: "GUI v1 step 1 (feat/gui-service-foundation, merged at 3a24bc9): why Fulgurite's native desktop GUI comes before M3 decompilation, 100% Rust + QML with zero Electron and zero C++, MVCC Session with virtualized disasm/hex views, 3-mode Sugiyama CFG layout for >1,000-block functions, ASCII/UTF-16 string scanning, and atomic VA-sorted JSONL user edits."
image: images/fulgurite-21-card.png
results_where: "feat/gui-service-foundation (merged 3a24bc9), 2026-12-30"
results:
  - {s: ok, k: "new external deps", v: "0 (forbid unsafe)"}
  - {s: ok, k: "large CFG stress", v: "1,200 blks · 3 modes"}
  - {s: ok, k: "new unit + int tests", v: "12 + 2 + 15 + 3 pass"}
  - {s: ok, k: "workspace + MSRV", v: "10 crates · Rust 1.88"}
---

![GUI v1 Step 1 architecture: MVCC Session, 3-mode Sugiyama CFG layout, string scanner, and atomic SQLite + JSONL persistence](/images/fulgurite-21-guifoundation.png)

In [Part 20](/notes/building-fulgurite-20/), Milestone M2 finished Fulgurite's IR stack
from raw bytes through verified MIR SSA. Instead of heading straight into M3 decompilation,
I'm building Fulgurite's native desktop GUI (**`fulg-gui`**) first — and holding `v0.3.0`
until GUI v1 is ready. M0–M2 already produces functions with calibrated confidence and
evidence, disassembly, LIR/MIR SSA, xrefs, headers/checksec, and stack frames; putting that
behind a fast, serious workbench now makes everything easier to inspect and iterate on.

## Why 100% Rust + QML (zero Electron, zero C++)

Most reverse-engineering GUIs either look dated or ship a heavy browser runtime. Fulgurite's
GUI is built with **100% Rust + QML (Qt Quick 6.12 via `cxx-qt 0.10.0`)**:

- **Zero Electron / WebKit** and **zero hand-written C++ glue**: `cxx-qt` exposes Rust
  `QAbstractListModel` and `QObject` types directly to declarative QML.
- **Serious high-density precision IDE aesthetic**: synchronized cursor and provenance
  highlighting across Disassembly, MIR/LIR, Hex, and Facts/Evidence — not a desktop widget.
- **Separate `gui/` Cargo package**: `gui/` depends on `fg-service` and `fg-theme` by path
  and runs in its own GUI CI job, so headless `cargo test --workspace`, `fg-cli`, and MSRV
  1.88 builds never require Qt6 installed, and every core crate stays `#![forbid(unsafe_code)]`.

## What Step 1 built (`feat/gui-service-foundation`, merged at `3a24bc9`)

Step 1 puts the entire backend foundation in place inside the existing pure-Rust crates with
**0 new external crates** in `Cargo.lock`:

- **Pure-Rust FIPS 180-4 `Sha256` (`fg-core/src/hash.rs`):** verified against NIST test
  vectors (`12/12` `fg-core` tests). Used for content-addressed XDG project directories
  (`~/.local/share/fulgurite/projects/<sha256>/`) and stable `(sha256, va, byte_hash)` edit
  anchors.
- **Deterministic Sugiyama CFG layout (`fg-analysis/src/graph_layout.rs`):** iterative DFS
  back-edge detection, longest-path DAG layering, 4-sweep barycenter crossing reduction,
  non-overlapping coordinate refinement, cubic Bezier forward and left-gutter loop-back
  routing, and indirect jump-table stubs.
  - **3-mode large-function handling (`> 1,000` blocks):** instead of freezing the UI on a
    massive dispatch function, `Auto` opens in **Neighborhood** mode (bidirectional BFS
    within N hops of the cursor, reporting `hidden_preds`/`hidden_succs`), with explicit
    **Fast** mode (skips crossing sweeps) and a cooperatively cancellable (`AtomicBool`)
    **Full** mode. Verified on a 1,200-block stress test alongside determinism, overlap, and
    cancellation checks.
- **Single-pass `cfg::project` & sticky-rejection guard (`fg-analysis/src/cfg.rs`):**
  rebuilds the CFG in one pass from a `FactStore` after loading a cache or rejecting a
  false function. While wiring sticky rejections, I noticed `cfg::recover` previously didn't
  break when all newly proposed facts returned `Inserted::Unchanged` — meaning pre-existing
  `Status::Rejected` facts would have spun all `MAX_ROUNDS` (64). Adding the
  `Inserted::Unchanged` termination guard fixed that with zero behavior change to M1
  recovery.
- **Bounds-checked string scanner (`fg-analysis/src/strings.rs` + `fg-service/src/strings.rs`):**
  extracts ASCII and UTF-16LE/BE strings strictly over loader-truth mapped segments,
  enriched with incoming `xref_count` and `first_xref`.
- **Atomic VA-sorted JSONL user layer (`fg-store/src/user_layer.rs`):** writes human edits
  (`names.jsonl`, `comments.jsonl`, `rejections.jsonl`) sorted by VA via temp file +
  `sync_all` + `rename`, enforcing binary SHA-256 matching on load (`2/2` `fg-store` unit
  tests), alongside the existing SQLite analysis cache.
- **MVCC `Session` & GUI service APIs (`fg-service`):** upgraded `Session` to
  `RwLock<SessionState>` holding cheap `Arc<(FactStore, Cfg)>` snapshots (`Send + Sync`),
  cached `Arc<Xrefs>`, live user-name overlay across disassembly/xrefs/IR, virtualized
  `disasm_window` and loader-truth `hex_slice` (`.bss` zero-tail aware), non-blocking
  `overview()` (headers with exact file offsets, loader segments vs advisory sections with
  `rwx` flags, checksec, anomalies), `facts_at()`, live `rename`/`set_comment`/`reject_function`
  with `undo`/`redo`, and `save_project`/`load_project`.

## Two small test catches worth noting

1. **PIE executables map VA `0x10`:** my first unmapped-memory test probed `Va(0x10)` on a
   compiled PIE ELF binary and got `Mapped` instead of `Unmapped`, because the first
   `PT_LOAD` segment starts at `0x0` (mapping the ELF header). Switching the probe to
   `Va(0xdead_beef_0000)` fixed the test.
2. **GCC `-O1` folded the UTF-16 fixture away:** a `static const uint16_t WIDE_BANNER[]`
   fixture in the integration test was constant-folded out of `.rodata` by GCC; making it
   non-static kept the UTF-16LE string in `.rodata` so end-to-end extraction verified
   cleanly.

## Verification

| Check | Result |
|---|---|
| `fg-core`, `fg-store`, `fg-analysis`, `fg-service/tests/gui_foundation.rs` | `12/12`, `2/2`, `15/15`, `3/3` passed |
| `fmt`, `clippy -D warnings`, `doc -D warnings`, `xtask layers`, MSRV `1.88` | All pass (`10 crates`, `0` new external crates) |
| Full workspace (`FG_REQUIRE_M32_ORACLE=1 cargo test --workspace --locked`) | All suites pass |

Next up (Part 22): `crates/fg-theme` — 24 built-in themes, a pure-Rust `.vsix`/JSONC
importer, and a WCAG 2.1 contrast guard with zero new dependencies.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
