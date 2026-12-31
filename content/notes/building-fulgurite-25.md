---
title: "Building fulgurite, part 25: driving my own GUI with xdotool across 10 binaries (and the +333 MB font picker bug it caught)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - rust
  - gui
  - performance
  - qt
description: "Automated Xvfb + xdotool benchmarking of Fulgurite's desktop GUI across 10 real binaries (0.9 KB to 21.9 MB, 0.0% idle CPU, up to 2.26x warm cache speedup) and the 5 real Qt Quick 6 bugs fixed for v0.3.1 — including a +333 MB font picker RSS spike cut to +6.8 MB."
image: images/fulgurite-25-card.png
results_where: "fix/gui-perf-and-polish (v0.3.1), 2026-12-31"
results:
  - {s: ok, k: "binaries benchmarked", v: "10 (0.9 KB → 21.9 MB, 0 crash)"}
  - {s: ok, k: "idle CPU (Workbench & Graph)", v: "0.0%"}
  - {s: ok, k: "Settings font RSS delta", v: "+333 MB → +6.8 MB"}
  - {s: ok, k: "GUI tests & stderr warnings", v: "32/32 pass · 0 stderr lines"}
---

![Automated xdotool GUI benchmark across 10 real binaries and the 5 Qt Quick 6 fixes in v0.3.1](/images/fulgurite-25-guibench.png)

Offscreen smoke tests prove a GUI starts without crashing. They do not tell you what
happens when you actually click through Settings, scroll a CFG graph, zoom to 148%, or open
a 22 MB binary. Right after `v0.3.0` published, I pointed `Xvfb` and `xdotool` at the
installed `fulgurite` binary to run a 14-step interactive suite and a 10-binary performance
benchmark.

The good news: zero crashes and `0.0%` idle CPU across every binary from 0.9 KB to 21.9 MB.
The better news: the automated run caught **five real Qt Quick 6 bugs** that unit tests
never saw, including a `+333 MB` memory spike hiding inside the Settings dialog.

## Performance across 10 real binaries

Each binary was launched into a real X11 window (`Xvfb` + software GL, `1520×920`), timed
from launch to settled Workbench, switched to CFG Graph and Overview, and sampled for 3 s
of idle CPU. `bash` and `git` were measured both cold and warm (reopening from the
`fg-store` SQLite cache):

| Binary | Format | Size | Mode | Total Load | Peak RSS | Graph Switch | Idle CPU |
|---|---|---:|---|---:|---:|---:|---:|
| `a64.elf` | ELF AArch64 | 0.9 KB | cold | 4.21 s | 297.9 MB | 403 ms | 0.0% |
| `hello-i686-stripped.exe` | PE32 stripped | 16.5 KB | cold | 4.20 s | 301.0 MB | 606 ms | 0.0% |
| `/bin/true` | ELF x86-64 stripped | 42.3 KB | cold | 4.27 s | 311.2 MB | 403 ms | 0.0% |
| `hello-x86_64.exe` | PE64 x86-64 | 150.3 KB | cold | 4.73 s | 331.3 MB | 805 ms | 0.0% |
| `/usr/bin/ls` | ELF x86-64 stripped | 162.7 KB | cold | 4.23 s | 313.7 MB | 605 ms | 0.0% |
| `/usr/bin/bash` | ELF x86-64 (1,796 fns) | 1.17 MB | cold / warm | 7.14 s / **4.09 s** | 477.9 MB | 2.42 s / 1.81 s | 0.0% |
| `/usr/bin/sqlite3` | ELF x86-64 | 2.14 MB | cold | 7.27 s | 381.0 MB | 403 ms | 0.0% |
| `go-win64-stripped.exe` | Go PE64 stripped (3,373 fns) | 3.67 MB | cold | **3.94 s** | 379.3 MB | 404 ms | 0.0% |
| `/usr/bin/git` | ELF x86-64 (5,367 fns) | 4.91 MB | cold / warm | 16.41 s / **7.27 s** | 440.1 MB | 403 ms / 203 ms | 0.0% |
| `fulgurite` (self) | Rust+Qt6 ELF x86-64 | 21.93 MB | cold | 37.87 s | 826.7 MB | 604 ms | 0.0% |

Warm reopen from the SQLite cache cut `bash` by **1.75×** (7.14 s → 4.09 s) and `git` by
**2.26×** (16.41 s → 7.27 s). On `bash`, laying out `main`'s 279-block CFG with Sugiyama
took 637.5 ms in the engine.

## The 5 bugs `xdotool` caught (and fixed in `123c359`)

### 1. Opening Settings spiked RSS by `+333 MB` (`363 → 696 MB`)
To populate the monospace font picker, `SettingsDialog.qml` looped over every family in
`Qt.fontFamilies()` and measured `'i'` vs `'W'` through QML `TextMetrics` on the UI thread.
On a Linux desktop with hundreds of system fonts, Qt loaded glyph caches for every single
family synchronously — freezing the dialog and jumping RSS by **+333 MB**.

**Fix:** added `AppController::list_system_mono_fonts()` in Rust using native
`fc-list :mono family` on Linux (~0.11 s, 0 MB Qt glyph allocation, with unit-tested
dedup/splitting) and a lazy, candidate-filtered fallback on macOS/Windows, deferred font
discovery until the user opens the `Defaults` section, and set `monoFontList.cacheBuffer: 60`.
Settings + Font Picker RSS delta dropped from **`+333 MB`** to **`+6.8 MB`** (`362 → 368.5 MB`)
with instant open.

### 2. CFG Graph mouse-wheel zoom silently did nothing (`0 px`)
`CfgGraphView.qml` set:

```qml
acceptedModifiers: Qt.NoModifier | Qt.ControlModifier | Qt.ShiftModifier
```

In Qt Quick 6, `WheelHandler.acceptedModifiers` is an **exact-match bitmask**, not a set of
allowed modifiers — combining `ControlModifier | ShiftModifier` required holding Ctrl+Shift
*simultaneously*, rejecting ordinary wheel zoom and `Ctrl+Wheel`. Removing
`acceptedModifiers` (defaulting to `Qt.KeyboardModifierMask`) immediately restored wheel
zoom (`0 px` → `25,948 px` visual diff). At the same time, consolidating
`StandardKey.ZoomIn` and `StandardKey.ZoomOut` onto `sequences:` eliminated both Qt startup
stderr warnings.

### 3. Zoomed IR lines painted over `@0x...` origin tags
Qt Quick `Text` with `textFormat: Text.RichText` ignores `elide`. At 148% Workbench zoom,
long IR rows bled right across the right-aligned `@0x...` origin tags. Adding
`Layout.minimumWidth: 0` and `clip: true` in `IrPane.qml` and tightening zoomed address/bytes
column widths in `DisasmPane.qml` stopped the overlap cleanly.

### 4. TopBar hid `Settings` at `1520×920` and StatusBar overflowed long paths
A fixed-width Command Palette pill plus uncapped binary/theme names pushed the `Settings`
button off the right edge at `1520×920`, and long project save paths pushed `Zoom:`,
`Graph:`, and `Cursor:` off the bottom status bar. Making the palette pill flexible, capping
binary/theme button widths, and setting `Layout.fillWidth: true` + `Text.ElideMiddle` on
`statusText` kept every control visible.

### 5. Duplicate Linux window title & `DelegateModel::cancel` warnings
Calling `QGuiApplication::set_application_display_name("Fulgurite")` automatically appends
` — Fulgurite` on Linux, so setting `title: "Fulgurite — " + binaryName` produced
`Fulgurite — ls — Fulgurite`. Passing only `app.binaryName` on Linux fixed it
(`ls — Fulgurite`), removing a redundant `Binding` inside the Welcome view cleaned up a QML
warning, and setting `cacheBuffer: 0` on `CommandPalette`'s `ListView` eliminated all four
`DelegateModel::cancel` warnings. Re-running the full 14-step `xdotool` suite produced
**`0` stderr lines**.

## Why this ships as `v0.3.1` instead of re-tagging `v0.3.0`

`v0.3.0` is already archived on Zenodo (`10.5281/zenodo.25819177`), `v*` tags are protected
against move or deletion, and every cosign bundle is bound to `release.yml@refs/tags/v0.3.0`.
You never rewrite a published release; you cut **`v0.3.1`** (`a21005f`), record `v0.3.0`'s
DOI in `CITATION.cff` and `README.md`, and let GitHub `Latest` deliver the fixed binaries.

## Verification

| Check | Result |
|---|---|
| `cargo test --manifest-path gui/Cargo.toml --offline --locked` | **32 / 32 passed** |
| `cargo fmt --check`, `qmllint`, `cargo clippy -D warnings` | **All pass** (0 warnings) |
| Offscreen `--smoke-test` (`/bin/true`, `aarch64-linux-gnu-addr2line`) | **Both exit 0** |
| 14-step `xdotool` re-run (`Settings` RSS, Graph wheel zoom, stderr) | **`+6.8 MB` · `25,948 px` · `0` stderr lines** |

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
