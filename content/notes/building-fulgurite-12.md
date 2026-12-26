---
title: "Building fulgurite, part 12: all 28 false positives were shrink-wrapped functions"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - binary-analysis
  - cfg
  - x86
  - rust
description: "Adding epilogue-verified tail calls and a post-CFG gap sweep for binaries without unwind tables: why CRT FDEs nearly switched it off, why every one of the first 28 false positives was a shrink-wrapped early exit, and the 1-byte prologue I measured and threw away."
image: images/fulgurite-12-card.png
results_where: "local 35-binary slice (zlib, bzip2, lua, sqlite)"
results:
  - {s: ok, k: "clang-O2-nounwind recall", v: "87.69% → 92.70%"}
  - {s: ok, k: "gcc-O2-nounwind recall", v: "89.56% → 93.36%"}
  - {s: ok, k: "mingw32-O2 recall", v: "89.20% → 95.43%"}
  - {s: ok, k: "cfg.sweep precision (slice)", v: "491 / 491 (100%)"}
  - {s: ok, k: "gcc-O2 / clang-O2 sweep", v: "0 / 0 emitted"}
  - {s: warn, k: "full 4,154-binary rerun", v: "waits for 0.2.0"}
---

![How cfg.sweep avoids CRT FDE traps, backtracks shrink-wrapped prologues, and the 35-binary slice results](/images/fulgurite-12-sweep.png)

[Part 11](/notes/building-fulgurite-11/) fixed AArch64 linker relaxation. That left the
biggest recall gap from the 0.1.0 benchmark: C and C++ binaries built without unwind tables
(`-fno-asynchronous-unwind-tables -fno-unwind-tables`) and 32-bit Windows (`mingw32-O2`),
where there is no `.eh_frame` or `.pdata` to tell you where functions start.

If nothing in the binary calls a static helper, or if it's only reached through a tail call
before its caller is bounded, the disassembler never sees it.

## TL;DR

- **Two new passes for unwindless code:** epilogue-verified tail calls (`cfg.tailcalls`) and
  a post-CFG gap sweep (`cfg.sweep`) that only runs in executable sections without `.pdata`,
  `.gopclntab`, or dominant `.eh_frame` coverage.
- **CRT FDEs nearly disabled the sweep.** Even `-nounwind` executables carry 1–3 CRT FDEs
  in `.text` (`_start` and helpers). Checking `fdes.is_empty()` would have silently turned
  `cfg.sweep` off on every one of them.
- **All 28 initial false positives had one cause: shrink-wrapping.** Compilers place an
  early-exit check before the prologue. Backtracking forward branches turned 28/28 false
  positives into true entries (`30/30` shrink-wrapped entries recovered).
- **One heuristic thrown away:** Clang's 1-byte `push rax` alignment prologue measured 8/9
  (88.89%, 1 false positive in `sqlite3`) and was dropped.
- **Measured on a 35-binary, 5-config slice:** `cfg.sweep` hit 491/491 (100.00%, capped at
  0.99 confidence, `Strong`), with 0/0 emitted on `gcc-O2` and `clang-O2`, and 0 epilogue
  tail-call false positives across all 35 binaries. The full benchmark has not been rerun.

## Checking whether unwind tables exist isn't a boolean

The rule for `cfg.sweep` was simple: run only where the binary lacks unwind tables, so
`gcc-O2`, `clang-O2`, Rust, Go, and 64-bit PE are untouched.

My first idea—skip any section with `.eh_frame` entries—was wrong. Even when you compile
with `-fno-asynchronous-unwind-tables -fno-unwind-tables`, the linked ELF `.text` still has
1–3 CRT FDEs (`_start`, and in `-no-pie` builds `_dl_relocate_static_pie*`). That's only
around 4% of `.text`, but `fdes.is_empty()` returns false and would have silently switched
the sweep off on every `-nounwind` binary.

The fix: skip sections overlapped by `.pdata` or `.gopclntab`, and skip ELF sections where
`.eh_frame` covers at least 50% of known code bytes (or every non-entry recovered function).
On the unwind builds, `cfg.sweep` emits strictly `0/0`.

## All 28 false positives were the prologue arriving late

After wiring the prologue scanner and a speculative `build()` gate (rejecting bad decodes,
interior overlaps, and single-jumper `.cold` fragments), the first slice run had **463/491**
hits (94.30% precision)—28 false positives.

Every single one was a real function, just shifted past its early-exit check. Compilers
shrink-wrap code like:

```c
if (!p) return 0;      // no frame setup here
/* padding */
push rbp; mov rbp, rsp // prologue starts here
```

The scanner found `push rbp; mov rbp, rsp` after the padding and reported the middle of the
function. Because `cfg.sweep` tracks forward `Flow::Branch` origins inside each gap, it can
now walk back to the early-exit chunk whenever a speculative `build()` from that earlier
address reaches the prologue.

All 28 false positives turned into true entries. Across the slice, **30/30** shrink-wrapped
entries were recovered.

## Two quirks and one dropped rule

1. **`push <reg>` only lists `rsp` in `Effect::Other::writes`.** Checking semantic writes
   missed every x86 callee-saved `push`. The sweep now inspects formatted Intel operands
   via `x86_pushed_reg`.
2. **32-bit GCC padding.** `i686-w64-mingw32-gcc` pads gaps with identity `lea` instructions
   (`lea esi, [esi+0x0]` and `lea esi, cs:[esi+eiz*1+0x0]`), where `insn.nop` is false. The
   gap skipper now recognizes them explicitly.
3. **Dropped: 1-byte `push rax`.** Clang uses `push rax` to align the stack. I tested it
   and measured **8/9 (88.89%)**—one false positive inside `gcc-O2-nounwind/sqlite-sqlite3`.
   Per the calibration rule, it went out.

## Epilogue-verified tail calls

Without an unwind range, an unconditional `jmp`/`b` out of a function gets absorbed into the
caller's CFG as a normal edge. `cfg.tailcalls` now promotes those jumps when the caller has
no unwind range and the jump is immediately preceded by a frame-teardown epilogue (`leave`,
callee-saved `pop`, or entry-matched `add rsp/esp, imm` on x86; `ldp x29, x30, [sp], #imm`,
`ldr x30, [sp], #imm`, or `autiasp`/`autibsp` on AArch64) plus 0–3 argument-setup
instructions.

It guards against x86-32 cdecl `push; call; add esp, imm; jmp` cleanups, epilogue-only
starts, internally reachable blocks, and targets inside another function. Across all 35
binaries, it produced **0 false positives**.

## Measured

Measured on a local 35-binary, 5-config slice (`zlib`, `bzip2`, `lua`, `sqlite`, built with
the corpus script and scored by `xtask measure`):

| Config (7 binaries each) | Recall | Precision | `cfg.sweep` |
|---|--:|--:|--:|
| `clang-O2` | 100.00% → **100.00%** | 100.00% → **100.00%** | 0 / 0 |
| `gcc-O2` | 100.00% → **100.00%** | 99.94% → **99.94%** | 0 / 0 |
| `clang-O2-nounwind` | 87.69% → **92.70%** | 99.87% → **99.88%** | 136 / 136 |
| `gcc-O2-nounwind` | 89.56% → **93.36%** | 99.88% → **99.88%** | 105 / 105 |
| `mingw32-O2` | 89.20% → **95.43%** | 83.05% → **83.98%** | 250 / 250 |

Total `cfg.sweep`: **491/491 (100.00%)**. Because it is still an inferred heuristic, its
static confidence is capped at **0.99** (`Strong`), never `Certain`.

I also ran 60-second libFuzzer mutation runs seeded with 5-config `bzip2recover` binaries:
- `functions`: **3,143 runs** in 61 s, 0 crashes/panics/timeouts.
- `xrefs`: **1,879 runs** in 61 s, 0 crashes/panics/timeouts.

## What isn't done

- **The full 4,154-binary benchmark hasn't been rerun.** This 35-binary slice is only a
  check on the four projects listed above. The full 5-tool rerun happens once on AWS before
  `v0.2.0` ships.
- **`mingw32-O2` precision is still 83.98%** on this slice—the remaining false positives
  are not from `cfg.sweep`.

## Next

All four weak spots from 0.1.0 now have fixes in PRs. Next is merging PR 4, running the full
4,154-binary, 5-tool benchmark on AWS, and shipping `v0.2.0`.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
