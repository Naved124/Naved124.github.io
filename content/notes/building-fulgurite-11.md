---
title: "Building fulgurite, part 11: the linker rewrote my function's first instruction"
series: fulgurite
date: 2026-12-30T10:23:05+05:30
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - aarch64
  - elf
  - rust
description: "Why every AArch64 -O0 binary in the 0.1.0 benchmark lost the same functions: ld.lld relaxes adrp+add into nop+adr at a function's first byte, and skipping that nop shifted functions by 4 bytes. Plus PLT stubs, cross-block adrp pairs, and a CI failure on Rust 1.88."
image: images/fulgurite-11-card.png
results_where: "local AArch64 probes built with clang and ld.lld"
results:
  - {s: ok, k: "gnulib probe, recall", v: "33.33% → 100.00%"}
  - {s: ok, k: "gnulib probe, precision", v: "25.00% → 100.00%"}
  - {s: ok, k: "zlib get_crc_table probe", v: "33.33% → 100.00%"}
  - {s: warn, k: "full 4,154-binary rerun", v: "waits for 0.2.0"}
---

![ld.lld turning adrp and add into nop and adr at a function's first byte, why that moved functions by 4 bytes, and the local probe results](/images/fulgurite-11-relaxed.png)

[Part 10](/notes/building-fulgurite-10/) fixed Go. The next loss in the 0.1.0 benchmark was
AArch64: `aarch64-clang-O2` at 97.06% recall / 95.80% precision, and `aarch64-clang-O0` at
99.63% / 98.90%. Those are small numbers, but they were suspiciously regular, so I went
looking for one cause rather than many.

## TL;DR

- **Every `-O0` AArch64 binary missed one function and gained three extras.** The pattern was
  identical across binaries, which pointed at the toolchain, not at any one program.
- **The cause was the linker.** `ld.lld` rewrites `adrp + add` and `adrp + ldr` (GOT) pairs
  within ±1 MiB in place to `nop; adr`. When a frameless function starts with that pair, its
  first instruction becomes a `nop`.
- **Fulgurite skipped that `nop`.** The function was recorded at `+4`, which is one miss and
  one extra, and a second `+4` entry could appear inside a function that was already called.
- **Three smaller fixes:** 4–6 instruction PLT, BTI and PAC stubs now stop fallthrough, `adrp`
  pairs split across basic blocks now resolve, and `and`, `ubfm`/`sbfm` and PAC branches now
  have exact effects.
- **Measured locally:** a gnulib probe went from 33.33% recall / 25.00% precision to 100% /
  100%. The full benchmark has not been rerun.

## The linker edits your code after the compiler is done

On AArch64, loading the address of a symbol takes two instructions: `adrp` for the page and
`add` (or `ldr` through the GOT) for the offset. If the symbol is within ±1 MiB, the linker
doesn't need the page step. `ld.lld` relaxes the pair in place into `nop; adr`.

Most functions start with a prologue, so this rarely touches byte 0. A frameless function that
begins by loading an address does. `get_crc_table` in zlib at `-O0`, `zlibVersion` at `-O2`,
gnulib's global getters and setters like `close_stdout_set_file_name`, and several CRT helpers
all start that way.

`fde_facts()` skipped leading `nop` instructions before deciding where a function begins. That
is right for signal trampolines and for padding on x86. On a fixed 4-byte ISA with a linker that
writes `nop` as real code, it moved the function to `+4`.

That explains the numbers in the 0.1.0 table: one function missed (the real start), one extra
(the shifted start), and extras for `+4` copies inside functions that were already found. It
also explains why `sqlite3` (over 1 MiB, so the linker couldn't relax) had no misses.

The fix: a non-signal FDE whose start is already a known entry is never shifted, and leading
`nop`s are skipped only for signal trampolines or byte-aligned architectures.

## Three smaller things in the same area

1. **PLT stubs.** `abort@plt` and `exit@plt` on AArch64 are four to six instructions once BTI
   or PAC is on, so the old 4-instruction check missed them and execution "fell through" past
   the call. The check now covers six instructions with address-pair tracking.
2. **`adrp` pairs across blocks.** Compilers hoist the `adrp` out of a loop or branch.
   Dominating known register values now carry across basic blocks, so the `add` or `ldr` in a
   later block still resolves to a code pointer or GOT slot.
3. **Exact effects.** `and`/`ands` bit masks, `ubfm`/`sbfm` bitfield forms (`ubfx`, `uxtb`,
   `lsl`, `sxtw` and friends), frame-relative `str` spills, and PAC branches (`braa`, `blraa`)
   are decoded exactly, so a switch bound masked or extended before the table lookup is
   still seen.

Every new decoding is unit-tested against `llvm-mc`.

## Measured

Both probes were built with `clang --target=aarch64-linux-gnu` and `ld.lld`, stripped, and
graded against the removed symbols:

| Probe | Recall before | Precision before | Recall after | Precision after |
|---|--:|--:|--:|--:|
| gnulib sample | 33.33% | 25.00% | **100.00%** | **100.00%** |
| zlib `get_crc_table` | 33.33% | 33.33% | **100.00%** | **100.00%** |

These are small probes chosen because they reproduce the bug, not a benchmark. They show the
cause is fixed; they don't give a new benchmark number.

## A CI failure worth keeping

The first push failed the `minimum supported Rust (1.88)` check. I had written a `match` arm
with an `if let` guard. Rust 2024 stabilised `let` chains in 1.88, but `if let` guards in
`match` arms came later. The fix was moving the `if let` into the arm body.

It built fine on my stable toolchain, and the 1.88 toolchain was already installed. Now every
local check includes `cargo +1.88 check --workspace --all-targets --locked`.

## What isn't done

- **The full benchmark hasn't been rerun.** It runs once on AWS after the remaining 0.2.0 fix
  lands, so the AArch64 rows in the 0.1.0 table are still the old numbers.
- **Other linkers are untested.** I reproduced this with `ld.lld`; GNU `ld` and `gold` relax
  differently and weren't part of this probe.

## Next

One weak spot left: C and C++ binaries built without unwind tables (66–72% recall), plus the
32-bit PE recall gap from [Part 9](/notes/building-fulgurite-9/).

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
