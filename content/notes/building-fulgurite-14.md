---
title: "Building fulgurite, part 14: building an IR core with zero new dependencies — and the 7 bugs caught before merge"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - compilers
  - rust
  - ir
description: "Milestone M2 step 1 (`fg-ir`, PR #38): a Struct-of-Arrays arena with <= 32-byte nodes, host-independent IEEE-754 scalar floating-point semantics, a per-bit undef evaluator, and the seven bugs a pre-merge audit caught before a single lifter existed."
image: images/fulgurite-14-card.png
results_where: "fg-ir, PR #38 (1416c1d), 2026-12-29"
results:
  - {s: ok, k: "new external dependencies", v: "0 (forbid unsafe)"}
  - {s: ok, k: "Inst & Origin node size", v: "<= 32 B each (SoA)"}
  - {s: ok, k: "fg-ir tests (unit + core)", v: "3/3 + 13/13 passed"}
  - {s: ok, k: "MSRV 1.88 & layering", v: "pass (10 crates)"}
  - {s: warn, k: "bugs caught pre-merge", v: "7, all fixed"}
---

![Struct-of-Arrays IR core layout and the seven bugs caught before merge](/images/fulgurite-14-ircore.png)

In [Part 13](/notes/building-fulgurite-13/), `v0.2.0` shipped with `99.46%` recall and
`99.79%` precision across 4,154 stripped binaries. With function recovery in solid shape,
Milestone M2 starts the intermediate representation stack.

Step 1 (`crates/fg-ir`, PR `#38`, commit `1416c1d`) builds the entire layer-1 IR core:
storage model, operations, Struct-of-Arrays arena, verifier, formatter, and concrete
evaluator — without touching M1's `Arch::effect` or function-recovery pipeline.

## TL;DR

- **Zero new dependencies, zero `unsafe`:** `fg-ir` is pure Rust with
  `#![forbid(unsafe_code)]`, keeping `Cargo.lock` untouched and M1's `v0.2.0` numbers exact.
- **Compact Struct-of-Arrays layout:** `insts` and `origins` sit in parallel vectors indexed
  by `ValId`. Both `Inst` and `Origin` stay `<= 32` bytes (asserted by unit tests) thanks to
  an interned 2-byte `PassIdx`.
- **Host-independent evaluator:** per-bit `undef` tracking, sparse 4 KiB `PagedMemory`,
  total division up to 128-bit, atomic SSA `Phi` evaluation, and explicit IEEE-754 scalar
  floating-point policies so results match target silicon on any host CPU.
- **7 bugs caught before merge:** auditing the IR core before writing any lifter paid off
  immediately — including a 128-bit division panic, cross-block dead-flag pruning, and a
  formatter folding reads past writes.

## Design choices

| Piece | Why it is built this way |
|---|---|
| `arena.rs` (SoA `insts` / `origins`) | Hot analysis passes scan `insts` without dragging provenance records into cache. `PassId` interns to a 2-byte `PassIdx` so `Origin` stays `<= 32` bytes with zero heap allocation. |
| `storage.rs` (dense `0..N` slots) | Pairs sparse architectural `Reg` IDs with dense slot indices and an optional O(1) `slot_table`, so the evaluator, SSA builder, and stack tracker use flat arrays instead of maps. |
| `op.rs` (flags + IEEE-754 policies) | First-class 1-bit primitives (`CarryAdd`, `OverflowAdd`, `CarryAdc`, `CarrySbb`, `Parity`, etc.) make single-instruction CPU tests exact. Scalar FP ops carry explicit `FpNaNPolicy` (`X86` vs `Arm64`), `FpMinMax`, `FpRound`, and `FpCvtMode` descriptors. |
| `pass.rs` (`IrPass<Ctx>`) | Both `fg-ir` and `fg-facts` live at Layer 1, so `IrPass` is parameterized by context. `fg-analysis` (Layer 3) binds `FactView` without breaking `xtask layers`. `ExplainLog` does zero allocation when disabled. |
| `eval.rs` (total division + `undef`) | `UDiv`/`SDiv`/`URem`/`SRem` are total (`div 0 = 0`, `INT_MIN / -1 = INT_MIN`); traps are explicit `Op::Trap` nodes. Float-to-integer bounds compare against exact powers of two (`2^31`, `2^32`, `2^63`, `2^64`) after rounding. |
| `lir.rs` (`prune_local_dead_flags`) | O(N) backward `FlagMask` sweep removes dead flag writes inside each block before SSA construction while keeping any value referenced from another block. |

## Seven bugs a pre-merge audit caught

Writing the evaluator, verifier, and formatter without a lifter yet made it tempting to
merge once the first test run went green. Auditing every module line by line caught seven
real bugs before a single instruction lifter depended on them:

1. **128-bit `min_signed(Width::W128)` overflow panic** in `SDiv`/`SRem` edge handling.
2. **`IrFunction::prune_local_dead_flags` dropping cross-block values** that were dead
   within their defining block but read in another block.
3. **`cross_block_uses` allocating `O(blocks × insts)`** memory instead of `O(insts)`.
4. **`Op::is_pure` marking `Load` and `Phi` as pure**, making them eligible for deletion
   as unused expressions.
5. **`FormatOptions::human()` leaving dangling references** when folding hit the depth cap,
   and folding a `Read` across a later `Write` to the same storage.
6. **Linear `RegisterFile::slot_of` scan** (upgraded to an O(1) `slot_table` fast path).
7. **`eval_function` failing to clear `state.vals` on re-entry**, plus missing flag width,
   origin pass-index, and entry-block `Phi` checks in `verify.rs`.

## Verification

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates`) |
| `fg-ir` tests (rerun after final fix) | 3/3 unit + 13/13 integration (`tests/ir_core.rs`) |
| `cargo +1.88 check --workspace --locked` | Pass (MSRV 1.88) |

Next up in Part 15: lifting x86-64 and x86-32 into this IR and checking every bit against
real silicon.

The PR: [pull/38](https://github.com/fulgurite-sec/fulgurite/pull/38).
The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
