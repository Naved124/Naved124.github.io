---
title: "Building fulgurite, part 17: Braun et al. SSA, 224 compiled functions, and what three pre-merge audits caught"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - compilers
  - static-analysis
  - rust
  - ir
description: "Milestone M2 step 4 (PR #41): single-arena function lifting over cfg::Function, pooled Op::Switch, fully iterative Braun et al. (CC 2013) SSA with Tarjan SCC cleanup, Cooper-Harvey-Kennedy verify_ssa, 224/224 compiled functions verified across 5 targets, and the subtle bugs caught in three pre-merge audits."
image: images/fulgurite-17-card.png
results_where: "PR #41 (feat/m2-ssa-lift, local measurements), 2026-12-29"
results:
  - {s: ok, k: "workspace tests (49 suites)", v: "266 / 266 passed"}
  - {s: ok, k: "compiled functions verified", v: "224 / 224 (5 targets)"}
  - {s: ok, k: "deep linear CFG chain", v: "20,000 blocks, no overflow"}
  - {s: warn, k: "audit bugs caught & fixed", v: "recursion, write_back, barriers"}
---

![Single-arena function lifting, Braun et al. SSA, and pre-merge audit catches](/images/fulgurite-17-ssa.png)

In [Part 16](/notes/building-fulgurite-16/), individual x86 and AArch64 instructions lifted
cleanly against real silicon. Step 4 (PR `#41`, `feat/m2-ssa-lift`, open) moves from single
instructions to whole functions: lowering recovered `cfg::Function` graphs straight into
compact, strictly verified SSA form.

## TL;DR

- **Single-arena batch lifting:** `Arch::lift_block` lets `x86` and `arm64` decode a whole
  basic block directly into one `IrArena` (no per-instruction `ValId` remapping), flattening
  micro-blocks (`div`, `into`, `rep movs`) in place and rewriting resolved jump tables to
  pooled `Op::Switch` nodes (O(log N) binary-search eval, strict ascending VA check).
- **Fully iterative Braun et al. (CC 2013) SSA:** explicit `drive_read` stack, worklist
  `try_remove_trivial_phi`, iterative Section 3.2 Tarjan SCC redundant-phi cycle removal
  for irreducible CFGs, O(1) dense register/flag tables, sparse `BTreeMap` phi maps, bounded
  `DefTable` sparse fallback beyond 4M cells, and post-SSA `IrFunction::compact`.
- **Strict `verify_ssa`:** enforces single-def, zero `Temp`s, boundary-only `Read`/`Write`
  placement around entry, `Call`/`Intrinsic` barriers, and exit terminators, `bb0` zero
  predecessors, reachable CFG symmetry, and guarded Cooper-Harvey-Kennedy dominators.
- **Still zero new dependencies, `#![forbid(unsafe_code)]`, `Inst <= 32` B.** Parameterized
  `CallEffect` and `ExitLiveOut` policies keep Step 4 conservative/modified-regs while
  testing exact `Abi` hooks for Step 5.

## Compiled binary verification (5 targets)

All 224 recovered functions across five compiled fixtures verified with `verify_ssa`,
emitted bit-identical IR whether `ExplainLog` was enabled or disabled, and matched raw LIR
bit-for-bit in concrete `eval_function` execution on every call-free function (`arith_loop`,
`switch_table`, `irred_loop`, `fp_math`, `bitfield_mix`):

| Target | Functions verified | Phis inserted | SCC cycle phis removed |
|---|--:|--:|--:|
| `x86_64-O0` | 17 | 37 | 7 |
| `x86_64-O2` | 18 | 41 | 6 |
| `aarch64-O2` | 21 | 23 | 0 |
| `pe64-O2` | 85 | 789 | 6 |
| `pe32-O2` | 83 | 527 | 5 |
| **Total** | **224** | **1,417** | **24** |

All three deferred Step 3 ARM64 fallback-intrinsic metadata items were also fixed here
(`FMOV_{32H,64H,H32,H64}_float2int` GPR↔FP direction, `RPRFM` prefetch no-op, and
`_ldstexclp` `rt2`), along with `comswap`/`comswappr` matching (`CASP*`, `CASPT*`,
`RCWCASP*`) and `LD64B`/`ST64B*` 8-register lists.

## What three pre-merge audits caught

Every audit earned its time — several of these would never show up on small synthetic tests:

| Severity | Issue caught | Fix |
|---|---|---|
| High | `lift_function` built `cfg::Image::new` per function (quadratic symbol/reloc scan) | Added reusable lightweight `ExecImage` (`lift_function_in_image`). |
| High | Unbounded recursion in `read_variable` / `try_remove_trivial_phi` | Converted to explicit `drive_read` stack + worklist; regression-tested on a **20,000-block** linear chain. |
| High | Iterative `FinishPhi` overwrote `current_def[bb][var]` during `seal_block` | Added `write_back: bool` (`true` from `Read`, `false` from `add_phi_operands`). |
| High | Conditional tail calls (`Op::Branch` to external `Va`/`Indirect`) skipped exit writes | Split external arms into 1-instruction trampoline blocks. |
| High | `verify_ssa` ran Cooper-Harvey-Kennedy `intersect` on malformed CFGs without checking `bb0` preds | Early bail-out when `!cfg_ok`, `bb0` zero-predecessor check, and `u16::MAX` switch/pred guards. |
| High (final audit) | Restoring a register to its entry `Param` after a `Call`/`Intrinsic` skipped `Op::Write` | Tracked `has_barriers: bool`; always emit writes before `Call`/`Intrinsic`, and only skip entry-`Param` exit writes when `!has_barriers` (`barrier_restore_to_entry_param_keeps_writes`). |
| Medium | Dropped fallback conditional branch, missed `rcwcomswappr`, `BTreeMap` hot lookup, O(arena) phi maps | Emitted `Branch(Undef, taken, fall)`, matched `comswap`/`comswappr`, switched to O(1) `reg_to_var`/`flag_to_var`, sparse `BTreeMap` phi maps, pre-sized `compact`, reused `write_flags`, and binary-search `Op::Switch`. |

## CI catch and verification

The first CI run on PR `#41` passed `arm64 real-CPU lifter oracle`, `minimum supported Rust
(1.88)`, and `hygiene`, failing only because `ubuntu-latest` installs `clang-23` +
`lld-23` rather than `aarch64-linux-gnu-gcc`. Switching `tests/ssa.rs` to the same
freestanding `clang --target=aarch64-linux-gnu -O2` + `ld.lld`/`rust-lld` pattern used by
`tests/cfg.rs` fixed it cleanly.

| Check (local) | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates`) |
| `cargo +1.88 check --workspace --all-targets --locked` | Pass (MSRV 1.88) |
| `cargo test --workspace --locked` (prior to final `ssa.rs` CI tweak) | **266/266** across 49 suites (5m59s) |
| `cargo test -p fg-analysis --test ssa --locked` (after CI fix) | **6/6 passed** (0.45 s) |
| `fg-arch-arm64` `lift_cpu_oracle` | **3/3 passed** (5,936 checks, 0 mismatches) |

Next up: Milestone M2 Step 5 — stack/ABI recovery cross-checked against `.eh_frame` and
`.pdata`, plugging real calling conventions directly into the hooks already waiting in
`ssa.rs`.

The PR: [pull/41](https://github.com/fulgurite-sec/fulgurite/pull/41).
The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
