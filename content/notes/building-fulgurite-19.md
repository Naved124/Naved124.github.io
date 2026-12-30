---
title: "Building fulgurite, part 19: 9,288 concrete LIR-vs-MIR executions (and why NaN polarity matters)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - compilers
  - static-analysis
  - rust
  - ssa
description: "Milestone M2 step 6 (feat/m2-mir-sccp, PR #44): MIR stack-slot promotion, x86 and AArch64 flag and bit-slice folding with NaN-exact IEEE-754 polarity, Wegman & Zadeck SCCP with relocation-safe .rodata constant folding, DCE, non-SSA MIR lowering, and 9,288 concrete differential executions with zero mismatches."
image: images/fulgurite-19-card.png
results_where: "feat/m2-mir-sccp (PR #44, local measurements), 2026-12-30"
results:
  - {s: ok, k: "concrete LIR = MIR runs", v: "9,288 / 9,288 (0 diff)"}
  - {s: ok, k: "-O0 IR reduction", v: "-84.5% to -86.6%"}
  - {s: ok, k: "-O2 IR reduction", v: "-62.0% to -78.3%"}
  - {s: ok, k: "workspace tests (51 suites)", v: "292 / 292 passed"}
---

![MIR stack-slot promotion, flag and bit-slice folding, SCCP with .rodata folding, and concrete equivalence](/images/fulgurite-19-mirsccp.png)

In [Part 18](/notes/building-fulgurite-18/), Fulgurite recovered affine stack frames,
cross-checked them against `.eh_frame` and `.pdata`, and lowered call sites into pooled
`CallData`. Step 6 (`feat/m2-mir-sccp`, merged as PR #44) turns that SSA-LIR into
**Medium-Level IR (MIR)** — promoting non-escaping stack locals into SSA values, collapsing
x86 and AArch64 flag sequences into structured predicates, propagating constants through
read-only data segments, and proving every rewrite against concrete execution.

## TL;DR

- **Shared silicon-verified evaluation (`fg_ir::eval_pure_op`):** factored pure 128-bit
  integer and IEEE-754 scalar floating-point evaluation out of `eval_inst` so `mir.sccp`
  uses the exact same semantics already checked against Intel and Graviton4 hardware.
- **MIR stack-slot promotion (`mir.stack_promote`):** reuses `stack::compute_stack_vals`
  to promote non-escaping, non-overlapping `Local`, `SavedReg`, and non-tail-calling Win64
  `ShadowSpace`/`IncomingArg` slots into SSA values and `Op::Phi` nodes via iterative
  Braun et al. + Tarjan SCC cleanup, drops unused x86 return-address pop loads at balanced
  `ret`, and blocks outgoing call stack arguments, Go stack returns, dynamic `alloca`, and
  CFA mismatches.
- **Flag & bit-slice folding (`mir.flag_fold`):** folds both x86 (`Sub`/`CarrySub`/`OverflowSub`,
  `Test`, `Ucomiss`/`Ucomisd`) and AArch64 (`AddWithCarry(a, ~b, 1)`, `ANDS`/`TST`, `FCMP`)
  flag idioms into `Eq`/`Ne`/`ULt`/`ULe`/`SLt`/`SLe`/`FCmp` with merged `VaSpan` provenance,
  and unwraps sub-register and XMM/V-register bit-slice round-trips (`Trunc`/`Extract` over
  `ZExt`/`SExt`/`Concat`).
- **Wegman & Zadeck SCCP (`mir.sccp`) + DCE (`mir.dce`):** two-worklist sparse conditional
  constant propagation over a flat 2-`Vec` CSR def-use graph, folding integer and scalar FP
  constants, optional non-relocated `.rodata`/`.rdata` loads (`RodataImage`), constant
  `Op::Branch` and `Op::Switch` terminators, unreachable blocks, and trivial `Op::Phi`s in
  a bounded 2-round `(flag_fold -> sccp)` fixpoint, followed by backward-liveness DCE and
  compaction.
- **Both SSA and non-SSA MIR (`ir_pipeline.rs`):** reusable `IrBinaryContext` (`ExecImage`,
  `EhFrameCfi`, `RodataImage`, callee summaries) supporting all four `(Lir|Mir, ssa|no-ssa)`
  modes with zero-overhead on-demand `ExplainLog`.

## Subtle things that only showed up on real compiled code

1. **AArch64 `SUBS`/`CMP` is not `Op::Sub`:** `fg-arch-arm64` lifts `SUBS` and `CMP` via
   `AddWithCarry(a, Not(rhs), Const(1))` (where `CarryAdc` is `!borrow = ULe(rhs, a)` and
   `OverflowAdc` is `OverflowSub`). Matching both x86 `Sub` and AArch64 `AddWithCarry` forms
   in `mir.flag_fold` unlocked 62 folds and a **62.0%** IR reduction on `aarch64-O2`.
2. **IEEE-754 NaN polarity cannot be casually inverted:** on x86 `ucomisd`, `ja`
   (`!(uno|lt|eq)`) is exact ordered `FCmp(Gt)` and `jae` (`!(uno|lt)`) is `FCmp(Ge)`, but
   `jb` (`uno|lt`) must stay true on NaN and must **never** fold to `FCmp(Lt)`. Similarly,
   `Not(FCmp(Lt))` must never fold to `FCmp(Ge)`. Every floating-point fold is tested against
   `±0.0`, `±Inf`, subnormals, and NaNs.
3. **SSE upper-lane poisoning in SCCP:** scalar SSE instructions (`addss`, `cvtsi2ss`)
   preserve the upper 96 bits of `xmm0` via `Concat(Extract(xmm0, 32, i96), res32)`. Without
   unwrapping `Trunc`/`Extract(Concat(_, lo), 0) -> lo` in `mir.flag_fold` before `mir.sccp`,
   the `Overdefined` upper 96 bits block 32/64-bit scalar FP constant propagation.
4. **Constant-folded `Op::Phi` placement:** replacing an `Op::Phi` in place with `Op::Const`
   while another `Op::Phi` follows it violates `verify_ssa`'s "all phis at block head" rule.
   `run_sccp` moves folded phi constants immediately after the block's remaining phis.
5. **Non-SSA MIR loops with frame pointers:** on `x86_64-O0`, tracking only per-block `sp`
   broke loops where `[rbp - 8]` was stored in `bb0` as a promoted `StackSlot` and loaded in
   `bb1` from RAM. Adding 16-round inter-block `fp` propagation plus a dry-run complete-match
   check fixed non-SSA MIR cleanly with zero partial promotion.

## Measured verification (`crates/fg-analysis/tests/mir_equiv.rs`)

43 compiled functions across 6 targets × 216 deterministic corner + PRNG inputs (**9,288
concrete LIR vs MIR executions** via `fg_ir::eval_function`, **0 mismatches**, 100%
`verify_ssa` and non-SSA `verify_function`, bit-identical output with/without `ExplainLog`):

| Target | Functions | Raw LIR insts | MIR SSA insts | Reduction | Slots promoted | Folds | DCE removed |
|---|---:|---:|---:|---:|---:|---:|---:|
| `x86_64-O0` | 8 | 2,530 | 393 | -84.5% | 40 | 237 | 579 |
| `x86_64-O2` | 8 | 1,145 | 320 | -72.1% | 1 | 55 | 61 |
| `x86_32-O2` | 3 | 576 | 125 | -78.3% | 10 | 22 | 59 |
| `aarch64-O2` | 8 | 600 | 228 | -62.0% | 1 | 62 | 80 |
| `pe64-O0` | 8 | 2,796 | 375 | -86.6% | 40 | 251 | 625 |
| `pe64-O2` | 8 | 1,183 | 310 | -73.8% | 1 | 59 | 68 |

Full workspace suite: **292 / 292** tests across 51 suites (0 failed, 0 ignored), 0 clippy or
doc warnings, MSRV 1.88 green, `Cargo.lock` diff empty.

Next up: [Part 20](/notes/building-fulgurite-20/) — wiring everything into `fg-service` and
`fulg ir`, invariant-checking fuzzing, and the full Milestone M2 exit verification.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
