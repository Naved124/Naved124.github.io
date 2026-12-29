---
title: "Building fulgurite, part 18: cross-checking stack frames against .eh_frame and .pdata (and why @fastcall_fn@12 only pops 4 bytes)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - compilers
  - static-analysis
  - rust
  - abi
description: "Milestone M2 step 5 (feat/m2-stack-abi): whole-SSA affine stack-pointer tracking, lazy O(log F) ELF .eh_frame and Microsoft ARM64 .xdata CFA cross-checking, calling-convention detection and ABI call lowering into pooled CallData, additive fg-facts claims with fg-store schema v2, and the real bugs caught in testing and audits."
image: images/fulgurite-18-card.png
results_where: "feat/m2-stack-abi (local measurements), 2026-12-29"
results:
  - {s: ok, k: "workspace tests (50 suites)", v: "283 / 283 passed"}
  - {s: ok, k: "stack & ABI targets", v: "ELF, PE, Go (x86/ARM64)"}
  - {s: ok, k: "fg-store cache schema", v: "v2 (3 new fact kinds)"}
  - {s: warn, k: "@fastcall_fn@12 pops", v: "4 B, not 12 B"}
---

![Whole-SSA stack tracking, .eh_frame/.pdata CFA cross-checking, and ABI call lowering](/images/fulgurite-18-stackabi.png)

In [Part 17](/notes/building-fulgurite-17/), Fulgurite lifted whole recovered functions into
strict, verified Braun et al. SSA with conservative call barriers. Step 5 (`feat/m2-stack-abi`)
turns those conservative barriers into real calling-convention and stack-frame recovery —
and grades the recovered stack offsets against the compiler's own unwind tables (`.eh_frame`
on ELF and `.pdata`/`.xdata` on PE).

## TL;DR

- **Whole-SSA affine stack tracking (`stack.rs`):** tracks `StackVal` (`Top`, `Const`,
  `SpPlus`, `AlignedSp`, `Bottom`, `Conflict`) over a flat vector using `SsaRegTrace`,
  following frame-pointer copies, spills (invalidated on non-SP overwrites), and stack
  realignment (`and rsp, -32`), then classifies discovered slots (`ReturnAddr`, `SavedReg`,
  `ShadowSpace`, `IncomingArg`, `OutgoingArg`, `Local`) with O(N) interval-sweep overlap
  and interior-escape detection.
- **Lazy unwind CFA cross-checking (`fg-loader`):** added zero-overhead `EhFrameCfi` on ELF
  (O(log F) `.eh_frame_hdr` binary search with header-only linear fallback and a bounded
  `DW_CFA_*` bytecode interpreter) and full Microsoft ARM64 `.xdata` unwind opcode +
  epilogue scope decoding alongside `Arm64Packed` and Win64 `X64Unwind` on PE. Every
  agreement raises fact confidence; every mismatch lowers it and emits an explicit
  `ir.stack.cfa_mismatch` diagnostic.
- **ABI detection & call lowering (`abi.rs`):** resolves calling conventions in priority
  order (`FactStore` override -> Go `.gopclntab` -> PE32 decorated symbols -> pre-SSA LIR
  `ret imm16` + live-in `ecx`/`edx` -> format/arch default), strips pre-call argument
  `Op::Write` clusters straight into pooled `CallData::{args, arg_storages, rets,
  ret_storages, sp_val}`, and preserves concrete `eval_function` equivalence.
- **AAPCS64 partial-width callee-saves & schema v2:** moved AArch64 `v8..v15` into
  `CallingConvention::callee_saved_low` (preserving low 64 bits `d8..d15` and marking the
  upper 64 bits `Op::Undef` per AAPCS64), added `CallingConv`, `StackFrame`, and `StackSlot`
  claims in `fg-facts` (tags 8–10 with `#[repr(u8)]` discriminants), and bumped
  `fg-store::SCHEMA_VERSION` from `1` to `2`.
- **Still zero new dependencies, `#![forbid(unsafe_code)]`, `Inst <= 32` B.**

## Why cross-check against `.eh_frame` and `.pdata`?

Stack-pointer tracking on stripped binaries is easy to get subtly wrong: a missed callee
cleanup on x86-32, a stack probe (`__chkstk`), or a realigned AVX frame can shift every
local slot offset in the function without crashing anything.

Unwind tables are an independent oracle emitted by the compiler itself. `EhFrameCfi::open`
does zero upfront FDE decoding: each lookup binary-searches `.eh_frame_hdr` in O(log F)
and evaluates only that function's CIE + FDE bytecode. On PE, `cross_check_unwind`
binary-searches `.pdata` and checks Win64 `X64Unwind` (with `frame_register == 5` for
`rbp`), `Arm64Packed`, and `Arm64Xdata` prologue/epilogue scopes. When a binary carries a
deliberate CFA mismatch, Fulgurite flags `CfaStatus::Mismatch` and drops the emitted
`StackFrame` fact's confidence below `0.6`.

## Real bugs caught by testing and audits

Writing compiled tests across ELF (`x86_64-O0`/`O2`, `x86_32-O2`, `aarch64-O2`), PE
(`pe64-O2`, `pe32-O2` with and without symbols), and Go (`amd64`, `arm64`) — followed by
full read-only audits — caught concrete bugs that synthetic unit tests alone missed:

| Bug caught | What actually happened | Fix |
|---|---|---|
| `@fastcall_fn@12` stack cleanup | On Windows x86-32, `@12` is **total** parameter bytes (including `ecx` + `edx` = 8 B). The actual epilogue is `ret 4`, not `ret 12`; treating `@12` as stack cleanup caused an +8 B imbalance on every decorated `__fastcall` function and caller. | Derive exact stack cleanup from LIR `ret imm16` when available; for external `@Func@N` imports without LIR, only `N == 0` is provably `0` (`None` otherwise). |
| `pop ebp; ret` vs `ret 4` | Checking the last two `esp` writes in a return block misclassified `pop ebp; ret` (`+4`, `+4`) on `_cdecl_fn` as `ret 4` (`stdcall`). | Require `Origin.insns == VaSpan::One(ret_va)` on the `sp` writes. |
| Synchronous ARM64 `-funwind-tables` | Freestanding `clang --target=aarch64-linux-gnu -O2 -funwind-tables` coalesces the entire prologue into one `DW_CFA_advance_loc`, causing false mid-block mismatches on intermediate prologue instructions. | Check mid-block `sp`/`fp` updates at exact CFI row-transition VAs (`row.va == next_va`). |
| Frameless AArch64 leaf functions | `sink_ptr` (`ldr; add; str; ret`) never touches `sp`, so `sp_var` was `None`, every block mapped to `StackVal::Bottom`, and every frameless leaf was marked imbalanced. | Track `SsaRegTrace::sp_touched`; untouched `sp` stays `SpPlus(0)` across all blocks. |
| `.eh_frame_hdr` O(F²) miss cliff | When `.eh_frame_hdr` proved a PLT stub or no-FDE helper wasn't covered, `lookup()` fell through to a linear scan that ran full `eval_fde_at` bytecode evaluation on every FDE in `.eh_frame`. | Distinguish clean `HdrLookup::NotFound` from `Invalid`, and make `linear_lookup` header-only with a CIE `fde_enc` cache. |
| Speculative `int_ret`/`fp_ret` seeding | Seeding all `cc.int_ret`/`fp_ret` registers whenever `has_barriers` was true synthesized 6 fake entry `Op::Param(x0, x1, v0..v3)` on ARM64 `paciasp` leaves, fake params on early-return paths, and 24–32 extra registers per Go call. | Track only actually referenced registers in `ssa.rs`; in `summarize_function`, restrict closed-world `used_arg_regs`/`written_ret_regs` to pure call/tail-call/intrinsic-free leaves. |
| Other audit fixes | `SubEax` fallback `Op::Read(sp)` after `Op::Add`, tail-call arg writes dropped by `ExitLiveOut::Abi`, width-blind `Trunc`/`ZExt`/`SExt` on `SpPlus`/`Const`, stale `sp_spills` after slot reuse, non-adjacent 3-interval overlaps, `save_any_reg` (`0xe7`) `Q`-vs-`X`/`D` unit, and dead trace-only ops left in final IR. | All fixed, covered by `audit_high_and_medium_regressions`, and swept via `prune_dead_ssa` after stack analysis. |

## Verification

| Check (local, `feat/m2-stack-abi`) | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates`) |
| `cargo +1.88 check --workspace --all-targets --locked` | Pass (MSRV 1.88) |
| `git diff --stat Cargo.lock` | Empty (0 new dependencies) |
| `cargo test --workspace --locked` | **283 / 283** across 50 suites (0 failed, 0 ignored) |
| `fg-analysis` `tests/stack_abi.rs` | **12 / 12 passed** (14.04 s; ELF, PE, Go, synthetic, audit regressions) |
| `fg-store` `tests/cache.rs` | **3 / 3 passed** (schema v2 round-trip + v1→v2 upgrade) |

Next up: Milestone M2 Step 6 — SSA simplification, expression propagation, dead-code
elimination, and MIR lowering.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
