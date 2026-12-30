---
title: "Building fulgurite, part 20: Milestone M2 complete — fulg ir, 3.2 million instructions lifted, and a pure-intrinsic DCE bug"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - compilers
  - static-analysis
  - fuzzing
  - rust
description: "Milestone M2 step 7 (feat/m2-cli-service): Session::ir and streaming ir_each, symbolized fulg ir CLI (text and fulgurite.ir.v1 JSON), invariant-checking ir_pipeline libFuzzer catching a mir.dce pure-intrinsic barrier bug, 3.2M instructions lifted at 99.51% exact, and full M2 exit verification on real Graviton4 silicon."
image: images/fulgurite-20-card.png
results_where: "feat/m2-cli-service (local + AWS Graviton4), 2026-12-30"
results:
  - {s: ok, k: "multi-arch IR stress", v: "31,114 fns · 99.51% exact"}
  - {s: ok, k: "Graviton4 ptrace oracle", v: "5,728 / 5,728 (1.36 s)"}
  - {s: ok, k: "60 s fuzz (lift + ir)", v: "67,796 + 644 (0 crash)"}
  - {s: warn, k: "M1 v0.2.0 CFG diff", v: "0 lines changed"}
---

![fulg ir CLI, Session::ir streaming service layer, invariant fuzzing, and Milestone M2 exit verification](/images/fulgurite-20-m2exit.png)

In [Part 19](/notes/building-fulgurite-19/), Fulgurite's MIR stack-slot promotion, flag
folding, SCCP, and DCE passed 9,288 concrete differential executions with zero mismatches.
Step 7 (`feat/m2-cli-service`) wires the whole M2 IR stack into `fg-service` and the new
`fulg ir` CLI subcommand, adds an invariant-checking `ir_pipeline` fuzzer, and completes
Milestone **M2 (IR Stack)**.

## TL;DR

- **`fg-service::ir` (`Session::ir` & streaming `Session::ir_each`):** reuses one lazy
  `OnceLock` `(FactStore, cfg::Cfg)` per session and one `IrBinaryContext` per query,
  streaming functions in `O(1)` per-function IR memory. Resolves exact entries, `entry`,
  symbols/PLT labels, synthetic `sub_<hex>`, `.cold` fragments and interior instruction VAs
  (recording `resolved_from`), and returns explicit `AmbiguousName` errors listing every
  candidate VA when duplicate local `static` symbols share a name.
- **Direct-callee & PLT/Go summary enrichment:** forwards GOT/IAT summaries onto ELF PLT
  stub VAs, seeds `.gopclntab` conventions, and runs capped 1-hop direct-callee
  pre-summarization (using fast `detect_convention` without SSA/stack/CFI for non-leaf
  callees, and skipping `.eh_frame` CFI for leaf summaries) so stripped x86-32 `ret imm16`
  helpers keep caller `sp` balanced and locals still promote.
- **`fulg ir` CLI (`render_ir.rs` & `main.rs`):**
  `fulg ir <FILE> [<WHAT> | --all] [--tier mir|lir] [--ssa | --no-ssa] [--fold] [--origins] [--explain] [--stack] [--json]`
  with tier-aware SSA defaults (`mir` -> SSA, `lir` -> raw non-SSA), layer-clean inline
  `<symbol>` annotations (`SymbolResolver` in `fg-ir::format`), 64 KiB buffered streaming
  for both text and `fulgurite.ir.v1` JSON, and `--tier lir --stack` side stack analysis.
- **M1 function recovery untouched:** `git diff v0.2.0` across `cfg.rs`, `seeds.rs`,
  `track.rs`, and both `effect.rs` files is 0 lines, `Cargo.lock` has 0 new dependencies,
  and all workspace crates remain `#![forbid(unsafe_code)]`.

## Two real bugs caught before merge (plus 6 audit fixes)

1. **Internal-tag `serde_json` failure on `fg-ir` enums:** running `fulg ir --json` caught a
   runtime `serde_json` error (`cannot serialize tagged newtype variant Storage::Reg
   containing an integer`). `Storage`, `VaSpan`, `JumpTarget`, and `CallTarget` all used
   `#[serde(tag = "kind")]` on integer newtype variants; switching all four to adjacent
   tagging (`#[serde(tag = "kind", content = "value")]`) and propagating encode errors to
   `ExitCode::FAILURE` fixed JSON streaming cleanly.
2. **Invariant-checking fuzzer caught a `mir.dce` bug in 320 runs:** `fuzz/fuzz_targets/ir_pipeline.rs`
   doesn't just check for panics — it runs all four `(Tier, ssa)` modes on mutated ELF/PE
   inputs and asserts `verify_function` / `verify_ssa` on every output. At run #320 it
   tripped `verify_ssa`: `mir.dce` had dropped a pure `Op::Intrinsic` (`!reads_mem &&
   !writes_mem && !may_trap`), stranding its preceding SSA `Op::Write`s in the middle of a
   basic block (and risking dropping live pure SIMD intrinsics). Keeping all `Op::Intrinsic`
   barriers live in `run_dce` fixed it immediately; the crash artifact passed and a fresh
   60 s campaign completed 644 runs with 0 crashes.
3. **Six read-only audit fixes before PR:**
   - Unnamed stripped functions no longer inherit `previous_symbol+0x...` from `Namer::name`
     (matching `fulg functions` and `sub_<hex>`), and direct calls to unnamed functions never
     fabricate `<frame_dummy+0x...>`.
   - `run_sccp_with_block_map` + `remap_stack_blocks` remap `StackAnalysis::{block_entry_sp,
     block_exit_sp, diagnostics}` whenever SCCP prunes unreachable blocks so `IrStackReport`
     stays 1:1 with `ir.blocks`.
   - `sanitize_name` rejects symbol strings containing `char::is_control` (`\x1b`, `\n`,
     `\r`), matching `seeds.rs` and `fg-facts` against terminal-escape spoofing.
   - `presummarize_direct_callees` skips redundant SSA/stack/CFI on non-leaf callees.
   - `build_stack_report` matches promoted stack-realigned (`AlignedSp`) slots via shared
     `fg_analysis::mir::fmt_slot_name`.
   - Extracted `is_display_symbol` so `Namer::find_all` and `find_symbol` exclude section,
     file, TLS, import, and Arm `$x`/`$d` mapping symbols consistently with `Names::build`.

## Milestone M2 exit verification

| Check | Result |
|---|---|
| `fmt`, `clippy -D warnings`, `doc -D warnings`, `xtask layers`, MSRV `1.88`, `Cargo.lock` | All pass (10 crates, 0 new deps) |
| Full workspace tests (`FG_REQUIRE_M32_ORACLE=1 FG_REQUIRE_ARM64_ORACLE=1`) | **297 / 297** across 52 suites + 5 new audit/regression tests (`10/10` `mir_equiv`, `2/2` `fg-service`, `6/6` `fg-cli/tests/ir.rs`) |
| Real ARM64 silicon (AWS Graviton4 `c8g.large`, `ap-south-1`, `mode=ptrace`) | **5,728 / 5,728 checks, 0 mismatches** in 1.36 s (`fg-arch-arm64` 24/24, `fg-ir` 21/21; all temporary AWS resources terminated and audited at 0 leftovers) |
| Local QEMU ARM64 oracle (`mode=trampoline`) | **5,936 / 5,936 checks, 0 mismatches** |
| 60 s `lift` libFuzzer | **67,796 runs** (`cov: 14147`, `ft: 60476`, 0 crashes) |
| 60 s `ir_pipeline` libFuzzer (`verify_function` + `verify_ssa`) | **644 runs** (`cov: 35629`, `ft: 148988`, 0 crashes) |
| M1 `xtask measure` slice (`bzip2`, `lua`, `sqlite` × 6 configs, 30 binaries) | M1 gate **100.00% recall / 99.97% precision**; 0 lines changed in M1 CFG/effect files since `v0.2.0` |
| Multi-arch `fulg ir --all --json` stress check (33 binaries: x86-64, x86-32, PE64, PE32, Go, AArch64, `fulg`) | **31,114 functions, 644,925 MIR blocks, 3,236,600 insns lifted, 15,820 intrinsics (99.51% exact), 53,575 slots promoted** in 75.56 s (0 panics) |

Milestone M2 is done. Every layer from raw bytes to verified MIR SSA with calibrated
confidence, unwind-checked stack frames, and deterministic rewrite logs now runs behind
`fulg ir`.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
