---
title: "Building fulgurite, part 15: checking an x86 lifter against real silicon (8,348 checks, 0 mismatches)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - x86
  - fuzzing
  - rust
  - ir
description: "Milestone M2 step 2 (`fg-arch-x86`, PR #39): a zero-allocation x86-64 and x86-32 LIR lifter checked against real Intel hardware with a persistent C ptrace oracle — 8,348 x86-64 and 16 x86-32 checks with zero mismatches, 192,838 fuzz runs, and what actual silicon disagreed with."
image: images/fulgurite-15-card.png
results_where: "fg-arch-x86, PR #39 (4a95d9b), 2026-12-29"
results:
  - {s: ok, k: "x86-64 real-CPU checks", v: "8,348 / 8,348 (0 mismatches)"}
  - {s: ok, k: "x86-32 real-CPU checks", v: "16 / 16 (0.97 s total)"}
  - {s: ok, k: "libFuzzer lift runs", v: "192,838 (0 crashes)"}
  - {s: warn, k: "silicon & audit fixes", v: "FMA3 NaNs, TF mask, 7 more"}
---

![x86-64 and x86-32 LIR lifter oracle results and hardware catches](/images/fulgurite-15-x86oracle.png)

In [Part 14](/notes/building-fulgurite-14/), Fulgurite got its bit-precise IR core. An IR
is only as honest as the lifter feeding it, and manuals leave out subtle hardware quirks —
so Step 2 (`feat/m2-lift-x86`, PR `#39`, commit `4a95d9b`) paired the x86-64 and x86-32
lifter with a real-CPU `ptrace` differential oracle from day one.

## TL;DR

- **Zero-`InstructionInfoFactory` hot path:** `crates/fg-arch-x86/src/lift.rs` dispatches
  directly on `iced_x86::Mnemonic` with no heap allocations. `InstructionInfoFactory` runs
  only on the `Op::Intrinsic` fallback path.
- **Zero `unsafe` in Rust:** a persistent single-child C harness
  (`tools/lift-oracle/runner_x86_64.c` and `runner_x86_32.c`) runs instructions directly on
  the CPU via `PTRACE_SINGLESTEP` and compares every output register, XMM lane, flag bit,
  and memory byte against `fg_ir::eval`.
- **Measured on real hardware:** **8,348 x86-64 checks** (`features=0xff`: BMI1, BMI2, ADX,
  AVX, FMA, POPCNT, LZCNT, MOVBE) and **16 x86-32 checks** in **0.97 seconds** with
  **0 mismatches**.
- **Fuzzed cleanly:** 140,942 initial + 51,896 post-audit `lift` libFuzzer runs, **0 crashes**.

## What the lifter covers

- `X86_64_REG_FILE` (32 full-width regs) and `X86_32_REG_FILE` (16 regs reusing M1 `Reg`
  IDs with 32-bit widths), both using compile-time `[u16; 256]` `slot_table`s for O(1)
  `info_of` lookups, plus five calling conventions (`sysv-amd64`, `win64`, `cdecl`,
  `stdcall`, `fastcall`).
- Base integer ops, exact flag primitives (`CF`, `PF`, `AF`, `ZF`, `SF`, `DF`, `OF`),
  shifts/rotates/`rcl`/`rcr`/`shld`/`shrd`, atomics (`xadd`, `cmpxchg`, `cmpxchg8b`/`16b`),
  `rep` string micro-blocks, BMI1/BMI2/ADX, 128-bit XMM moves/bitwise, SSE/SSE2/VEX scalar
  FP (all 32 `vcmpss`/`vcmpsd` predicates), and all 24 scalar FMA3 variants.
- Strict upfront fallback guards (`valid_ea`, `can_access_gpr_op`, `can_access_xmm_op`) so
  unsupported forms (`YMM`/`ZMM`/`XMM16..31`, EVEX decorators, far jumps, 16-bit string
  ops) emit strictly one `Op::Intrinsic` with zero partial-IR leaks.
- `X86::lift_bytes_into` for single-decoder block lifting. M1's `Arch::effect` is untouched.

## What real silicon, fuzzing, and auditing caught

| Source | Bug found | Fix |
|---|---|---|
| Real CPU | Intel FMA3 NaN routing differed from naive ordering | Wired exact port order: `132 -> (op0, op2, op1)`, `213 -> (op1, op0, op2)`, `231 -> (op1, op2, op0)`, quieting the winning NaN without flipping its sign bit on `vfnmadd`/`vfnmsub`. |
| Real CPU | `pushfq`/`pushfd` failed under `PTRACE_SINGLESTEP` | `pack_flags` masked `!0x0DD7` instead of `!0x0CD7`, reporting the trap flag (`TF`, `0x0100`) as defined `0` instead of `Undef`. |
| libFuzzer | `66 ff d4` (`call sp` in 32-bit mode) failed verification | Emitted a 16-bit indirect call target where the verifier requires pointer width (`i32`); required `op_width(instr, 0) == Some(pw)` in `lift_jmp` and `lift_call`. |
| Audit | Partial-IR leaks on fallback (`pop fs`, `mov cr0, rax`, `mov ds, ax`, `movd mm0, [rax]`) | Validated operands purely before emitting any IR node. |
| Audit | AVX `vcmpss`/`vcmpsd` predicates `8..=31` | Replaced the folded 8-entry table with the full 16-entry `imm & 0x0F` table, verified across all 32 predicates on hardware. |
| Audit | 32-bit `cmpxchg`/`cmpxchg8b` & `bsf`/`bsr` in 64-bit mode | Preserved untouched upper 32 bits on `cmpxchg`; marked all 64 bits `Undef` when `bsf`/`bsr` sees `src == 0`. |
| Audit | `0x67`-prefixed `loop*`/string ops & `FLAG_MASK` typo | Switched `loop*` counter width to `Code`, fell back on 32-bit `0x67` string ops in 64-bit mode, and fixed `FLAG_MASK` (`0x0DD5 -> 0x0CD5`) in both C runners. |

## Verification

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates`) |
| `cargo test -p fg-arch-x86 --test lift_cpu_oracle --locked` | 5/5 pass: **8,348** x86-64 + **16** x86-32 checks in 0.97 s, **0 mismatches** |
| `cargo +1.88 check --workspace --all-targets --locked` | Pass (MSRV 1.88) |
| `ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run lift` | 60 s: 140,942 runs (`cov: 10395`); 20 s post-audit: 51,896 runs (`cov: 11071`), **0 crashes** |

Next up in Part 16: lifting AArch64 and testing it on real AWS Graviton4 silicon.

The PR: [pull/39](https://github.com/fulgurite-sec/fulgurite/pull/39).
The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
