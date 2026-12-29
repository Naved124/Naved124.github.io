---
title: "Building fulgurite, part 16: testing an ARM64 lifter on real Graviton4 silicon (5,728 checks, 0 mismatches)"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - arm64
  - fuzzing
  - rust
  - aws
description: "Milestone M2 step 3 (`fg-arch-arm64`, PR #40): a bitfield-dispatched AArch64 LIR lifter, Op::FRound, a dual-mode ptrace/trampoline C oracle verified on real AWS Graviton4 silicon (5,728 checks, 0 mismatches) and local QEMU (5,936 checks), plus 60,045 fuzz runs."
image: images/fulgurite-16-card.png
results_where: "fg-arch-arm64, PR #40 (21d5b1f), 2026-12-29"
results:
  - {s: ok, k: "Graviton4 ptrace checks", v: "5,728 / 5,728 (1.37 s)"}
  - {s: ok, k: "local QEMU checks", v: "5,936 / 5,936 (0.65 s)"}
  - {s: ok, k: "libFuzzer lift (60 s)", v: "60,045 runs (0 crashes)"}
  - {s: ok, k: "CI native ARM64 job", v: "ubuntu-24.04-arm"}
---

![AArch64 LIR lifter results across real Graviton4 silicon and QEMU](/images/fulgurite-16-arm64oracle.png)

In [Part 15](/notes/building-fulgurite-15/), the x86 lifter passed 8,348 checks against
real Intel hardware. Step 3 (`feat/m2-lift-arm64`, PR `#40`, commit `21d5b1f`) does the
same for AArch64 — including a one-off run on real AWS Graviton4 silicon and a permanent
native ARM64 CI job.

## TL;DR

- **First-class `Op::FRound` in `fg-ir`:** added scalar IEEE-754 rounding preserving signed
  zeros and NaN payloads (quieting sNaNs) while keeping `Inst <= 32` bytes.
- **Bitfield-dispatched AArch64 lifter:** zero-allocation fast path in
  `crates/fg-arch-arm64/src/lift.rs` covering integer/bitfields, `NZCV`, branches/PAC,
  loads/stores/pairs/LSE atomics, scalar FP, and fixed-point `float2fix`.
- **Dual-mode C oracle (`tools/lift-oracle/runner_aarch64.c`):** native `ptrace` on real
  ARM64 Linux (`NT_PRSTATUS` + `NT_PRFPREG` + `PTRACE_SINGLESTEP`), automatically falling back
  to a `sigaction` alternate-stack trampoline when `ptrace` returns `ENOSYS` under
  `qemu-aarch64` (refused if `FG_ARM64_REQUIRE_PTRACE=1`).
- **Measured:** **5,728 checks, 0 mismatches** in **1.37 s** on real Graviton4 (`c8g.large`,
  Neoverse-V2), **5,936 checks, 0 mismatches** in **0.65 s** under local QEMU, and
  **60,045** libFuzzer runs with **0 crashes**.

## Oracle results side by side

| Environment | Mode | Feature mask | Checks | Mismatches | Time |
|---|---|---|--:|--:|--:|
| AWS Graviton4 (`c8g.large`, Neoverse-V2) | `ptrace` | `0x800000000000003d` (LSE, FlagM, PAuth, LRCPC, LRCPC2; CSSC absent) | 5,728 | **0** | 1.37 s |
| Local `qemu-aarch64 -cpu max,sve=off,sme=off` | `trampoline` | `0x3f` (LSE, CSSC, FlagM, PAuth, LRCPC, LRCPC2) | 5,936 | **0** | 0.65 s |

The Graviton4 instance and all temporary AWS resources were terminated immediately after
the run and verified empty. For continuous regression coverage, `.github/workflows/ci.yml`
now runs a native `arm64-lifter` job on `ubuntu-24.04-arm` with
`FG_ARM64_REQUIRE_PTRACE=1`.

## What tripped us up

- **QEMU 11.2.0 SME `SVE_MAGIC` quirk:** with default `-cpu max`, QEMU emits an SME frame
  marker that breaks `rt_sigreturn` in the alternate-stack trampoline. Passing
  `-cpu max,sve=off,sme=off` fixed the local trampoline cleanly (real Graviton4 `ptrace`
  doesn't use the trampoline).
- **Four post-build audit fixes before merge:**
  1. `lift_ldstpair` needed an explicit whitelist (`STP`/`LDP`/`LDPSW`/`STNP`/`LDNP`) so
     MTE `STGP` and LSUI `STTP`/`LDTP`/`STTNP`/`LDTNP` fall back cleanly to `Op::Intrinsic`.
  2. `lift_ldapstl_writeback` checked `(w >> 31) != 0` instead of `(w >> 30) == 3`,
     mis-sizing 32-bit `STLR`/`LDAPR` writeback instead of `W32` and `±4`.
  3. `lift_branch_reg` treated `RET Xn` with `rn != 30` as bare `Ret` instead of
     `Jump(Indirect(read_zr(rn)))`.
  4. `lift_hints` omitted `sp` from the intrinsic `args` of `PACIASP`/`PACIBSP`/`AUTIASP`/`AUTIBSP`.
- **Intentional deferral:** three minor fallback-intrinsic metadata items (`FMOV_*H*`
  GPR↔FP direction, `RPRFM` prefetch no-op, and `_ldstexclp` `rt2`) were deferred straight
  to Step 4, where SSA actually consumes `Intrinsic.defs`/`uses`.

## Verification

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass (0 warnings) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` | Pass (0 warnings) |
| `cargo run --locked -p xtask -- layers` | Pass (`layers ok: 10 crates`) |
| `fg-arch-arm64` lib/decode/effects & `fg-ir` (on Graviton4) | 20/20 & 17/17 pass |
| `cargo +1.88 check --workspace --all-targets --locked` | Pass (MSRV 1.88) |
| `ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run lift -- -max_total_time=60` | 60,045 runs (`cov: 13807`, `ft: 57775`, `rss: 267Mb`), **0 crashes** |
| `git diff --stat Cargo.lock` | Empty (0 new dependencies) |

Next up in Part 17: lifting entire recovered functions into verified, compacted Braun et al.
SSA form.

The PR: [pull/40](https://github.com/fulgurite-sec/fulgurite/pull/40).
The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
