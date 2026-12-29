---
title: "Building fulgurite, part 13: v0.2.0 — 99.46% recall, 99.79% precision across 4,154 stripped binaries"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - binary-analysis
  - benchmark
  - rust
  - release
description: "Rerunning the full 5-tool benchmark on 4,154 stripped binaries after fixing PE tables, Go pclntab, AArch64 linker relaxation, and unwindless recovery: #1 on both recall and precision with zero regressions across 36 configs, a pipefail bug on the run, and the two gaps that remain."
image: images/fulgurite-13-card.png
results_where: "4,154 stripped binaries, 36 configs, 5 tools (2026-12-27)"
results:
  - {s: ok, k: "overall recall (4,154 binaries)", v: "98.17% → 99.46% (#1 of 5)"}
  - {s: ok, k: "overall precision", v: "99.09% → 99.79% (#1 of 5)"}
  - {s: ok, k: "regressions across 36 configs", v: "0"}
  - {s: ok, k: "v0.2.0 release + Zenodo DOI", v: "10.5281/zenodo.25697991"}
  - {s: warn, k: "clang-O2-nounwind recall", v: "79.89% (still behind)"}
  - {s: warn, k: "mingw32-O2 precision", v: "81.75% (still behind)"}
---

![v0.2.0 5-tool benchmark results across 4,154 stripped binaries and key gains from v0.1.0](/images/fulgurite-13-benchmark.png)

In [Part 7](/notes/building-fulgurite-7/), the `v0.1.0` benchmark across 4,154 stripped
binaries showed four clear losses: PE jump tables, Go binaries, AArch64 linker-relaxed
prologues, and binaries compiled without unwind tables. angr edged Fulgurite out on overall
recall (`98.52%` vs `98.17%`) because of them.

Parts 9 through [12](/notes/building-fulgurite-12/) fixed each of those four root causes in
separate PRs. This post covers the full 5-tool rerun on those fixes and the `v0.2.0`
release.

## TL;DR

- **Same benchmark rules as `v0.1.0`:** 4,154 stripped binaries, 36 build configs,
  1,219,006 true functions, three `m8a.2xlarge` Ubuntu 24.04 servers, 1,800-second cap per
  binary, default settings, isolated environments.
- **#1 on both overall metrics:** Fulgurite moved from `98.17% / 99.09%` to **99.46% recall /
  99.79% precision** with 0 errors and **0 regressions across all 36 configs**.
- **Runtime:** Fulgurite + scoring took 120 seconds wall time (930.2 seconds single-thread
  CPU summed across all 4,154 binaries).
- **Still honest about what's behind:** `clang-O2-nounwind` recall is `79.89%` (Binary Ninja
  `95.36%`, angr `97.76%`), and `mingw32-O2` precision is `81.75%` (Binary Ninja `90.82%`,
  Ghidra `99.63%`, rizin `99.76%`).
- **Released as `v0.2.0`:** 12 signed and attested release assets, archived on Zenodo at
  `10.5281/zenodo.25697991`.

## The full scoreboard

All 4,154 stripped binaries, 1,219,006 true functions (entry addresses only, totalled over
every function of every binary):

| Tool | Recall | Precision | Errors |
|---|--:|--:|--:|
| Fulgurite (`1f064c9`) | **99.46%** | **99.79%** | 0 |
| Binary Ninja Free (`6.0.10905-Stable`) | 97.70% | 91.90% | 0 |
| Ghidra (`12.2 PUBLIC`) | 63.47% | 98.09% | 0 |
| angr (`10.0.8`) | 98.52% | 72.30% | 2 |
| rizin (`0.9.1`) | 57.17% | 97.18% | 0 |

angr's 2 failures were `gcc-O0-m32/findutils-find` and `gcc-O0-m32/findutils-locate`
(`AngrExitError: Cannot execute following jumpkind Ijk_MapFail`), counted as nothing found
under the benchmark rules. No tool hit the 1,800-second timeout.

On the M1 gate (`gcc-O2` and `clang-O2`, 308 binaries, 56,583 true functions), nothing
regressed:

| Tool | Recall | Precision |
|---|--:|--:|
| Fulgurite | **99.96%** | 99.99% |
| Binary Ninja | 97.38% | 94.29% |
| Ghidra | 49.81% | 96.97% |
| angr | 99.35% | 88.54% |
| rizin | 48.36% | **100.00%** |

## What the four PRs actually moved

Across all 36 configs, there were zero regressions from `v0.1.0` to `v0.2.0`. The biggest
jumps came straight from the four PRs:

| Config | Recall (`v0.1.0 → v0.2.0`) | Precision (`v0.1.0 → v0.2.0`) |
|---|--:|--:|
| **all 4,154 binaries** | 98.17% → **99.46%** (+1.29 pp) | 99.09% → **99.79%** (+0.70 pp) |
| `go-arm64` | 90.91% → **100.00%** (+9.09 pp) | 80.98% → **100.00%** (+19.02 pp) |
| `go-amd64` | 89.40% → **100.00%** (+10.60 pp) | 82.94% → **99.99%** (+17.05 pp) |
| `go-386` | 91.29% → **100.00%** (+8.71 pp) | 85.87% → **99.99%** (+14.12 pp) |
| `aarch64-clang-O2` | 97.06% → **100.00%** (+2.94 pp) | 95.80% → **100.00%** (+4.20 pp) |
| `aarch64-clang-O0` | 99.63% → **100.00%** (+0.37 pp) | 98.90% → **100.00%** (+1.10 pp) |
| `gcc-O2-nounwind` | 72.14% → **98.60%** (+26.45 pp) | 99.05% → **99.88%** (+0.82 pp) |
| `clang-O2-nounwind` | 65.96% → **79.89%** (+13.93 pp) | 98.47% → **99.49%** (+1.02 pp) |
| `mingw64-O2` | 99.70% → **99.91%** (+0.21 pp) | 94.19% → **98.98%** (+4.79 pp) |
| `mingw64-O0` | 99.84% → **99.94%** (+0.10 pp) | 96.15% → **99.59%** (+3.43 pp) |
| `mingw32-O2` | 90.85% → **97.07%** (+6.21 pp) | 76.47% → **81.75%** (+5.28 pp) |

The corpus was rebuilt once for `v0.2.0` (`fulg` itself was compiled at `1f064c9` with
`rustc 1.101.0`, accounting for the +1,508 true functions compared with `v0.1.0`'s
1,217,498). Every server verified all 8,309 corpus files against `SHA256SUMS` before
starting.

## What broke on the benchmark run

The run hit a scripting bug under `set -euo pipefail`:

```sh
find ... -exec grep -l '^# failed:' {} + | wc -l
```

When zero binaries failed in a chunk, `grep` exited with status `1`, and `pipefail` halted
the runner before the S3 upload (and before `rizin` started). Zero exports were lost: we
recovered the finished lists over SSM, ran `rizin` to completion (0 failures), and scored
everything cleanly.

Binary Ninja Free also had 56 first-pass start-up failures where the GUI welcome notice
never appeared; the single allowed retry redid all 56 with zero final errors.

Wall-clock seconds per server (`JOBS=8`):

| Step | Seconds |
|---|--:|
| Binary Ninja, first pass / retry | 18,324 / 295 |
| Ghidra, first pass / retry | 11,312 / 8 |
| angr, first pass / retry | 2,454 / 9 |
| rizin, first pass / retry | 1,128 / 8 |
| Fulgurite build / Fulgurite and scoring | 8 / 120 |

These times are **not** a speed comparison: the other tools ran 8 binaries at once including
process startup, Binary Ninja Free waits for its GUI and 10 idle seconds per binary, Ghidra's
own threads contended with each other, and each tool was run once.

## Where Fulgurite is still behind

Two configs still have real room to improve:

| Config | Fulgurite recall | Fulgurite precision | Ahead of Fulgurite |
|---|--:|--:|---|
| `clang-O2-nounwind` | 79.89% | 99.49% | recall: Binary Ninja 95.36%, angr 97.76%; precision: Ghidra 99.95%, rizin 100.00% |
| `gcc-O2-nounwind` | 98.60% | 99.88% | recall: Binary Ninja 99.34%, angr 99.09%; precision: rizin 100.00% |
| `mingw32-O2` | 97.07% | 81.75% | recall: Binary Ninja 99.43%; precision: Binary Ninja 90.82%, Ghidra 99.63%, rizin 99.76% |
| `mingw64-O0`, `mingw64-O2` | 99.94%, 99.91% | 99.59%, 98.98% | recall: Binary Ninja 100.00%; precision: Ghidra 99.78% / 99.23%, rizin 99.72% / 99.76% |

The `clang-O2-nounwind` gap lines up with the unrecovered frameless prologues we refused to
guess at (remember dropping `push rax` in Part 12 when it measured 88.89%). Better function
recovery there will come from actual IR-level analysis rather than fragile byte patterns.

## Shipping v0.2.0 and what's next

- **Benchmark PR:** `#35` (`docs/benchmark-v0-2-0`, `75b1e38`)
- **Release PR:** `#36` (`release/v0.2.0`, `ad5ec29`), 12 signed and attested assets
- **Zenodo archive:** version DOI `10.5281/zenodo.25697991` (concept DOI
  `10.5281/zenodo.25066194` now resolves to `v0.2.0`)

With function recovery in solid shape, Milestone **M2 (IR stack)** is next: a bit-precise
LIR/MIR core, x86-64/x86-32 and AArch64 lifters checked directly against real CPUs via
`ptrace`, Braun et al. SSA construction, stack/ABI recovery cross-checked with `.eh_frame` and
`.pdata`, and `fulg ir`.

The full benchmark data and scripts: [docs/benchmark/v0.2.0](https://github.com/fulgurite-sec/fulgurite/tree/main/docs/benchmark/v0.2.0).
The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
