---
title: "Building fulgurite, part 9: when jump tables look like 360 fake functions"
series: fulgurite
date: 2026-12-27T10:13:21+05:30
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - windows-pe
  - control-flow
  - function-recovery
  - rust
description: "Closing the first 0.1.0 precision gap: why 360 computed-goto labels in Windows Lua and spilled 32-bit switch indices looked like standalone functions, and the four control-flow fixes that keep internal tables inside their owner."
image: images/fulgurite-9-card.png
results_where: "local VM + switch probe, after PR #31"
results:
  - {s: ok, k: "64-bit PE probe, precision", v: "85.71% → 96.55%"}
  - {s: ok, k: "32-bit PE probe, precision", v: "85.00% → 98.55%"}
  - {s: ok, k: "no-unwind ELF probe, precision", v: "54–57% → 100%"}
  - {s: warn, k: "32-bit PE probe, recall", v: "80.95%, next pass"}
  - {s: warn, k: "full 4,154-binary rerun", v: "waits for 0.2.0"}
---

![Why computed-goto tables and spilled 32-bit switch bounds lowered precision in 0.1.0, the four fixes in PR #31, and the before-and-after local probe numbers](/images/fulgurite-9-tables.png)

[Part 8](/notes/building-fulgurite-8/) shipped 0.1.0 with its losses published in the repository.
In [Part 7](/notes/building-fulgurite-7/)'s 4,154-binary benchmark, 64-bit Windows (`mingw64-O2`)
sat at 99.70% recall and 94.19% precision, and 32-bit Windows (`mingw32-O2`) dropped to 90.85%
recall and 76.47% precision: nearly a quarter of what Fulgurite reported on 32-bit Windows wasn't
a function.

0.2.0 closes the four measured weak spots one pull request at a time. This part is the first one
([PR #31](https://github.com/fulgurite-sec/fulgurite/pull/31)): PE unwind ranges, computed-goto
dispatch tables, and 32-bit spilled switch bounds.

## TL;DR

- **360 of 407 false positives in 64-bit Windows Lua came from one bug:** `fde_ranges()` only
  checked ELF `.eh_frame` and ignored PE `.pdata`, so `cfg.pointers` promoted Lua's internal
  computed-goto labels as standalone functions.
- **Staging `cfg.pointers` stops pointer tables from beating `main`:** scanning code-computed
  addresses (`lea`, `adrp+add`) before load-time relocations lets `_start → main` and the
  reachable call graph settle before relocated dispatch arrays are inspected.
- **Verified dispatch tables stay inside their owner:** indexed indirect jumps
  (`jmp [base + idx * word]`) whose entries behave like internal handlers are kept as blocks of
  the jumping function, while `unresolved` stays set so no-return analysis stays conservative.
- **32-bit x86 spills switch bounds to the stack:** adding `Effect::Store` and frame-slot
  tracking (`[rsp/rbp + disp]`) carries the bound across the spill and reload.
- **Local probe precision:** `pe64.exe` 85.71% → 96.55%, `pe32.exe` 85.00% → 98.55%, and
  no-unwind ELF 54–57% → 100.00%. 32-bit PE recall is still 80.95%, waiting for the no-unwind
  pass.

## 360 fake functions in one binary

On `mingw64-O2`, Lua's bytecode interpreter uses a computed-goto dispatch table (`disptab`): an
array of code addresses pointing to labels inside `luaV_execute`. Every entry is relocated into
`.rdata`.

On ELF, Fulgurite didn't promote any of them. `cfg.pointers` asks `fde_ranges()` whether a
candidate address falls strictly inside an existing function's unwind range; if it does, it is an
internal label, not a function.

The PE loader already parsed `.pdata` (`ExceptionTable` and `ExceptionFragment`), and the seed
pass already used `.pdata` to seed function starts. `fde_ranges()` simply never looked at PE
seeds — it only checked ELF `.eh_frame`. As a result, every entry in Lua's dispatch table looked
like an uncovered code address, producing 360 of the 407 false positives in that one binary.

Generalizing `fde_ranges()` to `unwind_ranges()` brings PE `.pdata` ranges into the same check,
enables PE range-exit tail-call detection, and records PE exception fragments — while keeping
`fde_facts()` ELF-only so `.pdata` entries aren't promoted twice.

## When the pointer table beats `main`

32-bit Windows (`mingw32-O2`) has no `.pdata`, and ELF binaries built with
`-fno-asynchronous-unwind-tables -fno-unwind-tables` have no `.eh_frame`. With no unwind range
around `luaV_execute`, `unwind_ranges()` can't filter `disptab` on its own.

There was a second problem underneath it. On a position-independent `-nounwind` ELF, `_start`
hands `main`'s address to `__libc_start_main` through an `lea`, while `.data.rel.ro` holds
`RELATIVE` relocations for every entry in `disptab`. Because `cfg.pointers` scanned code
instructions and load-time relocations in the same round, it promoted `main` and every label in
`disptab` at the same time — before `main` or the function owning `disptab` had even been
decoded.

Two changes fix that order:

1. **Split `cfg.pointers` into stages:** code-computed addresses (`Code`) run first, then
   load-time relocations (`Relocs`), then fixed-address `DataWords`. That lets `_start → main`
   and the reachable call graph settle before relocated tables are scanned.
2. **Recognize indexed dispatch tables (`dispatch_tables()`):** when a decoded function contains
   an unresolved indexed indirect jump (`jmp [base + idx * word]`), Fulgurite checks the array
   at `base`. If its targets verify as internal handlers of that function — sharing its dispatch
   block, jumping back into the function, or ending in a threaded `vmbreak` indirect jump — those
   handlers are attached to the owning function instead of promoted as standalone functions, and
   calls made from inside the handlers are recovered too.

One deliberate limit: the jump block stays marked `unresolved = true`. An open-ended computed-goto
table doesn't prove every path through the function terminates, so `no-return` analysis stays
conservative.

## Eight registers aren't enough

On 32-bit x86 (`i686`), there are only eight general-purpose registers. Under `-O2`, gcc and
clang routinely check a `switch` bound with `cmp`, spill the bounded index to a stack slot
(`[esp + disp]` or `[ebp - disp]`) while computing something else, and reload it right before
`jmp [table + reg*4]`.

Fulgurite's value tracker only followed registers. As soon as the index hit the stack, the bound
was forgotten, the switch stayed unresolved, and its relocated case addresses sat loose in
`.rdata` waiting for `cfg.pointers` to promote them.

Adding `Effect::Store` for frame-relative stores in `fg-ir` and `fg-arch-x86`, and tracking
stack-slot spills and reloads in `fg-analysis::track`, carries the bound across the reload. Any
call or untracked memory write clears the tracked slots so stale bounds are never reused.

While checking PE results locally, I also caught a gap in the local test scorer (`examples/recall`
and `tests/cfg.rs`): it stripped ELF `.symtab` (`SymbolTable::Static`) when grading against
symbols, but left PE COFF symbols (`SymbolTable::Coff`) in place. Both are stripped now, and
`.iplt*` sections are excluded consistently.

## What changed on the probe

To verify all four pieces together before rerunning the full corpus, I compiled a local probe
containing a threaded computed-goto VM and a register-pressured switch loop in four
configurations:

| Configuration | Recall | Precision before | Precision after | `disptab` false positives |
|---|--:|--:|--:|--:|
| `x86_64-w64-mingw32-gcc -O2` (`pe64.exe`) | 100.00% | 85.71% | **96.55%** | 0 |
| `i686-w64-mingw32-gcc -O2` (`pe32.exe`) | 80.95% | 85.00% | **98.55%** | 0 |
| `gcc -O2` (no unwind tables) | 100.00% | 54.17% | **100.00%** | 0 |
| `clang -O2` (no unwind tables) | 100.00% | 56.52% | **100.00%** | 0 |

## What this doesn't show

- **This is a targeted local probe, not the 4,154-binary benchmark.** The five-tool AWS corpus
  rerun happens once after all four 0.2.0 fixes land, so these numbers don't replace the 0.1.0
  scoreboard yet.
- **32-bit PE recall is still 80.95% on the probe.** Fixing precision keeps fake functions out;
  finding 32-bit functions reached only through tail calls or unreferenced code without `.pdata`
  waits for the no-unwind recovery pass.
- **Dispatch-table blocks stay `unresolved` for no-return.** That avoids false no-return claims
  at the cost of not proving a VM loop never returns.

## Next

Part 10: stripped Go binaries, which ship without `.eh_frame` yet carry their own complete
function and symbol table — and the two traps Go 1.27 and Duff's device hid inside it.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
