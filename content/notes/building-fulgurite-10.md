---
title: "Building fulgurite, part 10: stripped Go binaries carry their own answer key"
series: fulgurite
date: 2026-12-28T10:16:11+05:30
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - golang
  - elf
  - windows-pe
  - rust
description: "Recovering functions and names from Go's pclntab across Go 1.2 to 1.27+ on ELF and PE: why Go 1.26 zeroed pcHeader.textStart, why 36 real CALL instructions on 386 weren't function calls, and going from 89–91% recall to 100% on stripped Go binaries."
image: images/fulgurite-10-card.png
results_where: "stripped Go 1.27.5 binaries, measured against symbols"
results:
  - {s: ok, k: "stripped gofmt (Go 1.27.5)", v: "3,228 / 3,228, 0 extra"}
  - {s: ok, k: "linux amd64, 386, arm64", v: "100% recall, 100% precision"}
  - {s: ok, k: "windows amd64 PE", v: "100% recall, 99.95% precision"}
  - {s: warn, k: "obfuscated pclntab (garble)", v: "not covered"}
  - {s: warn, k: "full 4,154-binary rerun", v: "waits for 0.2.0"}
---

![Go pclntab parsing in fg-loader across Go 1.2 to 1.27+, the Go 1.26 zeroed textStart and Duff's-device CALL traps, and 100% recall across four targets](/images/fulgurite-10-pclntab.png)

[Part 9](/notes/building-fulgurite-9/) closed the PE unwind-range and pointer-table precision
gap. The next loss in [Part 7](/notes/building-fulgurite-7/)'s 0.1.0 benchmark was Go: 89.40%
recall / 82.94% precision on `go-amd64`, 91.29% / 85.87% on `go-386`, and 90.91% / 80.98% on
`go-arm64`.

Every other tool that knew how to read Go's runtime table beat Fulgurite there. This part is
about teaching `fg-loader` to read it across Go 1.2 to 1.27+ — and the two traps that showed up
only when tested against real Go 1.27 binaries.

## TL;DR

- **`strip` deletes `.symtab`, not `pclntab`:** the Go runtime needs `pclntab` to print stack
  traces and scan stacks for garbage collection, so stripped ELF and PE Go binaries keep their
  function boundaries and names in mapped memory.
- **`fg-loader` now parses Go 1.2–1.27+ `pclntab`** (`0xfffffffb`, `0xfffffffa`, `0xfffffff0`,
  `0xfffffff1`) on ELF and PE — by section name, `runtime.pclntab`, or aligned magic scan on
  stripped PE `.rdata` and sectionless ELFs — with five tested `go.pclntab.*` anomaly codes.
- **Trap 1: Go 1.26+ zeroed `pcHeader.textStart`.** Guessing the start of the executable
  `PT_LOAD` segment is off by `0x1000` bytes on Linux ELF, so the loader locates
  `runtime.moduledata` in mapped memory and reads `runtime.text` (and `textsectmap`) the way
  the Go runtime does.
- **Trap 2: 36 real `CALL` instructions on 386 weren't functions.** They were Duff's-device
  interior calls into `runtime.duffzero`; calls strictly inside a `GoPclntab` range now stay
  cross-references without splitting the function.
- **Measured locally:** stripped Go 1.27.5 `/usr/lib/go/bin/gofmt` went from 191 extras to
  3,228 / 3,228 functions at 100.00% recall and 100.00% precision, with every call in
  `main.main` symbolized in `fulg disasm`.

## `strip` removes `.symtab`, not `pclntab`

C and Rust binaries on Linux ship `.eh_frame` so the unwinder can walk stack frames. Go doesn't
use `.eh_frame` for Go code. Instead, the Go linker writes a read-only PC/line table
(`pclntab`: `runtime.pcHeader`, `functab`, `_func` records, and `funcnametab`) into the binary.
Because the runtime uses it for stack traces, reflection, and garbage-collector stack maps,
`strip` leaves it untouched.

Without reading `pclntab`, Fulgurite could only find Go functions reachable by direct calls or
pointers from the entry point. Uncalled interface and reflection methods accounted for the
missing 9–11%, and Go metadata words in fixed-address images produced false positives.

`crates/fg-loader/src/gopclntab.rs` now parses all four table formats from Go 1.2 through Go
1.27+:

- `0xfffffffb` (Go 1.2–1.15)
- `0xfffffffa` (Go 1.16–1.17)
- `0xfffffff0` (Go 1.18–1.19)
- `0xfffffff1` (Go 1.20–1.27+)

On ELF, it looks for `.gopclntab` or `.data.rel.ro.gopclntab`, then `runtime.pclntab`, and falls
back to a 4-byte aligned magic scan with structural header checks. That scan is what makes
stripped PE binaries (where `pclntab` lives unnamed inside `.rdata`) and sectionless ELFs work.

Each recovered entry becomes a `SeedKind::GoPclntab` seed with its end address and a
`SymbolTable::GoPclntab` symbol (`Status::Declared`, confidence `0.98`). Keeping `GoPclntab` in
its own symbol table matters for honesty: `LoadedBinary::is_stripped()` still reports `true`
when `.symtab` or COFF symbols are gone, while `fulg symbols --table gopclntab`, `fulg info`,
and `fulg disasm` can still use the recovered names. Five anomaly codes (`go.pclntab.*`) report
truncated, unsorted, out-of-code, or over-limit tables, and every code is triggered by a test.

## Trap 1: Go 1.26 zeroed `pcHeader.textStart`

From Go 1.18 onward, `functab` stores 32-bit offsets relative to `runtime.text` instead of full
virtual addresses. Most `pclntab` parsers read that base address from `pcHeader.textStart`.

Testing against the local Go 1.27.5 compiler broke that assumption immediately: starting in Go
1.26, the linker writes `0` into `pcHeader.textStart`.

The tempting fallback — using the start of the executable `PT_LOAD` segment — is wrong by 4 KB
on Linux ELF. Go links with `-z noseparate-code` layout where the executable segment starts at
`0x400000` (mapping the ELF headers and `.note.go.buildid`), while `.text` begins at `0x401000`.
When section headers are present you can read `.text`, but on a sectionless ELF there is no
`.text` header to check.

The real answer is the same place the Go runtime reads it: `runtime.moduledata`. Its first word
points to `pcHeader`, and field 22 holds `runtime.text` (plus `textsectmap` for multi-section
code). Scanning mapped read-only/data memory for a `moduledata` record pointing at our
`pcHeader` recovers the exact base address on both stripped PE and sectionless ELF, falling back
to `pcHeader.textStart`, `runtime.text`, and `.text` for older Go versions.

## Trap 2: 36 real `CALL` instructions that aren't function calls

With `pclntab` wired into `seeds` and added to `unwind_ranges()` (so interior jump tables and
data words aren't promoted), recall jumped to 100% across all four targets.

Precision on `linux/386` was still only 98.01%: 37 extra "functions".

Checking those 37 addresses turned up two different bugs:

1. **36 of them were real `CALL` instructions** targeting addresses inside `runtime.duffzero`. Go
   zeroes and copies stack frames using Duff's device — one unrolled function whose callers
   `CALL` directly into dozens of interior instruction offsets depending on how many bytes need
   zeroing. To a normal call-target pass, a direct `CALL` is strong evidence that a function
   starts there. Inside `duffzero`, promoting those offsets invented 36 fake functions and
   shattered `duffzero`'s control-flow graph.
   The fix skips `cfg.calls` function promotion when a direct call lands strictly inside a
   `GoPclntab` range (`start < target < end`), while keeping every call cross-reference intact.
   This rule is never applied to `.eh_frame`, where hand-written assembly sometimes shares one
   FDE across multiple entry points.
2. **The 37th extra (`0x8048c02`)** was a `.gopclntab` word pointing into zero-filled ELF
   header-page padding (`00 00`), which decodes on x86 as `add [eax], al`. Excluding mapped ELF
   file, program, and section headers plus metadata segments (`PT_PHDR`, `PT_INTERP`, `PT_NOTE`,
   `PT_DYNAMIC`, `PT_GNU_EH_FRAME`, `PT_GNU_RELRO`) from `cfg.pointers`, ignoring comparison,
   test, and bitmask immediates (`cmp rdx, 0x400000`) on fixed-address images, and rejecting x86
   `00 00` padding in `DataWords` removed that last extra too.

## Measured against stripped symbols

Every binary below had its `.symtab` or COFF symbol table stripped before analysis and was graded
against the removed symbols (excluding `SymbolTable::GoPclntab` and linker markers like
`runtime.text`, `runtime.etext`, and `go:buildid` from the answer key):

| Stripped Go 1.27.5 binary | True functions | Recall | Precision | Extras |
|---|--:|--:|--:|--:|
| `/usr/lib/go/bin/gofmt` (`linux/amd64`) | 3,228 | **100.00%** | **100.00%** | 0 *(was 191)* |
| Go test program (`linux/amd64`) | 1,798 | **100.00%** | **100.00%** | 0 |
| Go test program (`linux/386`) | 1,824 | **100.00%** | **100.00%** | 0 |
| Go test program (`linux/arm64`) | 1,759 | **100.00%** | **100.00%** | 0 |
| Go test program (`windows/amd64` PE) | 1,888 | **100.00%** | **99.95%** | 1 |

Running `fulg disasm /usr/lib/go/bin/gofmt main.main` on the stripped binary now names every
function call target from `pclntab`.

## What this doesn't show

- **Obfuscated Go binaries aren't covered.** Tools like `garble` that scramble or zero out
  `pclntab` magic and function names won't parse as a valid table; malformed tables emit
  `go.pclntab.*` anomalies and fall back to control-flow recovery.
- **`cgo` C functions sit outside `pclntab`.** When `.eh_frame` or `.pdata` is present they are
  recovered there; without unwind tables they wait for the no-unwind pass.
- **The 4,154-binary five-tool benchmark hasn't been rerun yet.** That runs once on AWS after
  the remaining two 0.2.0 fixes land.

## Next

Two weak spots left from the 0.1.0 benchmark: AArch64 clang `-O2` (97.06% recall / 95.80%
precision), and C/C++ binaries built without unwind tables (66–72% recall).

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
