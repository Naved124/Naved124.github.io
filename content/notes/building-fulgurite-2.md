---
title: "Building fulgurite, part 2: reading ELF and PE the way the OS does"
series: fulgurite
date: 2026-12-11T22:04:21+05:30
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - elf
  - pe
  - rust
description: "Fulgurite's ELF and PE loaders read files the way the Linux and Windows loaders do, keep the file offset of every value they report, turn malformed input into named anomalies, and are compared with readelf, checksec and llvm-readobj on every test run. Plus a one-letter bug no file on my machine could show."
image: images/fulgurite-2-card.png
results_where: "compared on every test run"
results:
  - {s: ok, k: "relocations vs readelf", v: "4,936 of 4,936, 34 files"}
  - {s: ok, k: "PE files vs llvm-readobj", v: "62"}
  - {s: ok, k: "named anomaly codes", v: "80 ELF, 96 PE"}
  - {s: warn, k: "flag-letter bug", v: "found by CI, not by me"}
---

![fulg info on /bin/true with the byte range behind each value, the tools it is checked against, and the flag-letter bug CI found](/images/fulgurite-2-provenance.png)

[Part 1](/notes/building-fulgurite-1/) was the idea: a disassembler that shows how sure it is.
None of that matters if the first step, reading the file, is wrong. So the first milestone was
only that: read ELF and PE files correctly, and prove it.

## TL;DR

- **Read what the loader reads.** For ELF that means the program headers and the dynamic
  segment, not the section headers most tools start from. For PE it means mapping the file with
  the Windows loader's own rounding rules.
- **Every value keeps its bytes.** `fulg info` prints where each answer was read, down to the
  byte range.
- **Broken input is expected.** It becomes a named anomaly, never a crash: 80 codes for ELF and
  96 for PE, each one triggered by a test.
- **Checked against the tools people trust,** on every test run: `readelf`, `checksec`,
  `llvm-readobj`, `objdump`.
- **The bug of the part:** a one-letter mismatch with `readelf` that no file on my machine could
  show. CI found it.

## Read what the loader reads

Most tools start from an ELF file's section headers. The Linux loader never reads them, and
malware often deletes them. So Fulgurite finds symbols and relocations the way the dynamic linker
does, through the dynamic segment, and uses section headers only for names. When the two
disagree, the dynamic segment wins and the disagreement becomes an anomaly.

The test for that is simple: strip a file's section headers with `objcopy` and load it again.
Same dynamic symbols, same relocations, same build ID, same verdicts.

PE files have the same problem in another shape. Many tools turn an address into a file offset
by looking up the section it falls in. The Windows loader maps the file with its own rules:
raw pointers rounded, raw sizes capped by virtual sizes, tables allowed inside the headers.
Tools that convert addresses differently disagree with Windows on crafted files. Fulgurite reads
every PE table through one image map that applies Windows' rules once.

## Every answer says where it came from

Each value the loaders report carries the byte range it was read from:

```
Type    PIE executable  (e_type DYN)   @0x10..0x11
Entry   0x2590                         @0x18..0x1f
NX      yes  PT_GNU_STACK flags RW-    @0x31c..0x31f
```

That's `fulg info` on `/bin/true`. It's the first piece of the idea from part 1: any answer
can be traced back to the bytes behind it.

The security checks work the same way. PIE, NX, RELRO, stack canary, FORTIFY, CFI and their PE
equivalents each come with the evidence that decided them. In places that goes past `checksec`:

- CFI is read the way the kernel reads it, so it still works without section headers.
- RELRO says how many GOT slots are actually inside the read-only range, and "full RELRO" with
  slots outside it is downgraded to partial.
- On Windows, the report says what a flag really does: `NX_COMPAT` on a DLL changes nothing,
  and `GUARD_CF` without instrumented code has no effect.

## Broken input is expected

A disassembler's input is often hostile. Every malformed or suspicious structure becomes a named
anomaly, such as `elf.phdr.table_truncated` or `pe.debug.truncated`, that tests and tools can rely
on. There are 80 codes for ELF and 96 for PE. A test scans the source and fails if any PE code is
never triggered.

On top of that, thousands of mutated files must load or fail cleanly, and a fuzzer ran the
loaders for 24 hours at a time. Fuzzing found real problems:

- an offset within a word of 2⁶⁴ overflowed an addition, and release builds then read the
  wrong bytes;
- three ways for a crafted file to make loading slow or use gigabytes of memory, such as PE
  import descriptors that all share one long lookup table. Each now has a limit.

## Checked against the tools people trust

| Check | Result |
|---|---|
| Relocations vs `readelf -r` | 4,936 of 4,936 match, on 34 binaries |
| Notes, libraries and run paths vs `readelf` | match on 35 binaries |
| PIE, NX, RELRO, canary, FORTIFY, CFI vs `checksec` | match on 35 binaries |
| PE headers, tables and unwind data vs `llvm-readobj` | match on 62 PE files, many built fresh on every run |

The comparison found bugs in both directions. Some were mine, such as x64 epilogue unwind codes read as
two slots each instead of one. Some were a matter of reading the other tool's source to see what it
really counts: `checksec` counts a fixed list of 18 functions for FORTIFY, while Fulgurite checks
88.

## The bug my machine couldn't show

For weeks, CI was red on one letter. On Ubuntu's `/bin/cat`, `readelf` printed a section's flags
as `WAo` and Fulgurite printed `WAR`.

My first guess was that Ubuntu's older `readelf` spells it differently. Reading the binutils
source proved that wrong. `readelf` prints `R`, for a retained section, only when the file says
it was built for GNU or FreeBSD. Ubuntu's `/bin/cat` says System V, so the same bit is a generic
OS-specific `o`. Fulgurite printed `R` for every file.

The bug was mine. It stayed hidden because no file on my machine has a retained section, so every
local test passed. A passing test proved nothing, because the input never existed.

The fix ports `readelf`'s whole rule, not just this case. A new test builds an object with a
retained section and checks it under four OS/ABIs. To be sure the test works, I put the old
behaviour back: it failed with CI's exact error.

## Next

Part 3: the ARM64 decoder I didn't write by hand. It's generated from Arm's own specification,
then compared with LLVM and binutils on every one of the 2³² possible instruction words.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
