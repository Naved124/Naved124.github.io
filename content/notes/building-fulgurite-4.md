---
title: "Building fulgurite, part 4: not grading my own homework"
series: fulgurite
date: 2026-12-15T18:57:20+05:30
draft: false
tags:
  - reverse-engineering
  - testing
  - disassembler
  - differential-testing
  - rust
description: "Every piece of Fulgurite is compared with a tool people already trust: objdump on about 5 million x86 instructions, readelf on 265,111 unwind entries, and the linker's own record of which instruction refers to what. The rule that makes it work, and the first comparison that froze my machine."
image: images/fulgurite-4-card.png
results_where: "compared, unexplained differences: 0"
results:
  - {s: ok, k: "x86 vs objdump", v: "4,996,181 instructions"}
  - {s: ok, k: "unwind tables vs readelf", v: "265,111 FDEs, 442 files"}
  - {s: ok, k: "xrefs vs the linker", v: "10 builds, every target right"}
  - {s: warn, k: "first objdump oracle", v: "froze my machine"}
---

![Each part of Fulgurite and the tool it is compared with, the rule for differences, and the first oracle that ran out of memory](/images/fulgurite-4-oracles.png)

[Part 3](/notes/building-fulgurite-3/) compared the ARM64 decoder with LLVM on every possible
word. That wasn't a one-off. It's how every piece of Fulgurite is tested: against a tool people
already trust, never against my own idea of the right answer.

## TL;DR

- **Each piece has an oracle,** an existing tool whose answer it must match: `readelf`,
  `checksec`, `llvm-readobj`, `objdump`, LLVM, and the linker itself.
- **The rule:** every difference is either explained and listed, or the test fails.
- **x86:** 4,996,181 instructions compared with objdump, with no unexplained difference.
- **Unwind tables:** 265,111 entries in 442 files, identical to `readelf`.
- **Cross-references:** checked against the linker's own record of which instruction refers
  to what. 10 builds, every target right.
- **The bug of the part:** the first comparison held everything in memory and froze my machine.

## Why an oracle

If I write the decoder and the test, both carry the same misunderstanding, and the test passes.
An independent tool doesn't share my mistakes. When we disagree, one of us is wrong, and finding
out which is the point.

## Where the CPU and objdump disagree

The x86 decoder builds on the iced library. Its listing is compared line by line with
`objdump -d`: address, bytes and text. The full run covered 4,996,181 instructions from libraries
full of unusual code: libavcodec (AVX-512), libLLVM, libstdc++, libcrypto (SHA, AES), libc, libm.

Some differences are objdump's, not mine. Where objdump and the CPU disagree about what an
instruction is, Fulgurite follows the CPU:

- `wait` followed by an x87 instruction is two instructions to the CPU. objdump prints them as
  one.
- A redundant REX prefix is part of the instruction. objdump prints it as a separate line.
- Encodings that fault on a real CPU, such as `lock` on a register operand, are decoded by
  objdump as if they were valid.

The test accepts exactly those documented cases, checked byte by byte. Anything else fails.

Two more traps the oracle walked into:

- **Two binutils versions.** CI's Ubuntu ships binutils 2.42 and my Arch machine 2.47. They spell
  some instructions differently. Each difference was reproduced in a container and classified.
- **An oracle that went online.** On Arch, objdump is set up to download debug symbols, and it
  did, in the middle of the test, using symbols the file doesn't contain. The oracle now runs
  objdump offline.

## The comparison that froze my machine

My first objdump oracle read objdump's whole output, and Fulgurite's whole listing, into memory,
then compared them. On a 172 MB library, libLLVM, it used several gigabytes and stalled the
machine.

The fix was the design I should have started with: read objdump line by line, stream the
listing, and keep only the part where the two overlap. Peak memory: 94 MB. `fulg disasm`
streams the same way, because a big library has tens of millions of instructions, and none of
them need to be in memory at once.

## The linker's answer key

Cross-references ("which instructions refer to this address?") are harder to check. No tool
prints a list I could trust as truth.

But the linker knows. Link a program with `--emit-relocs` and the linker keeps its record of
every instruction it patched and the address it pointed it at. That's an answer key.

The test program is built 10 ways: gcc and clang, as PIE, shared library and fixed address,
32-bit PIC, and AArch64. In every build, every relocated instruction is reached, every one has
a reference, and every target that can be computed is right.

## Unwind tables, entry for entry

Function recovery (part 5) starts from the unwind tables (`.eh_frame`) compilers leave in most
binaries. Fulgurite's reader is compared with `readelf --debug-dump=frames` on 442 files:
x86-64, i386 and AArch64 executables and libraries. 265,111 entries, identical.

## Fuzzing the analysis, not just the parser

Parsers are the usual fuzzing target. Analysis code needs it too. A fuzzer on function recovery
found a panic: a branch into bytes that don't decode made a block with no instructions, and a
later check built an invalid range from it.

## Next

Part 5: a claim can't exist without its evidence. The fact store under every answer, how
function recovery is measured, and five rules I threw away because they were wrong.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
