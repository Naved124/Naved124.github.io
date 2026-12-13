---
title: "Building fulgurite, part 3: I didn't write the ARM64 decoder, I generated it"
series: fulgurite
date: 2026-12-13T08:08:31+05:30
draft: false
tags:
  - reverse-engineering
  - arm64
  - disassembler
  - code-generation
  - rust
description: "Fulgurite's AArch64 decoder is generated from Arm's machine-readable specification: 4,393 encodings, the decode rules translated to Rust, and every one of the 2³² possible instruction words compared with LLVM and binutils. What the comparison found, including gaps in the specification itself."
image: images/fulgurite-3-card.png
results_where: "every 32-bit word"
results:
  - {s: ok, k: "encodings generated", v: "4,393, plus 314 aliases"}
  - {s: ok, k: "words compared", v: "all 2³², LLVM and binutils"}
  - {s: warn, k: "unexplained, first pass", v: "4,357 → 0"}
  - {s: warn, k: "newer than the spec", v: "37 encodings left out"}
---

![Arm's specification goes into a generator that writes 4,393 encodings, every 32-bit word is compared with LLVM and binutils, and what that found](/images/fulgurite-3-generated.png)

[Part 2](/notes/building-fulgurite-2/) was about reading files. To show code, Fulgurite also has
to decode it. For x86 it builds on the iced decoder, checked against objdump (part 4). For ARM64 I
took a different route: I didn't write the decoder at all.

## TL;DR

- **Generated, not hand-written.** A generator reads Arm's machine-readable specification and
  writes the decoder's tables: 4,393 encodings including SVE, SVE2, SME, SME2 and MOPS, plus 314
  aliases.
- **The decode rules come from Arm's pseudocode**, translated to Rust, for 1,800 checks of
  UNDEFINED and CONSTRAINED UNPREDICTABLE encodings.
- **Every 32-bit word was compared** with LLVM 23 and GNU binutils 2.47. All 4,294,967,296 of
  them.
- **What it found:** 4,357 words nothing explained. They were real bugs, all fixed. And gaps in
  the specification itself, which the generator now fills from a second source.

## Why generate it

Arm adds extensions every year. A hand-written decoder falls behind with each one, and every
instruction is a chance to mistype a bit. Arm publishes its architecture as data: a JSON
description of encodings and registers, and an XML version of the instruction set with the
decode pseudocode for each instruction.

So `tools/arm64/gen.py` reads both and writes the tables. A new extension means running the
generator again on the new release, not writing hundreds of instructions by hand.

## The hard part: rules written as prose

Most of the specification is structured. Some of it is only English. A few examples:

- `<Zn2>` is "encoded in the Zn field", but it really means Zn+1 modulo 32 (16 for predicates).
- SVE shifts and indexes depend on the element size, read from another field.
- `msr pm, #imm` takes its immediate from one bit of a field, not the whole field, and the text
  says so only for that one register.
- Whether `add` prints `lsl` or `uxtw` depends on whether a register is the stack pointer, and
  for the flag-setting forms only one of them counts.

Each of these became a rule in the generator, and each was found the same way: by comparison.

## Every word, not a sample

The comparison runs LLVM's disassembler in the same process, plus binutils' `libopcodes`, over
all 4,294,967,296 possible words:

- **99.70%** give the same text, or every decoder calls the word invalid.
- **The rest** fall into categories, each checked against the specification. Examples: number
  spelling (decimal or hexadecimal), CONSTRAINED UNPREDICTABLE words that tools treat
  differently, and instructions newer than LLVM 23.
- **4,357 words** fit no category. Every one led to a bug in my generator. After the fixes,
  re-comparing those regions gives 0.

Two checks keep the fixes honest:

- **A fingerprint** of every word's result, per block of 65,536 words, before and after each fix.
  The `msr pm` fix changed exactly 2 words. The system-instruction fixes changed 8 blocks, all in
  the system space.
- **A hidden-bit audit:** in every encoding that has aliases, each free bit was flipped. Two
  different words give the same text only where Arm's own decode ignores that bit.

A smaller version runs on every `cargo test`: 60,000 random words, 3 from inside every encoding,
and every system register and operation, compared with `llvm-mc`. Unexplained differences: 0.

## Gaps in the specification itself

The comparison also found places where the specification disagrees with itself. The instruction
pseudocode's `SysOp()` leaves out some cache and TLB maintenance operations (`DC`, `TLBI`,
`PLBI`) that the register description defines. Without them, those instructions printed as a
bare `sys`.

The generator now takes them from the register description, and it stops with an error if the
two sources ever disagree, instead of picking one quietly.

## What it doesn't do

- 37 encodings newer than the specification release I used are not decoded. They are left out,
  not guessed.
- Data inside code (literal pools) is still decoded as instructions. Telling them apart is an
  analysis step, not a decoder one.

## Next

Part 4: not grading my own homework. How each piece of Fulgurite is compared with a tool people
already trust, and the first comparison that froze my machine.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
