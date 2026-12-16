---
title: "Building fulgurite, part 5: a claim can't exist without its evidence"
series: fulgurite
date: 2026-12-16T23:23:30+05:30
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - control-flow
  - function-recovery
  - rust
description: "Under every Fulgurite answer is a fact store: each claim has a status, a confidence and its evidence, and can't be built without them. Function recovery on top of it, measured against symbols, and five plausible rules I measured and threw away because they were wrong."
image: images/fulgurite-5-card.png
results_where: "measured against symbols"
results:
  - {s: ok, k: "static glibc, functions found", v: "99.91%"}
  - {s: ok, k: "no-return precision", v: "99.44% → 100%"}
  - {s: warn, k: "rules measured and dropped", v: "5"}
  - {s: warn, k: "unresolved jumps, Rust program", v: "561 → 260"}
---

![One fact from fulg functions with its status, confidence and evidence, what follows from that, and five rules I measured and threw away](/images/fulgurite-5-facts.png)

[Part 4](/notes/building-fulgurite-4/) was about checking each piece against an existing tool.
This part is about what sits under every answer: the fact store, and the first analysis built on
it, finding functions.

## TL;DR

- **Every claim is a fact** with a status, a confidence and its evidence. A fact can't be built
  without evidence.
- **Rejections are sticky.** A claim a person rejects stays rejected, whatever analysis produces
  it again.
- **Change one input and only what depends on it is recomputed.**
- **Function recovery** on stripped binaries, measured against their symbols: static glibc
  99.91% of functions found. No-return analysis took precision from 99.44% to 100%, and every
  no-return claim was checked by hand.
- **Five rules I measured and threw away,** written down instead of hidden.

## The fact store

Every answer Fulgurite gives, such as "a function starts here" or "this function never
returns", is stored as a fact:

- **a claim:** what is being said;
- **a status:** inferred by an analysis, declared by the file (headers, symbols, unwind tables),
  observed at run time, set by a person, or rejected by one;
- **a confidence,** with a bucket name (certain, strong, weak) so people don't have to read
  numbers;
- **evidence:** what made the analysis say it, down to file bytes;
- **inputs:** the facts it was derived from.

The constructor refuses a fact without evidence. That's the whole idea of part 1, enforced by
the type system.

When an input changes, everything derived from it is marked dirty and recomputed, not deleted.
When a person rejects a claim, a rejected fact sits next to it and wins, so running the analysis
again can't bring it back.

The store is saved to a SQLite cache, and the cache is never trusted. A changed claim, an
impossible confidence or a dependency cycle makes it refuse the whole file instead of loading
half of it.

## Finding functions

`fulg functions` starts from what the file declares (the entry point, constructors, exports, the
unwind tables), then follows control flow: calls, jumps, tail calls, jump tables. Each function
it reports says how it was found:

```
0x2590  1.00 Certain  seeds          entry point
0x20bd  0.90 Strong   cfg.unwind     unwind information (.eh_frame) covers 0x20bd..0x2135
0x25f0  0.76 Weak     cfg.tailcalls  jump from 0x2684 in the function at 0x2680 leaves it
```

To measure it, the static symbol table is removed (what `strip` does) and the symbols become the
answer key:

| Binary | Functions | Found | Precision |
|---|--:|--:|--:|
| Rust release binaries (5) | 10,024 | 100% | 100% |
| Static glibc program, gcc `-O2` | 1,067 | 99.91% | 100% |
| Python extension, with and without unwind tables | 129 | 100% | 100% |

Precision on static glibc was 99.44% before no-return analysis: knowing that a call to `exit`
or `abort` never comes back stops the analysis from following code that never runs. With it,
precision is 100%. I checked every no-return claim by hand: all 23 in
static glibc, all 45 in the system's `libc.so.6`, and a sample of the 110 in `libstdc++`.

Jump tables came next. On the Rust test program, unresolved indirect jumps fell from 561 to 260.
260 is still a lot, and each one is listed, not hidden.

## Five rules I threw away

Each of these sounded right, was measured against symbols, and was removed because it was wrong:

1. **"An unwind entry reached by a jump is a split-off part of a function."** It swallowed
   functions that are reached only by tail calls.
2. **"A jump that leaves the caller's unwind range is a tail call."** Hand-written assembly has
   unwind entries that cover only part of a function. Precision fell to 74%.
3. **"A backward jump before the caller's entry is a tail call."** Without unwind tables, gcc
   puts split-off parts before their function.
4. **"A thunk is at most two instructions."** Ubuntu's gcc adds `endbr64` by default, so a
   wrapper is three. CI found this one.
5. **"Any `lea` of a code address is a function pointer."** glibc's string functions take the
   addresses of their own labels. Precision fell to 95%.

A rule that's wrong in a measurable way is worse than no rule. Each replacement is narrower, and
the reason is written next to it.

## What isn't solved

Without unwind tables there's much less to start from. A first sample run, not the real
measurement, found only about two thirds of the functions in clang builds without unwind tables.
Functions reached only through pointers or tail calls have no other starting point. That's the
first thing to fix, and the full measurement will show where it stands.

## Next

Part 6: going open source, and running a one-person project like a company.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
