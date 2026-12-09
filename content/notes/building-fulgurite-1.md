---
title: "Building fulgurite, part 1: a disassembler that admits when it's guessing"
date: 2026-12-09
series: fulgurite
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - disassembler
  - rust
description: "Why I'm building a disassembler and decompiler when IDA, Ghidra and Binary Ninja exist: every claim it makes carries how sure it is and why, what I struck off my own list as not new, where it will be weaker, and the rule that a release doesn't ship below the best tool measured."
image: images/fulgurite-1-card.png
results_where: "the rules, before any code"
results:
  - {s: ok, k: "every claim", v: "confidence + evidence"}
  - {s: ok, k: "ships only if", v: "≥ best tool measured"}
  - {s: warn, k: "code vs data", v: "undecidable"}
  - {s: warn, k: "weaker on", v: "decompiler polish"}
---

![The usual function list next to fulg functions on a stripped /bin/true: the entry point is certain, a function the unwind tables describe is strong, one only reached by a jump is weak](/images/fulgurite-1-confidence.png)

## The problem

Open any binary in a disassembler and you get pages of confident-looking output: function
boundaries, names, types, pseudocode that reads almost like C.

Most of it is a guess.

Compilation throws away names, types, struct layouts and often where one function ends and the
next begins. The tool rebuilds them with heuristics. Some of those heuristics are rock solid and
some are a coin flip, and the output looks exactly the same either way. Even the most basic
question, *are these bytes code or data?*, is undecidable in general. Every tool is betting.

Two people lose here. A beginner can't tell a solid deduction from a coin flip. An expert can,
but spends their time re-checking things the tool already knew were shaky.

There's a second problem I care about. Point a beginner at a whole binary and they get thousands
of lines with no idea where to look. Experts read with a question in mind and ignore 99% of the
output. Tools don't help you learn which questions to ask.

## Why build one when IDA, Ghidra and Binary Ninja exist

They're excellent, and decades of tuning went into them. If you need to reverse something today,
use them.

But none of them tells you how sure it is. So
[fulgurite](https://github.com/fulgurite-sec/fulgurite) is built around one idea: **its guesses are
visible, explainable and reversible.**

- **Every claim carries a confidence and its evidence.** "This is a function" comes with how sure
  the tool is and which bytes made it think so.
- **Any result can answer "why does it say this?"**, down to the source bytes.
- **Rejections are sticky.** If I tell it a guess is wrong, it stays wrong when the analysis runs
  again.
- **It can supply the question.** "Is the stack executable?" highlights what matters and dims the
  rest.

The name: a fulgurite is the glass that forms when lightning hits sand. Its shape is a permanent
record of the exact path the lightning took. That's what I want for every output token: the
path back to the bytes it came from.

## What I struck off my own list

Before writing code I compared the big tools feature by feature, and I had to cross things out.
Static and dynamic analysis in one model, symbolic queries, Go support, git-based collaboration,
AI assistants: IDA, Binary Ninja, Ghidra or their plugins already ship all of these. Fulgurite
will still have them, because users expect them, but claiming any of them as new would be
dishonest.

I also wrote down where I'll be **weaker**: decompiler polish that took others 10 to 30 years,
dozens of architectures against my two, years of curated signature databases. Each one got a
counter-measure in the design, and none of them is "it'll be fine".

And the rule that keeps all of this honest: **"better" is measured, not claimed.** Every release
runs the same public corpus through Ghidra, Binary Ninja, angr, rizin and Fulgurite. If Fulgurite
falls below the best of them on any metric in its scope, the release doesn't ship.

IDA isn't on that list, and not by choice. Its licence doesn't allow a competing tool to
benchmark it or publish its performance, and Fulgurite is a competing tool. I found that out
before publishing a single IDA number, and took IDA out of the measurement.

## Where it stands

It isn't released yet. The first version ships only when it does one specific job that can be
described, declared and benchmarked against existing tools. So far it reads ELF and PE files,
decodes x86 and ARM64, and finds functions and cross-references, each one with how sure it
is and how it was found. The diagram above is real output.

The code is open, under Apache-2.0:
[github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).

## Next

Part 2: reading ELF and PE files the way the operating system does, checked against `readelf`
and `llvm-readobj`, and the one-letter bug a test on my machine could never have caught.
