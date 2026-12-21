---
title: "Building fulgurite, part 7: measuring it against four other tools, fairly"
series: fulgurite
date: 2026-12-21T09:51:40+05:30
draft: false
tags:
  - reverse-engineering
  - binary-analysis
  - benchmarking
  - function-recovery
  - rust
description: "How Fulgurite's function recovery is measured against Binary Ninja, Ghidra, angr and rizin on 4,154 binaries: why IDA isn't one of them, one set of rules for every tool, the baseline that was quietly reading the answer key, and a configure check that decided what the benchmark contained."
image: images/fulgurite-7-card.png
results_where: "4,154 binaries, against Binary Ninja, Ghidra, angr and rizin"
results:
  - {s: ok, k: "gcc and clang -O2, recall", v: "99.96%, best of 5"}
  - {s: ok, k: "all binaries, precision", v: "99.09%, best of 5"}
  - {s: warn, k: "no unwind tables, recall", v: "66–72%"}
  - {s: warn, k: "Go and 32-bit Windows", v: "behind"}
---

![Recall and precision of all five tools on 4,154 binaries and on gcc and clang -O2, and the configurations where Fulgurite loses](/images/fulgurite-7-results.png)

[Part 5](/notes/building-fulgurite-5/) measured Fulgurite against symbols on its own. A tool
measured only against itself proves little. This part is about measuring it against the tools
people already use, and the work of making that comparison fair.

## TL;DR

- **4,154 binaries:** 12 open-source programs, plus Rust and Go, built 36 ways, from `-O0` to
  LTO, static, 32-bit, AArch64 and Windows PE.
- **Four other tools:** Binary Ninja, Ghidra, angr and rizin. Not IDA: its licence forbids it.
- **One set of rules for every tool,** Fulgurite included: default settings, 30 minutes per
  binary, and a crash or timeout counts as a miss.
- **Two traps found before any result:** a baseline that loaded the answer key from a cache, and
  a build check that silently changed what the corpus contained.
- **Where Fulgurite loses:** without unwind tables it finds only 66–72% of functions, where Binary
  Ninja and angr find 95–99%. It is also behind on Go and on 32-bit Windows.
- **Where it wins:** on gcc and clang `-O2`, the configurations it set out to handle first, it
  finds 99.96% of functions at 99.99% precision, the best recall of the five. Over all 4,154
  binaries it has the best precision, 99.09%, and angr has the best recall, 98.52% to its 98.17%.

## Why not IDA

IDA is the tool most people would expect in a comparison like this. Its licence doesn't allow
it: Hex-Rays' terms bar competitors from using IDA, and bar anyone from using it to benchmark or
publish data on its performance.

I had already written an exporter for IDA Free. I checked it on two test binaries, read the
licence properly, and deleted it. No IDA result was kept or published. The lesson was cheap this
time: read the licence before building the benchmark, not after.

## The corpus

Twelve open-source programs, pinned by version and checksum: GNU coreutils, grep, sed,
diffutils, findutils, gawk, groff, jq, SQLite, Lua (also compiled as C++), zlib and bzip2. Plus
`fulg` itself in Rust, and four tools from the Go distribution.

Each is built in up to 36 configurations: every optimisation level for gcc and clang, static
glibc, LTO, no unwind tables, fixed-address executables, `-ffunction-sections`, with and
without `endbr64`, 32-bit x86, AArch64, and 64- and 32-bit Windows PE. That makes 4,154
binaries.

Every binary is kept twice: stripped, which is what every tool analyses, and with its symbols,
which is where the answer key comes from. The key is read by GNU binutils, not by Fulgurite's own
loader. I'm not grading my own homework.

## One set of rules

Each rule closes a way of making one tool look better than another:

- **30 minutes per binary,** wall clock, from starting the tool to its list being written. Real
  engineers don't wait longer for one binary. Fulgurite gets the same budget.
- **A tool's own failure is a miss.** A timeout or a crash counts as a binary where the tool
  found nothing, and the reason is listed. A partial list is never used.
- **Finding nothing is a result,** counted the same way.
- **Default settings, nothing tuned.** Each tool runs the analysis it ships with. Ghidra's
  Aggressive Instruction Finder stays off, as it ships; rizin runs `aaa`, the analysis its
  documentation recommends.
- **No help from outside the binary.** Each tool gets an empty home directory of its own, with no
  settings, no caches and no debug-info servers.
- **Same addresses.** Each tool loads files at its own base address. The offset is worked out
  for every binary and checked against `llvm-objdump`, so a wrong offset can't pass as a miss.

Binary Ninja Free has no scripting and no headless mode, so its exporter drives the real GUI on
an invisible screen, with `xdotool` doing what a person would: wait for analysis to finish, open
the command palette, export the linear view, read the function headers out of the file.

## The baseline that read the answer key

The first time I ran Ghidra on a stripped `/usr/bin/true`, it found 95 functions. Run again in a
clean environment, it found 39.

The difference was a cache. My machine had `true`'s debug information in its local debuginfod
cache, and Ghidra looks a stripped binary up there by its build ID. It wasn't recovering those
functions. It was reading their names from the answer key.

Nothing on screen said so. If I hadn't compared the two runs, one tool would have been measured
with help the others didn't get. So now every tool runs isolated, and the Ghidra exporter checks
Ghidra's own log: if a debug file was loaded anyway, the binary gets no list at all. It fails
closed.

## The check that decided what the corpus contained

Two coreutils builds failed on a fresh Ubuntu server: the static clang build and the gcc build
without position-independent code. Both failed on one file, `libstdbuf.so`, the only shared
library coreutils builds. Those configurations' link flags don't apply to a shared library.

Fixing that showed something worse. Before building `stdbuf`, coreutils' configure script tests
whether the system can: it links a small test program with the same flags. That test passes or
fails by accident with these flags. Two configurations said yes and then failed the real build.
Two others said no and quietly left `stdbuf` out. Nobody would ever have noticed the missing
binaries.

So the corpus now says what it contains instead of letting a build probe decide. The library gets
the configuration's flags without the three that can't apply to it, `stdbuf` is built in every
configuration, and the other 107 coreutils binaries in those builds came out byte-identical to
before.

## Running it

First a sizing run: 5 binaries from every configuration, 165 in all, through every tool on one
machine. Nothing timed out and every tool produced every list. It estimated about 69 hours of
tool time for the whole corpus, most of it Binary Ninja: driving a GUI costs about 30 seconds of
start-up per binary before any analysis.

Then the full run on three identical cloud machines, one per tool group, so each tool's timings
come from one machine: Binary Ninja on one, Ghidra then Fulgurite and the scoring on the second,
angr and rizin on the third. The corpus is built once and copied, and each machine checks all
13,216 files against their checksums before starting.

One thing the sizing run taught me about long runs: Ubuntu restarts services after a package
install, and that included the measurement itself. It restarted two minutes into the corpus
build. The build picked up where it stopped, but hours into an export it would have cost the
work in progress. The setup script now turns that off.

## Results

Recall is the share of real functions a tool found. Precision is the share of what it reported
that really is a function. Both count entry addresses only.

### Where Fulgurite loses

| configuration | Fulgurite | Binary Ninja | Ghidra | angr | rizin |
|---|--:|--:|--:|--:|--:|
| clang `-O2`, no unwind tables, recall | **65.96%** | 95.35% | 50.34% | 97.76% | 46.37% |
| gcc `-O2`, no unwind tables, recall | **72.14%** | 99.34% | 56.21% | 99.09% | 50.29% |
| Go (3 targets, 12 binaries), recall | **89.40–91.29%** | 96.31–97.81% | 64.38–100% | 99.75–100% | 99.20–99.96% |
| Go, precision | **80.98–85.87%** | 60.97–95.47% | 97.45–98.97% | 68.88–91.71% | 85.57–98.25% |
| 32-bit Windows, `-O2`, recall | **90.85%** | 99.43% | 73.27% | 88.53% | 69.17% |
| 32-bit Windows, `-O2`, precision | **76.47%** | 90.82% | 99.63% | 79.84% | 99.76% |
| AArch64 clang `-O2`, precision | **95.80%** | 98.07% | 99.98% | 86.31% | 90.53% |

The first two rows are the gap [part 5](/notes/building-fulgurite-5/) already named. Fulgurite
finds most functions through the unwind tables, which list where almost every function starts.
Take them away and it falls back on calls and jumps alone. Binary Ninja and angr find almost
every function without the tables, so it can clearly be done.

On Go, the most-missed functions are small methods such as `internal/abi.(*Type).Len`; I
haven't yet worked out why. On 32-bit Windows, almost a quarter of what Fulgurite reports isn't
a function.

### Where it wins

| | Fulgurite | Binary Ninja | Ghidra | angr | rizin |
|---|--:|--:|--:|--:|--:|
| gcc and clang `-O2` (308 binaries), recall | **99.96%** | 97.38% | 49.81% | 99.35% | 48.36% |
| gcc and clang `-O2`, precision | 99.99% | 94.30% | 96.97% | 88.54% | **100.00%** |
| all 4,154 binaries, recall | 98.17% | 97.69% | 63.42% | **98.52%** | 57.20% |
| all 4,154 binaries, precision | **99.09%** | 91.94% | 98.09% | 72.33% | 97.30% |

`-O2` from gcc and clang is the job Fulgurite was built for first, and the one its first release
will claim. There it has the best recall, and every other tool trades something away: angr
finds nearly as many functions but one in nine of its answers is wrong, and rizin is almost
never wrong but finds fewer than half. Rust is the same story: all of `fulg`'s own functions found, at 100%
precision, in all three builds.

Ghidra's and rizin's recall is low with their default analysis, and it is the same with or
without unwind tables (Ghidra 47.65% and 50.34% on clang `-O2`). So whatever they do by default,
they don't use those tables to find functions. That is their makers' choice, and both could
probably find more with extra analysis switched on. The rules say defaults, so that isn't
measured here.

### Failures and time

- **angr crashed on 2 binaries,** both 32-bit `-O0` findutils (`find` and `locate`), with the
  same error (`Ijk_MapFail`) every time. They count as binaries where it found nothing.
- **Binary Ninja Free failed to start 66 times** out of 4,154: its exporter never saw the window
  it waits for. Every tool's failures get one retry, and all 66 worked the second time. Binary
  Ninja, Ghidra, rizin and Fulgurite ended with no failures.
- **Nothing hit the 30-minute limit.**
- **Fulgurite analysed all 4,154 binaries in 392.5 seconds in total,** one thread per binary,
  added up. The other tools took between 21 minutes (rizin) and 5 hours (Binary Ninja) of wall
  clock for the whole corpus, 8 binaries at a time. Those numbers don't compare directly: they
  include starting each tool, and Ghidra's own threads competed with each other on 8 cores.

## What this doesn't show

- **It measures where functions start,** not where they end, and not decompilation.
- **Default settings can undersell a tool.** Each could probably do better tuned. Defaults are
  the fair rule, not the best case.
- **The answer key is the symbol table.** Real code that no symbol names counts against every
  tool's precision alike.
- **The corpus is open-source and mostly GNU C.** Five programs on Windows, a few in Go, one in
  Rust, nothing obfuscated. It says nothing about malware.
- **Timings are approximate:** one run per tool, and Binary Ninja Free pays for its GUI.
- **Why Ghidra and rizin miss what they miss** isn't broken down function by function. What is
  measured is that their recall doesn't change with unwind tables.
- **I built the benchmark,** for a tool I also built. That can't be fully avoided, so everything
  needed to rerun it is public: the corpus script with its checksums, the tool versions and
  settings, every binary's counts for every tool, and the scorer.

## Next

The losses decide the order. First, finding functions without unwind tables, which Binary Ninja
and angr show can be done, without giving up the precision that makes Fulgurite's answers worth
trusting. Then Go's uncalled methods, and 32-bit Windows.

Before any of that, the first release. [Version 0.1.0](https://github.com/fulgurite-sec/fulgurite/releases/tag/v0.1.0)
is out. It claims exactly what this part measured, function recovery on gcc and clang `-O2`, and
ships with this benchmark and its losses in the
[repository](https://github.com/fulgurite-sec/fulgurite/tree/v0.1.0/docs/benchmark/v0.1.0), signed
binaries for Linux, macOS and Windows, and a DOI:
[10.5281/zenodo.25066194](https://doi.org/10.5281/zenodo.25066194).

The code and the measurement scripts: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
