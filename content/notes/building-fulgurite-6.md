---
title: "Building fulgurite, part 6: going open source as a company of one"
series: fulgurite
date: 2026-12-18T02:04:21+05:30
draft: false
tags:
  - open-source
  - github
  - ci
  - licensing
  - rust
description: "Fulgurite is now Apache-2.0, with licence headers its own generator writes, protected branches, signed commits, three required checks, a pull request bot, and a release rule tied to a benchmark. What each piece is for, and what broke along the way."
image: images/fulgurite-6-card.png
results_where: "set up, all enforced by GitHub"
results:
  - {s: ok, k: "licence", v: "Apache-2.0"}
  - {s: ok, k: "into main", v: "PR, signed, 3 checks"}
  - {s: ok, k: "releases", v: "signed tags, archived with a DOI"}
  - {s: warn, k: "first release", v: "waits for a benchmark"}
---

![How a change reaches main: a named branch, a pull request with three required checks, a signed squash merge, and the rule for the first release](/images/fulgurite-6-workflow.png)

[Parts 1 to 5](/notes/building-fulgurite-1/) were about the code. This one is about everything
around it. Fulgurite was a private project. It's now open source, and I run it the way a company
would run it, even though it's one person.

## TL;DR

- **Apache-2.0,** with a `NOTICE` file and a licence header on every source file. The ARM64
  tables carry Arm's BSD notice too, and the generator writes it into its own output.
- **Nothing reaches `main` without a pull request,** three green checks and a signed commit.
  The rules are enforced by GitHub, for me too.
- **Releases are signed tags** that can never be moved or deleted, archived with a DOI.
- **The first release has a rule:** it ships only when one specific job can be described and
  benchmarked against existing tools.

## The licence

Fulgurite is Apache-2.0. Every source file starts with two lines that say who wrote it and under
which licence, in the machine-readable SPDX form. The ARM64 crate is `Apache-2.0 AND
BSD-3-Clause`: its tables are generated from Arm's specification, which comes with a BSD notice,
and that notice stays with them.

The tables are generated code, so I couldn't add the headers by hand: the next run of the
generator would remove them. So the generator writes the headers itself.

There's also a `CITATION.cff` with my ORCID, so GitHub shows a "Cite this repository" button.

## How a change reaches main

Every change, even a typo in the changelog, goes the same way:

1. **A branch** named `type/short-description`, such as `fix/readelf-flags`. A check rejects any
   other name.
2. **A pull request,** with three required checks: formatting, lints, tests and crate layering;
   a build on the oldest Rust version Fulgurite supports (1.88); and the branch-name check.
3. **Squash and merge:** one signed commit per change, a straight history, no force-pushes.

This seems heavy for one person. But "I'll just push this one fix to main" is exactly how a red
CI stays red for weeks. Part 2's flag bug kept `main` red for nearly a month, and it had to be
fixed before the checks could be made required.

## A bot, and a GitHub change I didn't know about

A small GitHub App turns on auto-merge for my own pull requests, so they merge once the checks
pass. A maintainer's `/merge` comment does the same for anyone
else's.

The first time it ran, GitHub refused to start it. Since December 2026, GitHub blocks the
`pull_request_target` trigger on public repositories by default, because workflows that use it
carelessly can hand a stranger's code the repository's secrets. Mine never runs code from a pull
request, so I allowed it with a policy that covers only the bot's workflow file and only the two
events it needs. Every other workflow keeps GitHub's protection.

Moving the repository to its own organisation had a surprise too: the transfer silently dropped
an exception in the branch rules. Checking every setting after the move found it.

## The release rule

There is no release yet, on purpose. v0.1.0 ships when Fulgurite does one specific job that can
be described, declared in advance, and benchmarked against existing tools. Not before.

When it does, the release will be a signed tag with signed binaries, and Zenodo will archive it
with a DOI, so a result measured with a given version can always point at exactly that version.

## Next

The full measurement: function recovery on a corpus of 12 programs in 36 build configurations,
against Ghidra, Binary Ninja, angr and rizin. Misses included.

The code: [github.com/fulgurite-sec/fulgurite](https://github.com/fulgurite-sec/fulgurite).
