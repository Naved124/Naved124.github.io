---
title: "Building fulgurite, part 8: shipping 0.1.0, and the DOI I almost minted for a test"
series: fulgurite
date: 2026-12-26T02:51:33+05:30
draft: false
tags:
  - reverse-engineering
  - rust
  - releases
  - supply-chain
  - open-source
description: "Fulgurite 0.1.0: what the first release claims and what it doesn't, five builds that each have to run before anything is published, signatures with no key to steal, the rule I changed before shipping, and the dry run that would have given a release candidate a permanent DOI."
image: images/fulgurite-8-card.png
results_where: "the v0.1.0 release, 10 Dec 2026"
results:
  - {s: ok, k: "builds, each run on its own system", v: "5"}
  - {s: ok, k: "downloads verified from scratch", v: "5 of 5, 3 checks each"}
  - {s: ok, k: "archived", v: "DOI 10.5281/zenodo.25066194"}
  - {s: warn, k: "signed for macOS and Windows", v: "not yet"}
  - {s: warn, k: "dry run", v: "skipped, it would have minted a DOI"}
---

![How a v0.1.0 tag becomes a release: the checks, five builds, signing, the GitHub release and the Zenodo archive](/images/fulgurite-8-release.png)

[Part 7](/notes/building-fulgurite-7/) measured Fulgurite against Binary Ninja, Ghidra, angr and
rizin. This part is about turning that into a release people can download, check and cite.

## TL;DR

- **Fulgurite 0.1.0 is out:** `fulg`, a command-line tool that loads ELF and PE files,
  disassembles x86, x86-64 and AArch64, and recovers functions and cross-references, each with a
  confidence and its evidence.
- **It claims one measured job:** function recovery on gcc and clang `-O2`, where it found 99.96%
  of functions at 99.99% precision. The losses ship with it, in the repository.
- **Five builds,** for Linux, macOS and Windows, each run on its own system before anything is
  published. If one fails, nothing is released.
- **Every download can be checked** three ways: a checksum, a signature with no key behind it to
  steal, and a record of the build that made it.
- **The dry run I planned would have minted a permanent DOI for a test release.** I found that
  out by reading the archive's code, not its documentation.
- **Not yet:** macOS notarization and Windows code signing, so both systems warn the first time.

## What 0.1.0 is, and isn't

`fulg` reads a binary the way the operating system's loader would, disassembles it, and finds
its functions and who refers to them. Every function it reports comes with how sure it is and
why:

```
$ fulg functions /bin/ls
  Address               Bytes Blocks  Confidence      Found by       Name / evidence
  0x0000000000003000       27      3  0.99 Strong     seeds          initialisation function (DT_INIT)
  0x00000000000030e0      125      5  0.88 Strong     cfg.calls      called from 0x3189 in the function at 0x31ff
  0x000000000000315d      120      8  0.90 Strong     cfg.unwind     unwind information (.eh_frame) covers 0x315d..0x31d5
```

It doesn't decompile, recover types, or have a Python API or a GUI yet. The release says so, and
so does its archive record. The project's title used to say "disassembler and decompiler"; the
0.1.0 record says "disassembler", because that is what this version is. It also no longer says
"calibrated confidence": the confidences aren't measured against reality yet, so the word waits.

## The rule I changed before shipping

Part 1 set a rule: a release doesn't ship if any metric is below the best existing tool. Part 7
showed Fulgurite below Binary Ninja and angr without unwind tables. Under the old rule, there is
no 0.1.0 until that is fixed.

I changed the rule, and I changed it knowing about that gap: an early sample run had already
shown it. The rule now is that a release is gated only on what it claims, on the configurations
it declares, and every tool's result is published for every configuration measured, the ones
Fulgurite loses included. 0.1.0 claims gcc and clang `-O2`, where it has the best recall of the
five. The configurations where it is behind are listed in the
[benchmark](https://github.com/fulgurite-sec/fulgurite/tree/v0.1.0/docs/benchmark/v0.1.0) and in
the release notes.

That is a weaker promise than "best at everything". It is also one I can keep and check.

## Five builds, each run before anything is published

Pushing a tag starts the release workflow. Before it builds anything, it checks that the tag
matches the version in the code and that the changelog has a section for it; that section
becomes the release notes.

Then five builds, each on its own machine type:

| Target | Built and run on |
|---|---|
| Linux x86-64, static | Ubuntu x86-64 |
| Linux AArch64, static | Ubuntu ARM |
| macOS, Apple silicon | macOS ARM |
| macOS, Intel | macOS Intel |
| Windows x86-64 | Windows Server |

Each build runs `fulg --version` on the machine it was built on, and fails if the answer isn't
the version being released. Cross-compiling the Intel Mac build on Apple silicon would have been
quicker, but nothing would have run it.

The Linux builds are static, so they run on any distribution. The workflow checks that too, by
asking `file` whether the binary is statically linked. My first version of that check looked for
the words "statically linked". I built the x86-64 binary on my own machine before trusting it,
and `file` described it as "static-pie linked": static, and loadable at any address. The check
would have failed the real release. The ARM build, which isn't position-independent, does say
"statically linked". Both wordings are accepted now.

Only when all five have passed does the last job run. It never builds anything; it only signs and
publishes what the five produced.

## Signatures with no key to steal

Each archive gets three things:

- **A checksum** in `SHA256SUMS`, for catching a broken download.
- **A signature,** made with [cosign](https://github.com/sigstore/cosign) without any signing key
  of mine. The workflow proves to Sigstore that it is this repository's release workflow running
  for this tag, gets a short-lived certificate saying exactly that, signs, and the certificate is
  recorded in a public log. There is no long-lived key to leak, because there is no key.
- **A provenance attestation** from GitHub: a signed record of which workflow run, at which
  commit, built the file.

Checking a download:

```sh
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle FILE.sigstore.json \
  --certificate-identity "https://github.com/fulgurite-sec/fulgurite/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com FILE
gh attestation verify FILE --repo fulgurite-sec/fulgurite
```

The `--certificate-identity` line is the important one. It doesn't ask "was this signed?" but
"was this signed by the release workflow of this repository, for the tag v0.1.0?". A file signed
by anyone else, or by the same workflow for another tag, fails.

What this doesn't cover: macOS and Windows have their own signatures, and 0.1.0 has neither.
Notarizing for macOS needs a paid Apple developer account. Code signing for Windows needs a
certificate whose key lives on hardware. Until then Gatekeeper and SmartScreen warn the first time
`fulg` runs, and the README says how to get past them after verifying the file.

## The DOI I almost minted for a test

A DOI is a permanent identifier for a piece of work, the kind papers cite. Fulgurite gets one
through Zenodo, which archives every GitHub release of the repository and gives it a DOI. A Zenodo
record can't be deleted, only followed by a new version.

So the plan had a dry run: tag `v0.1.0-rc.1` first, let the workflow publish it as a GitHub
pre-release, check every file, and only then tag the real thing. The plan assumed Zenodo ignores
pre-releases.

Before the dry run I went to check that. The Zenodo help pages I tried returned errors, so I read the code
Zenodo runs for this instead. The test for whether a GitHub release gets archived is, in effect:

```python
action in ("published", "released") and not is_draft_release
```

Drafts are skipped. Pre-releases aren't mentioned at all, and GitHub reports a pre-release as
"published" like any other. The dry run would have given a release candidate a permanent DOI.

The ways out were a draft release instead of a pre-release, switching the archive off for the
test, or no dry run. I went without one. What makes that safe enough is the order of the
workflow: nothing is published until all five builds have passed, so a broken build costs a tag,
not a DOI.

## Release day

I pushed the tag. Four builds passed. The Apple silicon build never started: for 15 minutes no
macOS ARM machine was free, and GitHub gave up on it. Its message blamed capacity.

Because one build hadn't finished, the publishing job didn't run. No release, nothing sent to
Zenodo. This is the case the order of the workflow was built for, arriving on the first run for
a reason that had nothing to do with my code. I re-ran only the failed job; the other four
builds were kept. Twenty minutes after the first try, the release was out.

Then I checked it as a stranger would, from a fresh download in an empty folder: all five
checksums matched, all five signatures and the checksum file's verified against the release
workflow's identity for `v0.1.0`, all five provenance records verified, every binary was built
for the system its name says, and the Linux build ran and found the functions above.

Zenodo had the record a few minutes later, with the description, keywords and links exactly as
written in the repository's `.zenodo.json`. It gives two DOIs:

- **[10.5281/zenodo.25066194](https://doi.org/10.5281/zenodo.25066194)** names Fulgurite, all
  versions, and always resolves to the latest. That is the one to cite.
- **[10.5281/zenodo.25066195](https://doi.org/10.5281/zenodo.25066195)** is 0.1.0 exactly.

## What this doesn't show

- **The macOS and Windows builds were run, not used.** Each printed its version on a clean CI
  machine. I haven't used them on a real Mac or Windows PC.
- **Signatures prove where a file came from, not that it is good.** A bug I wrote is signed just
  as well as working code.
- **The dry run was skipped,** so the release workflow's first real run was the release. It
  worked, and when it didn't, it failed the safe way.
- **No macOS notarization or Windows code signing yet.**

## Next

The losses decide the order, as part 7 said. First, finding functions without unwind tables
without giving up precision. Then Go, and 32-bit Windows. Each one ends in a release that claims
it, measured the same way, with its own DOI version.

The release: [github.com/fulgurite-sec/fulgurite/releases/tag/v0.1.0](https://github.com/fulgurite-sec/fulgurite/releases/tag/v0.1.0).
