---
title: "Building tephra, day 14: a release candidate, and a run that didn't count"
date: 2026-11-27
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - supply-chain
  - releases
  - benchmarking
description: "Moving the project into its own organisation, shipping v0.1.0-rc.1 with signed images and a signed chart, checking it the way a stranger would, then a run on three kernels whose numbers I later had to throw out."
image: images/tephra-day14-card.png
results_where: "v0.1.0-rc.1"
results:
  - {s: ok, k: "release signature", v: "verified, pinned by digest"}
  - {s: ok, k: "kernel tests", v: "43 / 43 on 3 kernels"}
  - {s: ok, k: "benchmark cells", v: "125 / 125 each"}
  - {s: warn, k: "identity by content", v: "silently off"}
  - {s: warn, k: "results", v: "not published"}
---

![v0.1.0-rc.1: signed, public, verified as a stranger; then three kernels, 125 of 125 benchmark cells, and a bug that voided them](/images/tephra-day14-card.png)

[Day 13](/notes/building-tephra-day-13/) made killing the sensor less useful. Day 14 was about getting
Tephra into other people's hands: a proper home, a release they can install and verify, and a full
re-run on every kernel I support. The release held up. The re-run didn't, though I only found out
the next day.

## TL;DR

- **A new home:** the code moved to its own GitHub organisation, `tephrasec`, with the Go module,
  images and chart renamed to match, and a new label to turn blocking on.
- **v0.1.0-rc.1:** a signed tag, two signed images and a signed Helm chart, built and published by
  CI. Checked without logging in, as a stranger would: the chart pulls, the images are pinned by
  digest, the signature verifies.
- **Three kernels in parallel:** upstream 5.15, Ubuntu's 5.15 and 7.0, all 125 benchmark cells each,
  plus every attack, evasion and false-positive test.
- **And the catch:** the next day I found that recognising programs by content had been silently
  broken for the whole run. So those numbers don't get published as Tephra's.

## A name you control

Tephra had lived under my personal GitHub account. A project people install should have its own
home, so it moved to the `tephrasec` organisation, with its own site at
[tephrasec.tech](https://tephrasec.tech).

Moving changes more than a URL. The Go module path, every import, the generated protobuf code,
the image names and the chart's location all follow the repository. One change mattered for security:
**the label that turns blocking on.** It used to be `tephra.dev/enforce`, a domain I never owned. A
switch that decides whether the kernel refuses things shouldn't live under someone else's name, so
it became `tephrasec.tech/enforce`.

The old label is not honoured at all. A pod that still carries only the old label is refused nothing.
For a renamed switch, that's the safe direction: the worst case is a pod that isn't protected, never a
pod that's suddenly blocked.

One rule for the domain: **nothing installable is ever fetched from it.** The Go module path is
GitHub's, and the chart is an OCI package on GitHub's registry. If the domain ever lapses, the worst
that happens is a website going down, not someone serving fake Tephra code from it.

## Shipping a release candidate

An earlier `v0.1.0` from day 3 had no users, so it was withdrawn, and the release built over the
following days took its number. Testers get release candidates first: **`v0.1.0-rc.1`**.

Pushing a signed tag starts one workflow that:
- builds the agent and collector images and pushes them to `ghcr.io/tephrasec`;
- signs both with cosign, keyless, tied to that exact workflow;
- packages the Helm chart with both images **pinned by digest**, not by tag, and pushes it;
- creates the GitHub release from notes written in the repository, marked as a pre-release.

It worked first time. One surprise: new packages in a GitHub organisation start **private**, so
nobody but me could have pulled them. After making them public, I checked it the way a stranger would,
without logging in:

- the chart pulls from the registry;
- it names both images by digest;
- the agent image's signature verifies against the release workflow's identity.

Install is now one command:

```sh
helm install tephra oci://ghcr.io/tephrasec/charts/tephra --version 0.1.0-rc.1 \
  -n tephra --create-namespace
```

The release notes list three known issues openly, each with a GitHub issue, instead of hiding them.

## Three kernels at once

Then the full re-run, on three machines in three AWS regions at the same time: plain **upstream
5.15** built from kernel.org, **Ubuntu's 5.15**, and **7.0**. Each ran, in order:

1. the kernel tests;
2. the benchmarks, on a brand-new cluster nothing else had touched: 5 configurations × 5 workloads
   × 5 runs = **125 cells**;
3. a second brand-new cluster for everything else: acceptance checks, blocking, all 22 attacks, all
   27 evasions with a fresh agent before each, and the 30-minute false-positive run.

I wanted it to keep going with my laptop off, so each machine got a small recorder service: every
minute it noted the stage, load, memory and progress, and every 5 minutes it copied the results to
a second folder on the machine.

What came back:

| | Upstream 5.15 | Ubuntu 5.15 | 7.0 |
|---|---|---|---|
| Kernel tests | 43 of 43 | 43 of 43 | 43 of 43 |
| Benchmark cells | 125 of 125, 0 drops | 125 of 125, 0 drops | 125 of 125, 0 drops |
| Blocking (module load, mount) | refused | refused | refused |
| Attacks | 21 of 22 | 21 of 22 | 21 of 22 |
| 30-min false-positive run | 0 high or critical | 0 high or critical | 0 high or critical |

## Why these numbers don't count

The miss on every kernel was **A05**, the token-read-then-API attack, the same regression fixed on day
12. The next day I traced it. Kind's container runtime runs a small hook inside each new container,
but in the **node's** filesystem view. It was the first program the agent saw in each container, so
the agent learned the node's files instead of the container's.

The result: **recognising programs by content was off in every container, on every kernel, for the
whole run.** A renamed shell wasn't recognised as a shell, and in busybox pods every command counted
as the app again.

That means the benchmark measured an agent doing less work than the real one, and the evasion results
measured a sensor without one of its main defences. Neither is a fair picture of Tephra. They stay in
the private results as a record, but the published numbers will come from a run on the fixed code.

A second, smaller finding: the 7.0 lab failed one acceptance check about hard links. That one was my
test, not the sensor: it waited a fixed one second before counting events. It now waits for the
event to arrive.

## What this proves, and what it doesn't

- **Proves:** the release pipeline works end to end. A stranger can pull a signed chart, get images
  pinned by digest, and verify the signature. The kernel tests pass on all three kernels, and blocking
  works on all three.
- **Doesn't prove:** Tephra's detection or cost on the release code. The run that was meant to show
  that had a silent bug.

## Takeaways

- **Own the names your security depends on.** A label that turns blocking on shouldn't sit under
  someone else's domain.
- **Check a release the way a stranger would.** Mine was private until I did.
- **A clean-looking run can still be wrong.** All 125 cells finished and nothing dropped, and the agent
  was still not doing its real job.
- **Throw out what you can't trust,** even when it cost a day and three machines to produce.

Code, the release and the full build log: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
