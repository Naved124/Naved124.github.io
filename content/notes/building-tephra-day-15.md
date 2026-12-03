---
title: "Building tephra, day 15: no gap across a restart"
date: 2026-11-28
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - runtime-security
  - testing
  - github-actions
description: "Fixing the bug that voided day 14's run, closing a four-second blind spot on every agent restart, making flaky tests wait for the event instead of the clock, and a small bot for testers."
image: images/tephra-day15-card.png
results_where: "lab, kernel 7.0"
results:
  - {s: ok, k: "reads across restart", v: "20 / 20, twice"}
  - {s: ok, k: "R030 / R031 / R038", v: "none"}
  - {s: ok, k: "pins left after uninstall", v: "0 / 34"}
  - {s: ok, k: "A05 detected again", v: "R006 R013 R026"}
  - {s: warn, k: "first version", v: "uninstall left pins"}
---

![No gap across a restart: 20 of 20 reads recorded across an agent restart, twice; uninstall leaves 0 of 34 pins](/images/tephra-day15-card.png)

[Day 14](/notes/building-tephra-day-14/) ended with a run I couldn't use: recognising programs by
content had been silently off in every container. Day 15 fixed that, and then a quieter problem I
hadn't been looking for: every time the agent restarted, each node went unwatched for a few seconds.

## TL;DR

- **The benchmark needs a rival.** Measuring Tephra against no sensor only shows what it costs. I
  decided the comparison with Falco and Tetragon is part of v0.1.0's benchmark, not an extra.
- **The day 14 bug, fixed:** a container's files are never learned from a process that sees the
  node's filesystem. The attack that exposed it (A05) is detected again.
- **No gap across a restart.** A planned stop used to switch detection off for about 4 seconds per
  node. Now the agent asks Kubernetes whether it's being restarted or removed, and the kernel keeps
  recording through a restart. On the lab: 20 of 20 reads recorded across a restart, twice.
- **Tests that wait for the event, not the clock,** and a small bot so testers can label issues.

## A benchmark against nothing

The run on day 14 was meant to be v0.1.0's benchmark. It measured Tephra against no sensor at all:
how much slower a workload gets, how many events drop. That's useful as a check that nothing got
worse, but on its own it says nothing about whether Tephra is any good. "14% slower" means little
until you know what the tools people actually use cost for the same coverage.

So I changed the plan: the comparison with Falco and Tetragon **is** the benchmark, and v0.1.0
doesn't get its final tag without it. Each tool would run twice: with its own best rules, and with
Tephra's rules translated into its language, on all three kernels. None of that ran on day 15;
how the plan held up is day 16.

## Fixing what voided the run

Day 14 explains the cause: kind's runtime runs a small hook in each new container, inside the
container's cgroup but looking at the **node's** files. It was the first program the agent saw in
the container, so the agent took the node's filesystem as the container's.

The fix is one rule: **a container's root is never taken from a process in the node's mount
namespace.** A unit test that replays that start order failed before the change and passes after.

On a lab node, the things that had quietly stopped working came back:
- a busybox `sh` is recognised as a shell by its content (A01);
- `wget` is recognised as a download tool (A03);
- A05, a service-account token read followed by a call to the Kubernetes API, is detected again,
  with all three rules it should fire: R006, R013 and R026.

Since day 14's run had this broken, Tephra gets re-measured on the fixed code.

## Tests that waited a second

Two acceptance checks had failed on 7.0 during day 14's run, one about hard links and one about IPv4.
Both were my tests, not the sensor: they did something, slept one second, then looked for the event.
On a busy node, one second sometimes isn't enough.

They now use a small helper that waits until the record arrives, with a time limit, instead of a fixed
sleep. While there, the M3 check also asserts the thing that broke on day 14: busybox `sh` must be
recognised by content and must not count as the container's main program.

Two more flaky checks showed up the same day:
- **M2** waited 5 seconds for an event right after M1 had started 10,000 programs. The agent was
  still catching up. The limit is now 15 seconds.
- **M4** read files with the same programs earlier tests had used. Tephra groups identical alerts for
  10 seconds (the first is sent at once, repeats are counted), so M4's alerts were being folded into
  earlier ones. The reads now use programs no earlier test uses.

Neither was a sensor bug, but a flaky test hides real failures behind "probably just flaky again".

## The four seconds nobody recorded

I asked myself whether agent restarts even matter. They do: every `helm upgrade`, every rollout,
every node drain stops and starts the agent. And the lab showed what happened then: **about 4
seconds per node with nothing recorded.**

Why: since day 13, the kernel keeps recording when the agent is killed or crashes, and the next
agent reads what happened in between. But a **planned** stop (Kubernetes sending the agent SIGTERM)
was treated as "Tephra is going away", so the agent unpinned its programs on the way out. Until the
new agent loaded them again, nothing watched the node.

The agent couldn't just always keep the programs pinned, because the same SIGTERM also arrives on
`helm uninstall`, and an uninstall must leave nothing behind in the kernel. From the signal alone,
a restart and an uninstall look identical.

So on a planned stop, the agent asks Kubernetes about its own DaemonSet:

| Kubernetes says | Meaning | What the agent does |
|---|---|---|
| DaemonSet still there | restart or upgrade | keeps everything pinned; the kernel keeps recording |
| gone, or being deleted | uninstall | removes all its programs and pins |
| access denied | uninstall | removes all its programs and pins |
| no answer | unknown | keeps recording |

Two details make the handover clean:

- **The stopping agent finishes its work.** It stops reading, processes what it already read, and
  sends it, so nothing that was read gets lost on the way out.
- **Kubernetes' own SIGTERM is marked as handled.** Since day 13, any signal to the agent is recorded
  in the kernel and raised as R030 if nobody accounts for it. Without this mark, the new agent found
  the old agent's SIGTERM and raised a critical alert for a routine restart.

And a real readiness check: the agent's `/readyz` only says ready once it's reading events. A
rollout waits for that before moving to the next node, so two nodes are never between agents at the
same time.

### My first version broke uninstall

The first version kept the pins after a `helm uninstall`. The reason: Helm deletes the agent's
permissions before the agent finishes asking, so the question came back **forbidden**, which my code
treated as "can't tell, keep recording". Now a refusal also counts as an uninstall.

Is that a way for an attacker to make the agent remove itself? Revoking the agent's access needs
cluster-admin rights, which the threat model already puts beyond any sensor, and the Kubernetes
audit log records it.

### What the lab showed

On a fresh cluster on kernel 7.0:
- **20 of 20 reads recorded across an agent restart**, in two separate runs;
- no R030 (signal to the agent), R031 (node went quiet) or R038 (blind mode refusal) for the
  planned restart;
- `helm uninstall` left **0 of 34** pins in the kernel;
- every acceptance check, M1 to M6, passed.

## A bot for testers

Tephra had just got its first outside tester, and I wanted testers to be able to tag what they find
without waiting for me. GitHub's auto-merge is free, and Actions is free for public repositories, so it's a
small workflow acting as a GitHub App:

- `/label false-positive` and `/label detection-gap` from anyone in the testers team, with a reply
  listing what a good report includes;
- `/merge` from a maintainer, and squash auto-merge for my own pull requests.

Because it runs on comments from other people, it's written as if every comment were hostile: the
command must be the whole first line, and the comment's text is passed in as data, never pasted into
the script. A comment written to inject a command did nothing. Acting as an App rather than the
built-in token also means CI still runs on main after the bot merges.

## Whole cores for measuring

Last, the lab machines. A virtual CPU is often half of a physical core, shared with another vCPU. For
a benchmark, that means a sensor and the workload it measures can end up fighting over one core.
The c8a instances give 8 vCPUs that are 8 whole cores, so the lab script now uses them, in any
region that offers them. Nothing ran on them yet; this was only the script.

## What this proves, and what it doesn't

- **Proves:** content recognition works again in kind containers; a planned restart drops nothing
  on the lab, twice, with no false alarm; uninstall leaves the kernel clean.
- **Doesn't prove:** anything about Tephra against Falco or Tetragon. Nothing was compared yet. The
  restart test ran on one kernel, on kind.

## Takeaways

- **A benchmark needs a comparison.** Cost against no sensor is a regression check, not a result.
- **A restart and an uninstall look the same from inside.** Ask the system that knows.
- **Flaky tests are a liability, not noise.** Wait for the event, not for a fixed time.
- **Anything that reads other people's comments should treat them as attacks.**

Code and the full build log: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
