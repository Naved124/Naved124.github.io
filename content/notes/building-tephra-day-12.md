---
title: "Building tephra, day 12: the cost was the wake-up, not the work"
date: 2026-11-24
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - runtime-security
  - performance
  - detection-engineering
description: "A profile that said the agent's work was cheap, two switches that cut a connection-heavy workload's cost from 21.7% to 3.1% without losing a single connection, a race that batching exposed, and a regression in busybox pods that the same lab run caught."
image: images/tephra-day12-card.png
results_where: "lab, kernel 5.15"
results:
  - {s: ok, k: "network cost", v: "−21.7% → −3.1%"}
  - {s: ok, k: "agent CPU", v: "60% → 2%"}
  - {s: ok, k: "requests lost", v: "0 of 600,000"}
  - {s: warn, k: "batching race", v: "2 / 8 → 12 / 12"}
  - {s: warn, k: "loopback cost", v: "−5.0%, limit 2 points"}
---

![Network cost −21.7% → −3.1%, agent CPU 60% → 2%, 600,941 events → 612, and nothing lost](/images/tephra-day12-card.png)

[Day 11](/notes/building-tephra-day-11/) ended with a faster agent and a bad surprise: once it stopped
dropping events, connection-heavy workloads got slower, because every connection was now really
recorded. Day 12 was about that cost, without buying it back by seeing less.

## TL;DR

- **Profile first:** handling one connection event costs the agent about 2.5 µs. That's far too little to
  explain a 21% slowdown. The cost was the kernel **waking the agent up for every single record**, and
  three records per request.
- **Two switches:** skip the connections of processes no rule could ever fire on (but count them), and
  wake the agent once per batch instead of once per record.
- **Result on 5.15:** network cost −21.7% → −3.1%, agent CPU 60% → 2%, 600,941 events → 612. And
  600,000 requests counted exactly, even with the agent killed mid-run.
- **Two things the run found:** batching exposed a race in recognising programs by content, and a
  regression in busybox pods from day 11's fix. Both fixed and re-checked the same day.

## Where the cost actually was

The obvious guess was that the agent does too much work per connection. So before changing anything I
replayed connection events through the agent's real pipeline and timed it: **about 2.5 µs per
event.** At that rate the network benchmark's events are a small fraction of a CPU, nowhere near the
60% the agent was using.

The real cost was two things:
1. **Wake-ups.** The kernel woke the agent for every record it wrote. Now that the agent kept up
   (day 11), it was being woken hundreds of thousands of times, each time to read one record.
2. **Volume.** 200,000 requests produced about 600,000 records: the client's connect, which the
   benchmark tool does twice, and the server's accept.

## Switch 1: quiet connections

Most connections in a cluster come from programs no connection rule could ever fire on: a web server
accepting, a Go client calling another service. Recording each of them costs everything and can't
produce an alert.

So the agent judges every process against every connection rule, with three possible answers:
**yes**, **no**, or **can't tell**. "Can't tell" always counts as "could fire". Only a process where
every rule says "no" is marked quiet, and the kernel then skips its connections.

The hard part is making sure a mark can't be abused. A mark only holds while the process's start
time, the number of times it ran a new program, its cgroup, its parent and its user and group are
all unchanged. So a quiet web server that gets taken over and runs a shell loses its mark at once.
Connections to any port a rule names, and to the Kubernetes API, are always reported, from every
process. And marks are taken back whenever the rules are reloaded.

**Skipped isn't deleted.** The kernel counts every skipped connection per process and destination, and
the agent exports those counts every 10 seconds as a summary record. You lose the time of each
single connection, not the fact that it happened.

To check the "can't tell" logic, a test generates 50,000 random rules and records and compares the
judgement with a full rule evaluation: a mark must never be set where a rule could fire. Deliberately
broken versions of the judgement fail it.

## Switch 2: batched wake-ups

Instead of waking the agent for every record, the kernel wakes it once 64 KiB of records are waiting,
and the agent also reads every 10 ms anyway. Alerts can arrive up to 10 ms later. That's the whole
trade.

## Nothing lost

Before looking at speed, the run checked the thing that matters more: did the counts add up?

600,000 requests from one client: **1,200,043 connects and 600,080 accepts** (records plus counts in
summaries), against the 1,200,000 and 600,000 the benchmark made. Then the same with the agent killed 5 seconds in: **1,200,086 and 600,111.** Nothing
counted twice, and nothing credited to the wrong process.

Detection was checked the same way: six attack and evasion scenarios, run twice with quiet connections off and
twice on, gave identical results. The 30-minute false-positive
run with both switches on: 0 high or critical alerts, 0 drops.

## The cost

Linux 5.15, three runs per cell, median, against no sensor:

| Configuration | Network | Loopback | Agent CPU (network) | Events (network) |
|---|---|---|---|---|
| Every event exported | −21.7% | −15.1% | 60% | 600,941 |
| Every event exported, both switches on | −3.1% | −5.0% | 2% | 612 |
| Alerts only | −16.7% | −16.2% | 73% | 600,729 |
| Alerts only, both switches on | −2.3% | −4.3% | 2% | 633 |

**Said plainly, this is a best case.** The benchmark client isn't an interpreter, so it gets quieted. A
Python or Node process's connections are never quieted, because rules exist for interpreters
connecting out. A cluster full of interpreters gets less of the benefit.

And **loopback is still over the 2-point limit** I set before measuring. What's left there is the
kernel hooks themselves, which run on every connection whether it's recorded or not.

Both switches stay **off by default.** Turning them on gives something up (per-connection times, a few
milliseconds of alert delay), and that should be the operator's choice. The install notes recommend
both, with the measured cost and what's lost, side by side.

## What batching broke

With batching on, two evasions that had been caught every time (a shell copied under another name,
run for a few milliseconds) were caught **2 times in 8**. Without batching, 8 in 8.

The cause was a race. To recognise a program by content, the agent reads its file through the
process. With records handled a few milliseconds later, the copied shell had already exited. The
fallback, the container's oldest process, was the runtime's setup stage, also gone. So the copy
couldn't be read, and the shell wasn't recognised as a shell.

The fix: when both fail, ask any live process in the same mount namespace, which sees the same files.
With batching on: **12 of 12.** A speed change turning into a detection miss is exactly why every
change gets the evasions re-run, not just the benchmark.

## A regression in busybox pods

The same lab run had one more miss: **A05**, reading a pod's service account token and then calling
the Kubernetes API. The token read alerted, but the two rules about using it stayed silent.

Day 11's fix decided "is this the container's own program?" by comparing files. In a busybox pod,
`sleep`, `cat`, `wget` and `sh` are all the same file. So every command counted as the app, and rules
that leave the app alone left the attacker alone too.

The fix: for multi-call binaries like busybox and toybox, the command it's running as has to match as
well, not just the file. Any other program is still judged by file, so a Python app updated from
`python3` to `python3.14` stays the app. Back on the lab: **A05 detected 4 times in 4**, attacks
22 of 22, and the false-positive run identical to before. About $0.50 of lab time.

## And the repository grew up

Day 12 was also when the repository started working like a company's: every change on a branch, a
pull request, CI on it, then a squash merge. `main` is protected: PRs required, build and lint must
pass, signed commits, linear history, and no exception for me either.

## What this proves, and what it doesn't

- **Proves:** on 5.15, for this workload, connection cost drops from about 22% to about 3% with no
  connection lost and no detection changed, and an agent crash doesn't break the counts.
- **Doesn't prove:** the same saving for interpreter-heavy workloads (they're never quieted), anything
  on 7.0 yet, or loopback within its limit (it isn't).

## Takeaways

- **Profile before you optimise.** The work was cheap; the wake-ups weren't.
- **Skip, but count.** Not recording something is fine if you can prove it happened and how often.
- **"Can't tell" must mean "could fire".** An optimisation that guesses wrong is a blind spot.
- **Re-run detection after every speed change.** Batching was a performance fix that quietly broke
  an evasion test.

Code, raw results and the full build log: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
