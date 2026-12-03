---
title: "Building tephra, day 11: right answers that arrived too late"
date: 2026-11-23
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - runtime-security
  - detection-engineering
  - performance
description: "A start hook mistaken for a container's own program, an attack named under the right pod a minute too late to count, and an agent that got four times faster and made the workloads slower, because it stopped throwing events away."
image: images/tephra-day11-card.png
results_where: "lab, kernel 5.15"
results:
  - {s: ok, k: "agent CPU, exec", v: "83.8% → 20.1%"}
  - {s: ok, k: "drops, network", v: "2,265,943 → 0"}
  - {s: ok, k: "Python false alarms", v: "227 → 0"}
  - {s: warn, k: "after a flood", v: "agent 54–60 s behind"}
  - {s: warn, k: "network cost", v: "−10.4% → −18.9%"}
---

![Agent CPU on exec 83.8% → 20.1%, drops on network 2.27 million → 0, and the cost that showed up when nothing was dropped](/images/tephra-day11-card.png)

[Day 10](/notes/building-tephra-day-10/) ended with a full run on Linux 5.15 and five problems kept as
measured. Day 11 took on three of them: false alarms on Python containers, attacks blamed on the
wrong pod, and an agent close to its CPU limit. All three fixes worked. Two of them still showed
something I didn't want to see.

## TL;DR

- **False alarms on Python:** three rules fired hundreds of times on ordinary Python containers,
  because the sensor took a start hook for the container's own program. Fixed: 227, 44 and 44 alerts
  went to 0 on the same 10-minute run.
- **The right pod, too late:** the ghost fix from day 10 now names the attacking pod every time. But
  after a flood the agent was 54 to 60 seconds behind the kernel, so the test counted those alerts as
  missed. I didn't lengthen the test's wait.
- **Agent CPU:** one function took 74% of the agent's time. Fixed: 51 µs to 7 µs per event, and agent
  CPU on the exec benchmark from 83.8% back to 20.1%.
- **The catch:** on connection-heavy work, the faster agent dropped nothing, and the workloads got
  *slower*. The smaller cost before was partly the kernel throwing three events out of four away.

## Which program is the container's own?

Several rules leave a container's own program alone. A Python web app making connections is normal;
a shell it starts is not. So the sensor has to know, for every container, which program is "the app".

Run 2 had three rules firing constantly on Python workloads: R028 (an interpreter connecting out) 339
times, R029 and R037 120 times each on a notebook. In all three containers, no process was ever
recognised as the app, so the app itself looked like an attacker.

There were two causes, and I only found the second by looking at real records from a node.

1. **The oldest process isn't the app.** "Started by the container's first process" was decided as
   "the oldest process in the container". For a container the sensor watches while it starts, the
   oldest is the container runtime's setup stage, not the program it hands over to. The same mistake
   had been fixed for a different check on day 8, and missed here.
2. **A hook runs first.** That fix passed the tests but not the node. The raw records showed why:
   before the app starts, the runtime runs a start hook in the container (kind runs a small bash
   script that mounts some files). The sensor took the first program run in the container, which was
   that bash script.

**The fix:** while the runtime is still setting a container up, a program counts as the app only if
it runs in the first process born inside the container's process namespace. The hook is a child of
that process, so it can't take the app's place.

**Checked on a 5.15 node,** the same 10-minute false-positive run before and after:

| Rule | Before | After |
|---|---|---|
| R028, interpreter connects out | 227 | 0 |
| R029, interpreter gives a terminal | 44 | 0 |
| R037, interpreter listens | 44 | 0 |
| High or critical alerts | 0 | 0 |

Some alerts stayed, by design: a rule that lists Python as a server still fires on the notebook's
terminals, and a build container that runs programs it just unpacked fires the rule written for that.

## The right pod, a minute too late

On day 10, E26 blamed an attack on a pod that had been deleted a test earlier: a flood had wiped
processes' exit events, so dead processes stayed in the sensor's process tree as "ghosts", and one
of them was taken as the owner. Day 10's fix checks each owner against the kernel's own process list
and sweeps the tree after any drop. A second fix keeps a deleted pod's name for 5 minutes, so late
events are still named.

The lab check ran the flood (E23) and then E26, three times in a row:
- **Attribution was right every time:** the read of `/etc/shadow` and the move into another pod were
  named under the attacking pod, not a dead one and not none.
- **The sweep found 3,640 ghosts among 3,663 processes, in 29 ms.**
- **And the test still counted E26 as missed, all three times.**

The reason: after the flood, the agent was **54 to 60 seconds behind the kernel.** The alerts were
correct, but they arrived after the test had stopped waiting.

I could have made the test wait longer and called it a pass. I didn't. An alert that arrives a minute
after the attack is a real weakness: that's a minute an attacker has before anyone sees anything. The
honest fix was making the agent faster, which was the next item anyway.

## Where the agent's time went

In run 2, the agent used 84% of a CPU on the exec benchmark, against 20% in the day 7 benchmark, for the
same number of events. So I replayed that benchmark's events through the agent on my laptop and
profiled it.

**74% of the time was in one function:** finding a container's oldest process. It walked the whole
process tree, up to 65,536 entries and mostly exited processes, up to three times for every program
start. It had come in with the day 8 changes, the day after the last benchmark.

**The fix:** the process tree keeps each container's processes and remembers the oldest. A randomized
test compares the cached answer with a full walk over 20,000 changes, and three deliberately broken
versions of the cache each fail it. On the laptop: **51 µs to 7 µs per event.**

## Faster, and slower

Then the same benchmark on a 5.15 lab, alerts only, five runs per cell:

| Workload | Agent CPU | Events dropped | Events handled per second | Throughput vs no sensor |
|---|---|---|---|---|
| Exec | 83.8% → 20.1% | 0 → 0 | 5,731 → 5,738 | −7.1% → −4.8% |
| Network | 87.6% → 70.9% | 2,265,943 → 0 | 11,069 → 40,714 | −10.4% → −18.9% |
| Loopback | 115% → 69.5% | 2,316,126 → 0 | 9,031 → 40,769 | −12.7% → −18.2% |

Exec is back where it was. On network and loopback the agent now keeps up: **no drops, and nearly
four times the events handled.**

But the workloads got slower. That isn't the fix going wrong. In run 2, the kernel's buffer was full
most of the time, so the kernel threw about three events of every four away, cheaply. The smaller
slowdown was partly the price of *not recording*. Now every connection is recorded, and that's the
real cost of watching connections. It's the next problem, and it isn't solved yet.

## What this proves, and what it doesn't

- **Proves:** on 5.15, the Python false alarms are gone for these workloads; attribution after a flood
  is right; the agent handles four times the connection events with no drops.
- **Doesn't prove:** that the agent is fast enough after a heavy flood. The 54 to 60 seconds of lag
  were measured before the CPU fix, and the attribution check hadn't been re-run on the faster agent
  yet. Nothing on 7.0 that day.

## Takeaways

- **The first thing that runs in a container isn't always the app.** Runtimes and hooks run first.
- **A correct alert a minute late is a miss.** Don't fix it by making the test more patient.
- **Profile before you guess.** One function was three quarters of the cost.
- **A cheaper number can hide lost data.** If something gets cheaper while it drops events, check
  what it stopped doing.

Code, raw results and the full build log: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
