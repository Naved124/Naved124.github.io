---
title: "Building tephra, day 13: killing the sensor shouldn't buy you anything"
date: 2026-11-26
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - runtime-security
  - tamper-resistance
  - detection-engineering
description: "Two ways a sensor's own kill record got lost, a kernel that refuses a short list of moves while no agent is watching, a deadlock that froze a whole node, and an unpatched Linux 5.15 built from kernel.org to test on."
image: images/tephra-day13-card.png
results_where: "lab, kernel 5.15"
results:
  - {s: ok, k: "R030 on agent kill", v: "8 / 8"}
  - {s: ok, k: "E07, E14", v: "read refused while blind"}
  - {s: ok, k: "attacks", v: "22 / 22"}
  - {s: warn, k: "early run", v: "node deadlocked"}
  - {s: warn, k: "repeated kills", v: "5 min back-off"}
---

![R030 8 of 8, E07 and E14 refused while blind, and the deadlock that blind mode caused first](/images/tephra-day13-card.png)

[Day 12](/notes/building-tephra-day-12/) made connections cheap. Day 13 went back to the attacker's
favourite first move on a node: kill the sensor, or bury it under noise, then act while nothing is
reading. Two things had to hold: the kill itself must always be reported, and the gap after it
shouldn't be free.

## TL;DR

- **The kill record could be lost two ways:** a flood filled the buffer it went into, or the dying
  agent took it out of the buffer in the microseconds before the kill landed. Fixed with a separate
  buffer, a pinned table of recent records, and a count of anything still lost. Lab: **8 of 8.**
- **Blind mode:** while the agent is dead, frozen or silent, the kernel itself refuses a short list of
  next moves in pods, like reading `/etc/shadow`. Lab: in two scenarios **the attacker's read was
  refused** right after the kill.
- **The first version froze the node:** with blind mode on, the container runtime couldn't mount
  anything, so no pod could start, including the next agent. Fixed, and the way out tested on the
  stuck node.
- **And a kernel nobody patched:** Linux 5.15.226 built from kernel.org, signature-checked, now one
  of the test kernels.

## How a kill record gets lost

R030 is the alert for "someone sent the agent a signal". It has to work exactly when the agent is
being attacked, which is the worst time to rely on the agent. In the previous runs it was missed
in some rounds of two scenarios. The raw records showed two separate causes.

1. **The flood.** The kill's record went into the same buffer as everything else. An attacker who
   floods that buffer first gets the kill record dropped like any other.
2. **The race.** Even with nothing dropped, the kernel records the signal *before* delivering it. The
   dying agent's reader is fast enough to take the record out of the buffer in the microseconds
   before the kill arrives. The record is then gone, and no agent ever handles it.

Each needed its own fix:
- **A tamper buffer.** Signals and attach attempts aimed at the agent go to a small buffer of their
  own. A flood of other events can't fill it.
- **A table of recent tamper records.** Every tamper record is also copied into a small pinned table.
  The agent marks a record done 5 seconds after handling it, long enough for the alert to leave the
  node. Anything left in the table and not done is handled by the next agent. So the race above
  ends with the replacement raising the alert. The cost is that the same alert can occasionally
  fire twice. A duplicate is better than a miss.
- **A count of what's still lost.** If even the tamper buffer fills, which takes thousands of signals
  to the agent, the losses are counted, and an alert fires anyway, without the sender. Those
  thousands of signals are themselves recorded, with who sent them.

**The first lab run with this broke something else.** A normal `kubectl rollout restart` raised the
kill alert on every node. The tamper buffer was read immediately, the main buffer in batches, so
Kubernetes' own stop signal was handled before the record that would have identified its sender as
the container runtime. Now a tamper record waits, at most half a second, until everything recorded
before it has been read.

**Lab on 5.15.** With the buffer and the count but no table, one scenario still missed the alert in
2 of 2 rounds, with nothing dropped: exactly the race. With all three parts: **8 of 8 rounds** raised
R030 naming the attacker's pod, and a planned restart raised nothing on any node.

**One finding I can't fix in the agent.** Killed repeatedly, the agent's container counts as
crashing, and Kubernetes waits longer between restarts each time, up to 5 minutes. An attacker who
keeps killing it gets that 5-minute window. The kills are still reported when an agent comes back,
just late. The right place to catch it is the cluster's own monitoring, alerting on the agent's
restart count.

## Making the gap cost something

R030 says the attack on the sensor happened. It can't undo what was done in the gap. So the next
step was to make the gap less useful.

**Blind mode, on by default.** The agent writes a heartbeat into a pinned kernel map. The kernel
counts the sensor as blind when that heartbeat is older than 12 seconds, or **immediately** when the
agent is sent a kill or stop signal by anything other than itself. While blind, processes in pods are
refused a short list of moves an attacker usually makes next:

- running a binary with no file on disk,
- ptrace, loading a kernel module, mounting,
- reading or writing a few files: `/etc/shadow`, `/etc/ld.so.preload`, `authorized_keys`, and the
  two classic container-escape files.

Nothing is refused while an agent is watching. Host processes and protected namespaces are never
refused, so a broken agent can't lock out the operator. Every refusal is recorded in the tamper
buffer and raises a new rule, R038, once an agent is back.

**The second part is for floods with an agent still running.** When the main buffer is half full,
repeated opens of the same file by the same program are sent once per 10 seconds and counted in
between. A flood of identical reads then costs one record per window instead of filling the buffer
for everyone.

## The lab found three bugs, one of them nasty

1. **The verifier refused every blocking program on 5.15.** The compiler turned "neither config map
   exists" into a single OR of two pointers, which the kernel's verifier won't accept. That broke
   *all* blocking, not just blind mode. Fixed by reading both settings into plain numbers first.
2. **Watches used only by blind mode were rejected at load** as "reporting nothing". Fixed.
3. **Blind mode froze the node.** The container runtime has a mark so it's never blocked. That mark
   was only passed on to its child processes while normal blocking was on. With only blind mode on,
   the runtime's own setup step lost the mark, and its mount was refused. No pod could start on that
   node, including the next agent, so the sensor stayed blind, and the node stayed stuck. A deadlock.

The way out had been planned for exactly this: `tephrad enforce off`, run from the pinned maps with
no agent needed, turned every refusal off, and the agent pod started. Then the fix: the mark is
passed on whenever either mode is on, with a kernel test for the runtime's forked child.

## Run 3

Same lab, Linux 5.15, a fresh agent pod before each scenario:

| Check | Result |
|---|---|
| Kernel tests | 43 of 43 |
| Planned `rollout restart` | no R030, R031 or R038 |
| E07, E14 (kill or freeze the agent, then read `/etc/shadow`) | **read refused** (R038), still detected (R005) |
| E19, E23 (flood, kill, read) | detected; the agent was back before the read |
| Attacks A01–A22 | 22 of 22 |
| 30 minutes of normal work | no R038, 0 high or critical, 0 drops |

E07 and E14 had both been predicted as missed before R030 and blind mode existed. In E19 and E23,
the replacement agent started before the victim's read, so the read was allowed and caught normally.
That's the intended limit: blind mode covers the gap and nothing after it.

The file summaries never kicked in during the lab: the fresh agent kept up, so the buffer never got
half full. They're shown by a kernel test only (1,000 opens: 56 records plus counts for the rest,
none unaccounted for).

## And a kernel nobody patched

Tephra claims Linux 5.15 or newer, and until now "5.15" meant Ubuntu's 5.15, with years of fixes and
backports. So the lab can now build plain upstream **5.15.226 from kernel.org**, accepted only with a
good signature from a pinned release key, with the kernel features Tephra needs checked on. The
build is cached, so later labs install it in minutes instead of building for about 45. The kernel
tests passed on it, and on 7.0.

Labs now also run in parallel, one kernel per AWS region, after I found that the account's limits are
per region and separate for spot and on-demand, not one limit for everything.

The same day the project moved into its own GitHub organisation, `tephrasec`, with its own site at
[tephrasec.tech](https://tephrasec.tech).

## What this proves, and what it doesn't

- **Proves:** on 5.15, a signal to the agent raised its alert in every round tested, including the
  race; in two kill-then-read scenarios the read itself was refused; normal restarts and normal work
  raise nothing new.
- **Doesn't prove:** anything about moves not on the short list (a plain outbound connection goes
  ahead while blind), a freeze shorter than 12 seconds without a stop signal, or an attacker with
  root on the node, who can remove the pinned maps. File summaries are proven by a kernel test only.

## Takeaways

- **The alert about the sensor being attacked can't depend on the sensor.** It needs its own buffer
  and its own copy.
- **A duplicate alert beats a missing one.**
- **Anything that refuses things needs a tested way out.** Mine froze a node in an early lab run.
- **Test on the kernel you claim, not a patched cousin of it.**

Code, raw results and the full build log: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
