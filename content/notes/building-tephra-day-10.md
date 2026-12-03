---
title: "Building tephra, day 10: credentials by what they are"
date: 2026-11-22
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - runtime-security
  - detection-engineering
  - evasion
description: "A service account token recognised by what it is instead of where it sits, a full re-run on Linux 5.15 that kept its misses, a dead pod blamed for a live attack, and a measurement I should have replaced with ten minutes of reading."
image: images/tephra-day10-card.png
results_where: "run 2, kernel 5.15"
results:
  - {s: ok, k: "attacks", v: "22 / 22"}
  - {s: ok, k: "blocking", v: "6 / 6"}
  - {s: ok, k: "held-out evasions", v: "8 / 9"}
  - {s: warn, k: "E26", v: "blamed a dead pod"}
  - {s: warn, k: "loopback cost", v: "−12.7%, limit 2 points"}
---

![Run 2 on 5.15: 22 of 22 attacks, 6 of 6 blocking, 8 of 9 held-out, and the misses kept](/images/tephra-day10-card.png)

[Day 9](/notes/building-tephra-day-9/) committed nine held-out attacks before fixing three classes of
weakness. Day 10 was about one more class, credentials, and then the real test: a full run on a real
kernel, with the results kept as measured.

## TL;DR

- **The token by what it is:** the sensor used to recognise a Kubernetes service account token by its
  standard path. Now it reads each pod's spec, learns which file **is** the token, and watches it
  under any path, name or mount.
- **Run 2 on Linux 5.15:** 22 of 22 attacks detected, blocking 6 of 6 in both modes, held-out
  attacks 8 of 9, zero high or critical alerts in 30 minutes of normal work.
- **What it found:** an attack credited to a pod that no longer existed, a read lost while the agent
  was down, loopback costing 12.7% against a 2-point limit, and the agent close to its CPU limit.
- **Two lessons:** a measuring tool is part of the experiment, and reading comes before measuring.

## Credentials by what they are

Every pod gets a token that lets it talk to the Kubernetes API. Stealing it is the classic first step
after getting into a pod. Rule R006 caught reads of it by its standard path. That's the weak spot:
the token can be mounted anywhere, under any name. Three held-out attacks used exactly that: a
custom mount path, a custom file name, and another pod's token read from the node's side.

Listing every way to the same file gave: a custom path, a custom name, a subPath mount,
`/proc/<pid>/root`, the node's copy under `/var/lib/kubelet`, a hard link, and the moment right after
a rotation.

**The fix:** the agent reads every pod's spec, so it knows which volume holds a token and where each
container mounts it. It resolves that inside the container and watches the file by **identity**, not
by name.

**The clever part is rotation.** The kubelet replaces the token file regularly, so watching one file
goes blind after about an hour. But each token volume is its own small in-memory filesystem. So the
kernel now watches the **whole filesystem**, and the agent checks each open against the token's name.
A new file after rotation is covered without anything to update.

**The stronger choice:** a program reading **another** pod's token is never exempt. Only the kubelet
is.

## Run 2 on 5.15: the full test

One machine on the oldest supported kernel, about three hours, with every suite:

| Check | Result |
|---|---|
| Kernel tests | 32 of 32 |
| Acceptance tests M0–M6 | all passed |
| Attack scenarios A01–A22 | 22 of 22 detected |
| Blocking, dry-run and on | 6 of 6 each, first time on 5.15 |
| Evasions E09–E16 | 8 of 8 (run 1: 6 of 8) |
| Held-out attacks E19–E27 | 8 of 9 |
| 30 min of normal work | 0 high or critical alerts |

Three earlier misses were caught: a session hidden on loopback, a process borrowing another pod's
identity, and the token at a custom path. And 2 of my 17 predictions held. Most were written for the
sensor before the fixes, so being wrong in that direction is the good kind.

## What it found

A run that only confirms you're right isn't worth much. This one found five real problems:

1. **E26 blamed a dead pod.** All three new rules fired, but every alert named a pod deleted one test
   earlier. The test before it flooded the sensor, which lost those processes' exit events, so they
   stayed in the sensor's process tree as ghosts. Linux then reused a namespace number, and the sensor
   took a ghost as its owner. The alerts were right; the name on them was wrong.
2. **E23's read was lost.** The attacker kills the agent and floods the kernel buffer. The sensor
   reported the kill, but the read of `/etc/shadow` was dropped while nobody was reading the buffer.
3. **Loopback costs 12.7%.** I set a limit of 2 percentage points before measuring. It's over, so
   it's my decision whether to trade visibility for speed, not the code's.
4. **The agent is near its limit** on connection-heavy work: about 2.3 million records dropped per
   setup.
5. **The notebook noise is still there:** a check that should recognise a container's own program
   fails for some Python containers.

## Fixing the ghosts, and breaking my own measurement

For E26 I listed what goes wrong, then fixed each part:
- the owner of a namespace is checked against `/proc` before it's trusted;
- the whole process tree is swept after any drop;
- a process is never relabelled to a pod the sensor doesn't know.

On a 5.15 lab, the sweep found **8,026 ghosts among 8,049 processes in 17 ms**. E26 was right in the
first of three repeats. The other two failed differently, with alerts naming no pod at all. Most
likely the agent was so far behind after the flood that it handled the events after the pod was
gone.

Then I ruined the next check myself. My script to capture the agent's logs started a new log
follower every few seconds without stopping the old ones: **211 of them**, load average 23. The
measuring tool was loading the machine it was measuring, so the results of that run don't count.

The rule I took from it: a measuring tool is part of the experiment. Test it through its whole life,
watch the machine for load from your own tools during the run, and record what the tools themselves
cost.

## Measuring what I could have read

One more question that evening: do other runtime sensors make the same attribution mistakes? I
measured Falco and Tetragon on two kernels with all their options and shipped rules on.

**Result:** moving a process into another pod's cgroup fooled both, 24 of 24. The flood, late-event
and sensor-down cases didn't break either.

**But this isn't a vulnerability in either tool.** Both projects' published threat models put an
attacker with a privileged pod out of scope, and Tetragon documents that attribution can be
misleading. Ten minutes of reading would have answered the question for free. New rule: read my own
threat model, the other tools' security policies, and prior work before building or paying for any
experiment.

That evening I also removed the Falco and Tetragon rows from Tephra's benchmark pages. They had been
measured with default settings, which watch different things, so the comparison didn't hold. A
proper comparison, with the same rules and detection, blocking and cost together, is planned for
the release.

## What this proves, and what it doesn't

- **Proves:** on 5.15, the fixes from days 9 and 10 catch what they were built for, including three
  attacks missed before. And the run reports its own failures.
- **Doesn't prove:** anything on newer kernels yet (7.0 wasn't run), or the ghost fix under a flood.
  That needed more work.

## Takeaways

- **Recognise a secret by what it is, not where it sits.** A path is just one way to the file.
- **Keep the misses.** A run that only confirms you're right isn't worth its cost.
- **Your measuring tool is part of the experiment.** 211 log followers turned a test into noise.
- **Read before you measure.** The cheapest experiment is the one someone already wrote down.

Code, raw results and the full build log: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
