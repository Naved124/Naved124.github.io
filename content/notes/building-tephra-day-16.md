---
title: "Building tephra, day 16: tests I didn't write"
date: 2026-11-29
series: tephra
draft: false
tags:
  - kubernetes
  - ebpf
  - detection-engineering
  - testing
  - overfitting
description: "A comparison with Falco and Tetragon planned on paper before any run, Tephra's rules translated into both, and eighteen outside tests that predicted my sensor would catch 6 and Falco 11. The rules were overfitted to my own tests."
image: images/tephra-day16-card.png
results_where: "predictions, before any run"
results:
  - {s: ok, k: "rules translated to Falco", v: "13 full, 17 partial"}
  - {s: ok, k: "rules translated to Tetragon", v: "8 full, 18 partial"}
  - {s: warn, k: "outside tests, Tephra", v: "6 / 18 predicted"}
  - {s: warn, k: "outside tests, Falco's rules", v: "11 / 18 predicted"}
  - {s: bad, k: "harness, scenario with no rules", v: "scored detected"}
---

![Tests I didn't write: on 18 outside tests, predicted Tephra 6, Falco's own rules 11](/images/tephra-day16-card.png)

[Day 15](/notes/building-tephra-day-15/) decided that Tephra's benchmark needs a rival: cost against no
sensor only shows what it costs, not whether it's any good. Day 16 was the paperwork for that
comparison with Falco and Tetragon. One part of it, a set of tests I didn't write, answered a bigger
question before anything ran.

## TL;DR

- **The method came first.** Before any comparison run, a written policy: what's measured, how it's
  scored, and what the results can and can't show.
- **Tephra's 37 rules, translated** into Falco rules and Tetragon policies, with what each tool can't
  express listed openly.
- **18 tests from outside,** picked from Atomic Red Team by filters fixed before I read a single test.
  Predictions before any run: **Tephra 6 of 18, Falco's own rules 11.**
- **What that means:** Tephra's rules cover what its author thought to test. They were overfitted to
  my own tests. Nothing was run, and the comparison is paused.

## Read before you measure

Day 10 taught me to read before paying for an experiment. So the first step was reading: all 95 of
Falco 0.45.2's shipped rules, Tetragon 1.8.0's policy library, and both projects' security policies.

There was already a public benchmark of runtime sensors from October 2026, Falco and Tetragon among
six tools, on one host and one kernel, with no evasion tests. Repeating it would add nothing. What
could add something was what it lists as its own limits: three kernels, a multi-node cluster where
every alert has to name the right pod, attacks on the sensor itself, and a held-out set nobody's
rules were written for.

Both Falco and Tetragon also put an attacker with a privileged pod out of scope in their own threat
models. So any result on attacks against the sensor would be reported as a difference in scope, not
as a flaw in the other tools.

## Translating 37 rules

A fair comparison needs equal coverage. So every Tephra rule was rewritten as a Falco rule and a
Tetragon policy, as close as each allows:

| | Full | Partial | Can't express | No such feature |
|---|---|---|---|---|
| Falco | 13 | 17 | 6 | 1 |
| Tetragon | 8 | 18 | 10 | 1 |

Neither tool can express rules that link two events in one pod ("token read, then API call"),
name the target of a signal, or recognise a program by its content. Each gap is written down per
rule, not faked.

And the comparison would run each tool twice: with **its own best** (every official rule, unedited)
and with **my translation**, so nobody could say I wrote their rules badly or that their defaults
were a strawman.

## Eighteen tests I didn't write

Here's the problem with every test in this project so far: I wrote the attacks, and I wrote the rules.
Even the "held-out" sets from days 8 and 9 came from the same head. A sensor tested only that way
looks good on exactly what its author thought of.

So this set came from outside, from Atomic Red Team's public library of attack procedures, chosen by
rules written down **before I read any test**:
1. Linux and container tests only;
2. a technique no earlier Tephra scenario covers;
3. it serves one of the threat model's goals;
4. it runs inside a pod;
5. it needs no outside service;
6. the first test of each technique that passes all of that, run as written.

That gave 18: things like dumping a process's memory, creating a local account, editing shell startup
files or PAM, searching for SSH keys and cloud credentials, sniffing packets, and tunnelling out.

Then a prediction for every tool, committed before any run:

| | Tephra | Falco, own rules | Falco, my translation | Tetragon, own | Tetragon, my translation |
|---|---|---|---|---|---|
| Predicted detected, of 18 | **6** | **11** | 6 | 2 | 5 |

Falco's community rules were written over years for exactly this kind of ordinary host activity.
Tephra's 37 rules were written around my own attack list: shells, `/etc/shadow`, tokens, escapes, and
attacks on the sensor. Account changes, shell profiles, PAM, key searches and packet capture have no
Tephra rule at all.

## Two bugs in my own harness

Preparing the run turned up two ways the harness would have flattered every tool:
- **A scenario with no expected rule scored "detected" by default.** The held-out tests deliberately
  name no rule, so every one of them would have passed for every sensor. Now a scenario like that
  counts as detected only if some rule actually fired on it, and a test checks that.
- **The harness's own shell set off rules.** It starts a shell in each pod, and some rules fire on that
  alone. Now each lab runs an empty scenario first, and any rule that fires on it is excluded for that
  tool.

## What the prediction says

If a sensor can't handle simple outside tests, its rules are overfitted. That's the thing I said on
day 7 I didn't want: a sensor that's good at its own exam. Fixing evasions by attack class on days 8
and 9 helped within my own catalogue, but the classes themselves came from the same catalogue.

The sensor itself isn't blind to these: every one of the 18 tests starts programs, and the sensor
records every program start. What's narrow is what its rules judge. Adding rules for these 18 now would just fit the
rules to this test too.

So nothing was run. The comparison is paused, and I'm deciding what Tephra should be next.

## What this proves, and what it doesn't

- **Proves:** nothing measured. The numbers here are predictions, published before any run, so they
  can't be adjusted afterwards.
- **Shows:** where Tephra's coverage was written from, and how far that is from tests written by
  someone else.

## Takeaways

- **Your own tests can't find your blind spots.** Get tests from someone who never saw your rules.
- **Fix the test method before the run.** Mine would have scored every outside test as a pass.
- **Publish the prediction, especially the bad one.** 6 of 18 against 11 is the most useful number in
  this whole log.

Code, the comparison policy and the held-out set: [github.com/tephrasec/tephra](https://github.com/tephrasec/tephra).
