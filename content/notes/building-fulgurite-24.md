---
title: "Building fulgurite, part 24: shipping v0.3.0 — cross-platform Qt 6.8 bundles, a $0 diagnostics collector, and Git Bash hijacking link.exe"
series: fulgurite
draft: true
tags:
  - reverse-engineering
  - rust
  - releases
  - cloudflare
  - gui
description: "Fulgurite v0.3.0 (PRs #53–#60, DOI 10.5281/zenodo.25819177): self-contained Qt 6.8.3 desktop bundles across 5 targets (including Linux .deb and .rpm), moving CLI/headless to a private licensed track, a $0/month Cloudflare Worker + D1 confidence diagnostics collector, and the workflow_dispatch dry run that caught Git Bash shadowing MSVC link.exe."
image: images/fulgurite-24-card.png
results_where: "v0.3.0 release (7751993), 2026-12-31"
results:
  - {s: ok, k: "release assets (5 targets)", v: "20 signed + attested"}
  - {s: ok, k: "archived on Zenodo", v: "10.5281/zenodo.25819177"}
  - {s: ok, k: "diagnostics collector cost", v: "$0/mo (CF Worker + D1)"}
  - {s: warn, k: "dry-run catch (Windows)", v: "Git Bash hijacked link.exe"}
---

![Fulgurite v0.3.0 release pipeline: 5 desktop targets with bundled Qt 6.8.3 (.deb/.rpm/.tar.gz/.zip), $0 Cloudflare Worker + D1 diagnostics collector, and the Windows pwsh link.exe fix](/images/fulgurite-24-v030.png)

[Part 23](/notes/building-fulgurite-23/) finished the native Rust + QML workbench. Turning
it into **`v0.3.0`** took eight more PRs (#53–#60): packaging Qt 6.8.3 cleanly across
Linux, macOS, and Windows, splitting the CLI onto a private licensed track, deploying a
`$0`/month zero-PII confidence diagnostics backend, and catching a Windows linker trap in a
dry run before touching an immutable release tag.

## What `v0.3.0` ships (and what changed in distribution)

`v0.3.0` completes **Milestone M2** (the bit-exact, real-CPU-verified LIR/MIR/SSA stack)
and **Milestone M3** (the native desktop GUI, renamed from `fulg-gui` to **`fulgurite`**
with the repository logo embedded across Linux `.desktop` entries, macOS `.app`/`.icns`,
and Windows `.ico`). Remaining decompiler work shifts to **M4**.

Starting in `v0.3.0`, public releases ship the native desktop GUI only. `crates/fg-cli` and
headless automation moved out of public `main` into a private subscription-licensed
repository (`fulgurite-sec/fulgurite-cli`). M1 function-recovery code is unchanged from
`v0.2.0` (99.46% recall / 99.79% precision across 4,154 stripped binaries).

## Day-1 desktop usability polish (PRs #54, #55, #58, #59, #60)

Before tagging, real desktop use surfaced rough edges that matter immediately when someone
opens a binary:
- **Welcome screen, drag-and-drop & smart errors (PR #54):** persistent Recent Binaries,
  window-wide drag-and-drop for ELF/PE binaries and `.vsix`/`.json` themes, `Ctrl+C` and
  right-click clipboard copy across Disassembly/IR/Hex, in-pane Find (`Ctrl+F`), `↑`/`↓`
  instruction stepping, and a dismissible error banner that explains non-ELF/PE files
  (such as shell wrapper scripts like `/usr/bin/7z`, Mach-O, ZIP, or `.a` archives).
- **Themed editable-path file picker & per-project stats consent (PR #55):** replaced the
  native file dialog with a themed picker that has a clickable, pasteable address bar,
  breadcrumbs, hidden-file toggle, and binary filter. Anonymous diagnostics consent became
  sticky per project (`sha256`-keyed) so accepting once does not re-prompt every time you
  reopen the same binary.
- **Linux `.deb` and `.rpm` (`dnf`) packages (PR #58):** added
  `tools/release/package-linux-gui.sh` alongside the portable `.tar.gz` bundles for both
  Linux x86-64 and ARM64.
- **Zoom & custom monospace font picker (PRs #59 & #60):** pinch and wheel zoom across
  both the CFG Graph and Workbench panes, plus a system monospace font selector in
  Settings.

## A `$0`/month, zero-PII confidence diagnostics backend (PRs #56 & #57)

The whole point of Fulgurite's opt-in diagnostics is to learn *where the analysis engine is
wrong on real binaries*, not anything about the person running it.

The v1 payload (`<= 2 KiB` JSON, previewed verbatim in the UI before sending) records only
binary SHA-256 (for cross-user deduplication), Fulgurite version, target format/arch,
stripped flag, quantized function-count and latency buckets, confidence and pass provenance
histograms, unresolved indirect jumps / no-return counts, and aggregate human **Reject**
and **Rename** edit counts grouped by pass and confidence bucket. It never collects
hostnames, usernames, OS/hardware specs, machine IDs, locale/timezone, IP addresses, file
paths, symbol names, strings, VAs, or binary bytes.

To run this at **$0/month with zero servers**, the collector lives in a private repo
(`fulgurite-sec/fulgurite-diagnostics`) on Cloudflare's free tier:

1. `fulgurite` posts opt-in JSON to `https://stats.navedkhan.dev/report`.
2. A **Cloudflare Worker** validates the v1 schema and cross-field anti-poisoning bounds,
   applies an ephemeral in-memory hourly HMAC rate limiter (zero IP logging), and upserts
   by `(binary_sha256, fulgurite_version)` into **Cloudflare D1** (preserving
   `MAX(existing, incoming)` on human edit counts and storing only coarse UTC dates
   `YYYY-MM-DD`).
3. A daily `02:00 UTC` cron flushes NDJSON snapshots (`data/daily/YYYY-MM-DD.ndjson`) via
   the GitHub Contents API (scoped fine-grained PAT) into a private storage repo
   (`fulgurite-sec/fulgurite-diagnostics-data`), read locally by an offline Rust CLI
   (`diag-analyze summary | passes | diff | export-csv`).

Two real deployment bugs turned up immediately when testing live:
- Cloudflare allowed binding the custom domain `stats.navedkhan.dev`, but deploying the
  cron trigger failed (`code: 10063`) until a `workers.dev` subdomain was initialized in
  the dashboard.
- The first live `POST` returned HTTP 500 (`Error 1101`): Wrangler D1 rejected named
  `@param` SQL bindings in our upsert statement. Switching to positional `?1..?15`
  placeholders and structured JSON error responses fixed it (`d7d3085`); a live flush
  returned `{"flushed":1,"path":"data/daily/2026-12-30.ndjson","updated":false}`, after
  which the synthetic test row was deleted.

## The dry-run catch: Git Bash hijacking MSVC `link.exe`

Remembering from [Part 8](/notes/building-fulgurite-8/) that Zenodo archives GitHub
pre-releases permanently, `release.yml` now supports `workflow_dispatch` on `main` as a
zero-tag, zero-DOI dry run.

The first dry run (`52875113132`) failed on `windows-2025` with:

```text
error: linking with `link.exe` failed: /usr/bin/link: extra operand
```

`ilammy/msvc-dev-cmd` puts MSVC's `bin\HostX64\x64` first on `Path`, but `shell: bash`
launches Git Bash, which prepends `C:\Program Files\Git\usr\bin` — shadowing MSVC's
`link.exe` with GNU coreutils `link`. Because `fail-fast` defaulted to `true`, that single
Windows error cancelled the other four builds too.

Switching the Windows build and bundling steps to `shell: pwsh` and setting
`fail-fast: false` (PR #60, `7751993`) fixed it cleanly. Dry run `52879707380` passed **5/5
targets** (`aarch64-linux` 5m22s, `x86_64-linux` 5m57s, `x86_64-windows` 6m47s,
`aarch64-macos` 5m54s, `x86_64-macos` 18m29s), each verified in a clean `env -i`
environment.

## Release day & Zenodo DOI

Tagging `v0.3.0` on `7751993` built and published all **20 release assets** in **17m17s**
(2026-12-31 02:10 UTC): Linux `.deb`/`.rpm`/`.tar.gz` for x86-64 and ARM64, macOS Apple
silicon and Intel `.tar.gz`, Windows x86-64 `.zip`, cosign `.sigstore.json` bundles,
`SHA256SUMS`, and GitHub build-provenance attestations.

Zenodo archived `v0.3.0` five seconds later:
- **Version DOI (`v0.3.0`):** [10.5281/zenodo.25819177](https://doi.org/10.5281/zenodo.25819177)
- **Concept DOI (always latest):** [10.5281/zenodo.25066194](https://doi.org/10.5281/zenodo.25066194)

Next up: driving the installed `fulgurite` GUI with `xdotool` across 10 real binaries,
measuring its actual speed and memory, and fixing the five bugs that turned up.

The release: [github.com/fulgurite-sec/fulgurite/releases/tag/v0.3.0](https://github.com/fulgurite-sec/fulgurite/releases/tag/v0.3.0).
