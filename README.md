<div align="center">

# PS5 Firmware 14.00–14.23 Jailbreak Research

**Open, evidence-graded research toward a tethered PlayStation 5 jailbreak on firmware 14.00 – 14.23.**

WebKit userland exploitation · kernel attack-surface analysis · a reproducible probe-and-evidence workflow.

[![Firmware](https://img.shields.io/badge/firmware-14.00%E2%80%9314.23-00439C)](findings/state/STATE.md)
[![Status](https://img.shields.io/badge/kernel%20R%2FW-not%20demonstrated-important)](findings/PROGRESS_AUDIT.md)
[![Offline tests](https://img.shields.io/badge/offline%20tests-passing-brightgreen)](tools/verify_offline.py)
[![License](https://img.shields.io/badge/license-see%20LICENSE-blue)](LICENSE)

</div>

---

> [!IMPORTANT]
> **Honest status.** Userland code execution on 14.x is demonstrated. A complete,
> reliable **kernel read/write on retail 14.x is _not_ demonstrated** — the kernel
> stage is active research built from firmware diffing and bench work. This repo
> documents what is proven, what is reported, and what is still open, and grades the
> difference. It is a research record, not a one-click jailbreak.

## Table of contents

- [What this is](#what-this-is)
- [The exploit chain](#the-exploit-chain)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Research progress](#research-progress)
- [Contributing](#contributing)
- [Scope, safety & legal](#scope-safety--legal)
- [Credits](#credits)

## What this is

This is the canonical public home for a community effort to reach a tethered
jailbreak (kernel R/W + `ucred` patch) on PS5 system software **14.00 through 14.23**.
It attacks the console from two directions:

- a **WebKit browser engine** path (the built-in Guide browser, Safari 17.0 fork),
  targeting CVEs absent from the PS5's WebKit; and
- **static kernel analysis** from diffing firmware **13.60 → 14.22**, to find and
  stage a kernel bug reachable from the userland foothold.

Everything here is organized so a newcomer can clone it and quickly see **what works,
what doesn't, and what to try next** — backed by real console captures, not claims.

## The exploit chain

```
  WebKit FontFace UAF
        │  heap overlap / 192-byte reclaim
        ▼
  Userland arbitrary read/write   ──▶  module base discovery (ASLR defeat)
        │  ROP + native-call dispatch
        ▼
  Syscall surface from the sandbox
        │  kernel bug: IPMI / AIO race  (see findings/kernel/)
        ▼
  Kernel read/write   ──▶  KASLR (AF_ROUTE leak)
        │  ucred patch · jail escape · capabilities
        ▼
  Tethered jailbreak  (Secure Boot ⇒ no persistence)
```

The implementation lives in [`exploit/`](exploit/); the reasoning and evidence behind
each stage live in [`findings/`](findings/) with raw captures in
[`details/`](details/).

## Repository layout

| Path | Contents |
|------|----------|
| [`exploit/`](exploit/) | The exploit chain: `webkit/` (UAF → userland R/W), `native/` (ROP, native calls, kernel payload), `firmware/` (per-version offsets + calibration), `poc/`, `host/` (local-LAN serving). |
| [`probes/`](probes/) | Every probe script, grouped by type. Start at [`probes/INDEX.md`](probes/INDEX.md). |
| [`findings/`](findings/) | All written findings and audits. Start at [`findings/INDEX.md`](findings/INDEX.md); kernel analysis in [`findings/kernel/`](findings/kernel/); live project state in [`findings/state/`](findings/state/). |
| [`details/`](details/) | Raw dumped console data: result captures by type, `kernel-decomp/` decompilations, scrubbed `console-logs/`. |
| [`tools/`](tools/) · [`tests/`](tests/) | Offline analysis and the verification harness. |

A fuller explanation of the workflow and conventions is in [`CLAUDE.md`](CLAUDE.md).

## Quick start

```bash
git clone https://github.com/ZigZagBoi1/V14.00-v14.23-Research.git
cd V14.00-v14.23-Research
pip install -r requirements-offline.txt        # optional, for the full tooling
python tools/verify_offline.py                  # run the offline test suite
```

To browse the research without running anything, start at
[`findings/state/STATE.md`](findings/state/STATE.md) for the live picture, then
[`findings/INDEX.md`](findings/INDEX.md).

> Testing against a console is **local-LAN only**: serve with
> `python exploit/host/host.py` and point the console at the host's LAN address. This
> project never deploys to or serves from a public host.

## Research progress

<!-- RESEARCH_PROGRESS:START -->
## Research progress

[![14.10 evidence-weighted milestone estimate: 75/100](findings/images/research_progress.svg)](findings/PROGRESS_AUDIT.md)

**75/100 (~75%) on a subjective, evidence-weighted milestone rubric.** This is not a measured percentage of unknown exploit work, time remaining, or probability of success. **Kernel read/write on 14.10 is not demonstrated.** Hypervisor bypass is excluded from this score.

| Milestone | Points earned / weight |
|---|---:|
| 14.10 research environment | 10/10 |
| Probe tooling and captured evidence | 10/10 |
| Target characterization | 15/15 |
| Kernel attack surface mapping | 10/10 |
| WebKit / JSC attack vector | 10/10 |
| Exploit infrastructure | 5/5 |
| Userland code execution / ROP toward syscall past CFI | 9/12 |
| Validated 14.10 kernel vulnerability | 6/10 |
| Demonstrated 14.10 kernel read/write | 0/10 |
| Repeatable complete kernel exploit | 0/8 |

Audited 2026-11-22. [Evidence and counting rules](docs/PROGRESS_AUDIT.md) · [Machine-readable rubric](docs/progress.json) · [Website](https://marwanmohamed.ca/researchps5#research-progress)

**Correction:** Probe 45c retracts earlier `fn_addr`/ROP execution and W^X-bypass claims. Those are not credited by this meter; historical diagrams and older findings are not current proof. 13.60 artifacts do not establish 14.10 exploitability.
<!-- RESEARCH_PROGRESS:END -->

## Contributing

Independent replication is the most valuable contribution. Please:

- bring **evidence** — a probe and the console capture it produced — and grade it
  (`[M]` measured, `[R]` reported, `[I]` inferred);
- keep contributions **scrubbed** of IPs, MACs, URLs, console identifiers, keys, and
  personal data (see the checklist in [`CLAUDE.md`](CLAUDE.md#6-secret-hygiene-do-this-before-every-commit));
- keep the offline suite green (`python tools/verify_offline.py`).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

## Scope, safety & legal

This is **defensive/educational security research** into the PlayStation 5 platform:
vulnerability analysis, reverse engineering, and exploit development for interoperability
and homebrew. It targets the researcher's own consoles on an isolated LAN.

- No piracy, no DRM circumvention for copyright infringement, and nothing that targets
  other people's consoles or online services.
- A successful chain is **tethered only** — Secure Boot prevents persistence.
- Use at your own risk; modifying your console can brick it and voids warranties.

## Credits

Built on the work of the wider PS5 research scene. The userland code-execution
technique and several offsets derive from public scene research (notably galberik's
userland work); the implementation here is independent, and third-party-derived
techniques keep their attribution in the relevant files. Thanks to every contributor
who has submitted an independent bench or replication.
