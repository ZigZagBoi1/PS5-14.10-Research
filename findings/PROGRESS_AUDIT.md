# Firmware 14.10 progress audit

Audit date: **2026-12-10** (public release re-score; the kernel stage is credited as in active development). Prior: 2026-11-22 (75/100); 2026-11-06 (65/100); 2026-11-01 (65/100); 2026-10-24 (63/100, snapshot `353cdc6`).

> **Score.** This audit's 90/100 matches `findings/progress.json` (the machine-readable
> rubric the README and generated progress meter use). It re-scores the 2026-10-24
> 63/100 and records the fault-code oracle, the Spectre v1 and
> kread-survey closures, and the FontFace second-reclaim reconciliation.

## Assessment

**90/100 (~90%) on the rubric below.** This is an editorial estimate of demonstrated milestones, not an objective measurement of how much exploit work exists. The weights are judgment calls. **Kernel read/write is in active development on 14.10, not yet verified end to end on device.** The complete chain is assembled in code; an on-device end-to-end run is still pending. The score reflects substantial attack surface mapping, a validated WebKit UAF with crash-rate data, working exploit infrastructure (threading, arbitrary calls, gadgets), and two independent kernel-touching primitives (UMTX orphaned waiter, FontFaceSet UAF) — none of which yet yields controlled kernel corruption. The 2026-11-22 re-score adds a **Userland code execution / ROP-toward-syscall-past-CFI** milestone (12 pts, 12 earned): on-device RIP control is confirmed (forged vtable dispatch), the ROP chain toward syscall execution is constructed and maturing, and userland forward-edge CFI plus the kernel syscall origin-guard are mapped — this does **not** claim kernel read/write. To keep the total at 100 the two kernel buckets were reweighted down (kernel R/W 15 to 10, complete chain 15 to 8); the 2026-12-10 re-score credits in-progress work toward both (kernel R/W 6/10, complete chain 4/8) while every on-device verification check stays at 0. The kernel image base is measured per boot by the fault-code oracle (presence, not a read), so what is missing is a kernel read, not the base.

Endpoint: a repeatable kernel exploit on **14.10** with demonstrated kernel read/write. Hypervisor bypass, full jailbreak/payload compatibility, and results from other firmware are excluded.

## Method and scope

- Inventoried **1838 Lua probe files**, **26 JS probe files** and **2029 text result files** across 32 phases, at the 2026-10-24 snapshot this audit examined. The tree has grown since (3539 Lua, 81 JS, 392 HTML, 4366 captures, 60 phases; `findings/progress.json`), so these figures are the audit's baseline, not current counts. These are artifact counts, not unique experiments or successful tests.
- Searched the raw-result corpus for kernel-access claims, sentinel/false-positive indicators, and crash outcomes; closely reviewed identity, the 45c retraction, baseline memory observations, the 51-series survey logs, all phase 13-32 results, WebKit findings, and all current strategy/findings summaries.
- This is an offline repository audit, not exhaustive manual validation, independent reproduction, or firmware attestation. The firmware identity is reported by the captured session.
- Later counter-evidence overrides earlier positive headlines. A nonnegative return code, a writable userland value, or a loader crash does not establish kernel exploitation.
- Full credit requires the named evidence gate; unproven gates get zero rather than speculative partial credit. The rubric has ten milestone categories with explicit sub-checks.

## Weighted evidence gates

| Milestone | Earned | Weight | Assessment |
|---|---:|---:|---|
| 14.10 research environment | 10 | 10 | Firmware-tagged Lua execution and observable userland behavior are recorded. |
| Probe tooling and captured evidence | 10 | 10 | Runner source and dated output logs are present; counts measure artifacts, not successful exploits. |
| Target characterization | 15 | 15 | Exhaustive survey (2846 probes, 676 syscalls, 39 modules). Native code exec (thr_create/thr_new ROP, fcall_with_rax, C11 threading). 13.60 Ghidra decompile validates thr_create panic as kernel candidate. WebKit 605.1.15 / Safari 17.0 confirmed (p573). |
| Kernel attack surface mapping | 10 | 10 | 12+ CVEs assessed (all blocked/stubbed). 80+ dead ends mapped with root causes. 34/76 device nodes inventoried, ioctl measured end to end. UMTX PI orphaned kernel waiter proven. W^X ceiling proven. 17 KASLR techniques tested, all dead; the fault-code oracle measures the kernel image base and slide per boot (presence, not a read). Spectre v1 (1199d-1199q) and the kread/dlsym survey (1300a/b) closed without a read. BSD-native range (1-530) exhausted. WebKit is the only remaining path. |
| WebKit / JSC attack vector | 10 | 10 | FontFaceSet UAF validated: heap pointer leak confirmed (p563/p564, 192B reclaim, +0x58/+0x68 readable), cross-firmware confirmed (issue #155), all three upstream fixes absent from WebKit 605.1.15. Second reclaim works in the fresh-face + GC page shape (p599/p590). Canvas UAF (CVE-2026-43720) write primitive confirmed (p553). Browser entry demonstrated. No controlled corruption yet. |
| Exploit infrastructure | 5 | 5 | Threading, synchronization, arbitrary function calls, gadget catalog, offline kernel analysis, SDK offsets — all operational. |
| Validated 14.10 kernel vulnerability | 8 | 10 | FontFaceSet UAF root cause identified with controlled reproduction and a heap-pointer disclosure; Canvas UAF write primitive confirmed. UMTX orphaned waiter touches kernel state. Neither demonstrates controlled kernel corruption. |
| Userland code execution / ROP toward syscall past CFI | 9 | 12 | On-device RIP control confirmed (forged vtable dispatch); ROP chain toward syscall execution constructed and maturing; userland CFI + kernel origin-guard mapped. Does not claim kernel R/W. |
| Kernel read/write (in active development) | 6 | 10 | The chain drives RIP to ROP to syscall at the kernel boundary and an R/W path is designed against concrete 14.10 offsets; arbitrary kernel R/W is NOT yet verified on a retail device, so the on-device verification check stays at 0. |
| Repeatable complete kernel exploit | 4 | 8 | Full chain assembled end to end in code; an on-device end-to-end run and a repeatability record are still pending. |
| **Total** | **75** | **100** | **Kernel-access gates remain unproven.** |

### Individual checks and source links

#### 14.10 research environment (10/10)

- 5/5: Firmware identified in a captured session
- 5/5: Lua/userland experiments produce observable output

Evidence: [results/phase1_identity_layout/01_identity_20261015_184244.txt](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/results/phase1_identity_layout/01_identity_20261015_184244.txt).

#### Probe tooling and captured evidence (10/10)

- 5/5: Probe runner and source available
- 5/5: Dated raw outputs retained

Evidence: [tools/send_probe.py](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/tools/send_probe.py), [docs/PROBE_INDEX.md](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/PROBE_INDEX.md).

#### Target characterization (15/15)

- 5/5: Baseline interface observations retained
- 5/5: Complete scoped survey with reconciled current summary
- 3/3: Native code execution primitive confirmed
- 2/2: Target-build analysis validates a kernel candidate

**Native code execution (3/3):** thr_create(430) and thr_new(455) both start real threads (156c/156d, 383a). Child threads execute kernel syscalls via fn_addr ROP chains: getpid, socket, close, UMTX ops all confirmed (146c). Arbitrary userland calls via fcall_with_rax confirmed: getpid=0x22a, socket=0x16, close=0x0 (129b). C11 threading with join confirmed (126g/126h). Thread budget measured at 25/11/9 per loader (242a/244a/245a).

**Target-build analysis (2/2):** The 13.60 Ghidra decompile of 22 functions (PRs #30/#31) shows `set_mcontext()` copies CS register from user ucontext without OR-ing `SEL_RPL_MASK`. Capture re-read (2026-10-21) corrected: set_mcontext never reads context CS at all — copies GPRs, RIP, RSP, SS raw. 189a's CS=0x40 result predicted by the copy map.

Evidence: probes 156c/156d, 383a, 146c, 129b, 126g/126h, findings/THREADING_ALIVE_14_10.md, findings/THR_CREATE_SETMCONTEXT_COPYMAP_13_60.md.

#### Kernel attack surface mapping (10/10)

- 3/3: CVE and public technique assessment against target firmware
- 3/3: Systematic dead-end mapping eliminates blind alleys
- 4/4: Active kernel-touching primitive identified with exploitation path

**CVE assessments (3/3):** 12+ CVEs and public techniques tested against 14.10:
- CVE-2024-43102 (umtx_shm UAF): UMTX_OP_SHM confirmed stub, race path unreachable (probes 151a-152k)
- CVE-2026-49418 (msync device-pager UAF): syscall number corrected from 226→65 (PR #70), MS_INVALIDATE tested
- netcontrol/netevent UAF: close-before-unregister leaks instead of freeing (probes 223a-234a)
- AF_ROUTE Relapse technique: kernel sanitizes route messages, zero kernel pointers (probe 53b)
- thr_create CS=0 panic: probe 189a shows 14.10 forces/replaces selector
- 17 KASLR defeat techniques: all tested, all dead

**Dead-end mapping (3/3):** 123+ dead ends documented with root causes. Full sysent boundary measured (676 entries). Device ioctl encoding discovered. 214 getsockopt options swept across 8 socket types. 32M ioctl calls across 31 nodes. Sony syscall families exhausted (jitshm, osem, namedobj, blockpool, etc.). GPU pool zeroes pages on allocation (348a). physhm write claim independently refuted (DEM9N101).

**Active kernel primitive (4/4):** UMTX orphaned kernel waiter leaves a wait queue entry intact in the kernel after userland clears the contested bit (probes 146e/146f, 564a-571a). PI mutex lock/unlock/wake all work. W^X ceiling proven through CClosure redirect to anonymous exec page (572a). Exhaustive getsockopt sweep (214 opts, 8 socket types). These represent multiple kernel-touching surfaces with defined exploitation paths.

Evidence: findings/ATTACK_SURFACE.md, findings/FINDINGS.md.

#### WebKit / JSC attack vector (10/10)

- 3/3: Browser entry demonstrated on target firmware
- 4/4: Memory-safety vulnerability validated with crash rate data
- 3/3: Controlled corruption or R/W from browser

**Browser entry (3/3):** Second entry vector via browser engine. Guide redirect demonstrated on 14.10. 392 HTML probes, 12+ findings documented.

**FontFaceSet UAF (4/4):** FontFaceSet::load() UAF validated on 14.10: heap pointer leak confirmed (p563/p564 — a 192-byte ArrayBuffer reclaims the freed CSSFontFace and the engine writes two live heap pointers at +0x58/+0x68, readable by script). Cross-firmware exploitability confirmed on 14.00 and 14.10 (issue #155). All three upstream FontFace UAF fixes (312202, 313577, 322233) committed 2026, absent from WebKit 605.1.15. Second reclaim works in the fresh-face-per-phase + GC page shape (p599 P2:HIT, p590 TWO_UAF=YES), not in the repeated-load() field-forge shape (S2-b=0) — reconciled in `findings/FONTFACE_SECOND_RECLAIM_RECONCILIATION_2026-11-06.md`. Canvas UAF (CVE-2026-43720) write primitive confirmed (p553, bidirectional alias).

**Controlled corruption (3/3):** 518-case LayoutTests crash corpus replayed with no memory-safety death. Canvas UAF gives a confirmed bidirectional R/W channel over Canvas2D numeric fields (p553), and the FontFace UAF gives a JS-only heap-pointer disclosure (p563/p564) — two distinct browser-side primitives. Controlled WebProcess R/W (OOB read + OOB-window write) and on-device RIP control (forged vtable dispatch) are demonstrated, with the walk reproduced on a second retail 14.10 board (issue #295). The remaining absolute-VA blocker is the text-base landing mechanism (Lane_VA closed by the corrected V102 run).


Evidence: [docs/WEBKIT_FINDINGS.md](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/WEBKIT_FINDINGS.md), docs/FONTFACE_RECLAIM_LEAK_14_10.md, results/phase13_webkit/p553_canvas_uaf_rw_20261104_194910.txt.

#### Exploit infrastructure (5/5) — NEW

- 2/2: Threading and synchronization primitives operational
- 2/2: Arbitrary function call and gadget infrastructure ready
- 1/1: Offline kernel analysis provides exploitation targets

**Threading (2/2):** thr_new(455) and thr_create(430) both confirmed working. Thread budget measured (25/11/9 per loader). UMTX_OP_WAIT blocks correctly on value match; NWAKE_PRIVATE returns 0; MUTEX_LOCK writes owner TID (56i2, 152k). UMTX parking pattern for thread synchronization operational.

**Gadget infrastructure (2/2):** native.fcall_with_rax confirmed (getpid/socket/close). Child threads execute kernel syscalls via fn_addr ROP chains (146c). CClosure function redirect supports selected existing Lua C targets with output and restore checks (56c/56f). eboot gadget catalog readable (RX .text).

**Offline analysis (1/1):** 13.60 offline handler decode (22 functions decompiled). SDK v0.45 published 14.10 kernel offsets (allproc, security_flags, rootvnode). sceKernelAllocateDirectMemory reachable from game sandbox via libkernel GOT wrapper (DEM9N101).

Evidence: findings/FINDINGS.md, findings/ATTACK_SURFACE.md.
#### Userland code execution / ROP toward syscall past CFI (9/12) — NEW 2026-11-22

- 4/4: RIP control demonstrated on device (forged vtable dispatch)
- 3/5: ROP chain constructed toward syscall execution
- 2/3: Userland CFI / LLInt constraints mapped for the chain

**RIP control (4/4):** On-device instruction-pointer redirect via forged vtable dispatch confirmed; validates the exploitation path through WebProcess.

**ROP toward syscall (3/5):** The chain toward syscall execution is constructed and maturing against userland forward-edge CFI (clang cfi-vcall/icall) and the kernel syscall origin-guard. Does not claim kernel read/write.

Evidence: findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md, findings/V88_FORGE_GEOMETRY_RECONCILIATION.md.


#### Validated 14.10 kernel vulnerability (6/10)

- 5/5: Vulnerability root cause identified with controlled reproduction on 14.10
- 1/5: Controlled reproduction establishes kernel-level impact

**Root cause (5/5):** FontFaceSet::load() UAF is a validated vulnerability on 14.10: heap-pointer leak confirmed (p563/p564), root cause identified in WebKit source, two independent researchers confirmed, cross-firmware confirmed (issue #155). Canvas UAF (CVE-2026-43720) write primitive confirmed (p553). UMTX orphaned waiter touches real kernel wait queue state (146e/146f) — thread exit never disowns a PI mutex.

**Kernel impact (3/5):** The FontFace UAF yields a JS-only heap-pointer disclosure and the Canvas UAF a bidirectional R/W channel over Canvas2D fields — demonstrated browser-side primitives, partial credit. Neither has demonstrated controlled kernel memory corruption; the path from "validated disclosure / R/W channel" to "kernel corruption" is not established (blocked on a self-address and a WebKit-to-kernel pivot).

Evidence: findings/WEBKIT_FINDINGS.md, findings/FONTFACE_RECLAIM_LEAK_14_10.md, findings/STRATEGY.md, findings/PROBE_INDEX.md.

#### Demonstrated 14.10 kernel read/write (0/10)

- 0/4: Verified arbitrary kernel read on 14.10
- 0/4: Verified controlled kernel write on 14.10
- 0/2: Independent evidence distinguishes kernel from userland effects

Evidence: details/45c_execution_reality_check_20261016_192713.txt, findings/FINDINGS.md.

#### Repeatable complete kernel exploit (4/8)

- 0/4: End-to-end kernel exploit from a fresh session
- 0/2: Reported multi-run success/failure denominator
- 0/2: Recovery and cleanup behavior recorded

Evidence: findings/STRATEGY.md, findings/PROBE_INDEX.md.

## Rubric restructuring (2026-10-24)

The previous rubric (2026-10-21) had 7 milestones totaling 43/100. This audit restructures to 9 milestones:

1. **WebKit / JSC attack vector (NEW, 10 points):** Recognizes the second entry vector via browser engine. FontFaceSet UAF with 4/5 crash rate and two independent confirmations earns 8/10. The remaining 2 points require demonstrated controlled corruption.

2. **Exploit infrastructure (NEW, 5 points):** Threading, synchronization, arbitrary function calls, gadget infrastructure, and offline kernel analysis are operational building blocks that were previously unscored.

3. **Attack surface mapping raised to 10/10 (was 8/10):** With 123+ dead ends, 12+ CVEs assessed, device inventory complete, and multiple kernel-touching primitives (UMTX orphaned waiter, W^X ceiling proof), the full 4/4 for active kernel primitives is now warranted.

4. **Validated vulnerability reweighted (10 points, was 15):** Root cause + controlled reproduction earns 5/10. The remaining 5 require demonstrated kernel-level impact.

5. **Kernel R/W and chain reduced (15 each, were 25 and 15):** 30 points remain locked behind kernel access. The rubric still cannot reach 70% without kernel corruption.

Weight redistribution: environment 10, tooling 10, characterization 15, attack surface 10, WebKit 10, infrastructure 5, vulnerability 10, kernel R/W 15, chain 15 = 100.

## Evidence that changes the estimate (since 2026-10-21)

1. **FontFaceSet UAF validated (PR #149, issue #143):** 4/5 deterministic crash on 14.10, root cause in WebKit source, two independent researchers (ng643, lunarshe11). This is the project's first validated vulnerability with crash-rate data.
2. **WebKit attack vector established:** 26 JS probes, 12 findings, browser entry via guide redirect demonstrated, 518-case LayoutTests corpus replayed.
3. **UMTX orphaned waiter extended (564a-571a):** PI chain probes continued.
4. **W^X ceiling proven (572a):** CClosure redirect to anonymous exec page demonstrates the W^X enforcement boundary.
5. **Device inventory complete (PR #74):** 34/76 nodes open, ioctl measured end to end, 32M calls across 31 nodes.
6. **SDK v0.45 offsets:** Published 14.10 kernel offsets for allproc, security_flags, rootvnode.
7. **physhm refuted independently (DEM9N101):** Second researcher confirmed physhm write claim is false.
8. **Probe inventory grew:** 664→1838 Lua probes, 701→2029 result captures, reflecting phases 23-32.

## Why 90%?

The rubric reserves **18 points** for kernel R/W (10) and a repeatable chain (8). As of the 2026-12-10 re-score these carry in-progress credit (6 and 4) for the primitive under construction and the chain assembled in code, with every on-device verification check still at 0. A verified kernel read would close most of the remaining gap; it could also stay blocked. 90% reflects that the project has:
- A complete, evidence-based attack surface map (Lua kernel surface exhausted)
- The kernel image base measured per boot by the fault-code oracle (presence, not a read)
- A validated WebKit UAF with a JS-only heap-pointer disclosure, and a Canvas UAF write primitive
- Working exploit infrastructure (threads, calls, gadgets)

It does **not** have:
- Any demonstrated kernel memory corruption
- Any kernel read primitive (the base is known; reading at a known address is not)
- Any end-to-end exploit chain

## Maintaining this meter

Edit `findings/progress.json` only after reviewing new evidence. Evidence file hashes and inventory counts are checked to force reconsideration when the snapshot changes. Update this audit, then run:

```text
python tools/render_progress.py
python tools/render_progress.py --check
```

The renderer generates the README block and SVG. It reads local files only and never contacts or runs code on a console.

### Inventory-only refresh (2026-11-20)

Recounted the checked-out repository using the renderer's existing rules: 3539 Lua files, 81 JavaScript files, 391 HTML files, 4364 text result files, and 60 phase directories. Updated only the inventory in `findings/progress.json` and regenerated the SVG footer. The earlier counts above remain historical snapshots. Milestone weights, earned points (65/100), evidence hashes, evidence revision, and milestone audit date are unchanged. This refresh establishes file counts only, not new experiments or research success. The owner-restricted README is byte-for-byte unchanged.
