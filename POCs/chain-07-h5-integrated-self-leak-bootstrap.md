# FULL CHAIN 07: H5 integrated self-leak (bootstrap) (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE. Stages 1 through 6 are demonstrated userland/browser work (measured mostly on 14.10; the 14.00 end-to-end code-execution run is externally reported). Every kernel stage of this chain - the IPMI H5 corruption, the integrated KASLR self-leak, the kernel read/write delivery, and the jailbreak patch - is static analysis of a decompiled 14.22 firmware dump and has NEVER been run on a console. No kernel read, no kernel write, no controlled kernel corruption, and no jailbreak has been shown anywhere in this chain.**

This document describes one specific candidate assembly of the project's primitives: the IPMI "H5" double-free as the corruption bug, with KASLR bootstrapped from the bug itself (no separate pre-bug leak) rather than from the AF_ROUTE slide leak. The AF_ROUTE RTA_AUTHOR over-read is in fact a working read-only per-boot slide leak ([R] on 14.00 / [M] on 14.10, MotoSquid layout), not a patched or dead path; this variant simply explores deriving the slide from the H5 bug itself instead of using it. It is a map of a plan, not a report of a result. The userland half is real and cited to committed POCs; the kernel half is a paper design with a circular dependency at its center.

## Grades (as used throughout this repo; see `POCs/METHODOLOGY.md`)

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Where a stage mixes grades, the weakest load-bearing part sets the headline. Every stage from 7 onward is [I].

## Odds this chain reaches a working jailbreak

```
=====================================================================
  ODDS: ~3%  (honest estimate; conditional - see below)

  REASONING: Stages 1-6 are real, but no kernel read, write, or
  corruption has ever been demonstrated on any firmware. This chain
  stacks several independently-unproven steps on top of each other:
  an H5 double-free that static analysis does NOT establish, a KASLR
  self-leak whose heap-pointer-to-text-pointer walk is entirely
  unproven, and a read/write bridge whose original reclaim idea was
  already retracted. Each step's most likely failure mode is a kernel
  panic, not a clean retry.

  CONDITIONAL ON: syscall 622 (IPMI) being reachable from the WebKit
  sandbox. That gate is UNTESTED. If 622 is filtered pre-dispatch the
  chain is dead at stage 7 and the odds are ~0%.

  SINGLE BIGGEST BLOCKER: the unproven H5 corruption primitive. The
  second free is not established by the static path, timely same-zone
  reuse before the waiter wakes is not guaranteed, and the race's
  dominant failure mode is a kernel panic - so no controlled kernel
  corruption is shown to occur at all. KASLR is NOT the gate it once
  looked: a read-only AF_ROUTE RTA_AUTHOR per-boot slide leak now fires
  ([R] on 14.00 / [M] on 14.10, MotoSquid layout), so the chain is not
  blocked on obtaining a slide. What a slide still lacks is the
  per-firmware RVA mapping to become usable absolute addresses, and this
  variant's own bug-integrated heap-to-text walk remains an unproven
  sketch; but neither is the dominant blocker - the corruption is.
=====================================================================
```

The ~3% is deliberately below the project's own rough ideation figure for this idea, because this variant pays for a bug-integrated KASLR step with an extra unproven move (the heap-to-text walk) even though a standalone read-only slide leak is in fact available (the AF_ROUTE RTA_AUTHOR leak, [R] on 14.00 / [M] on 14.10), and because its read/write bridge leans on a cross-zone reclaim that the H5 audit specifically retracted. The AF_ROUTE slide removes the KASLR co-blocker but does not touch the dominant one (the unproven corruption), so the number barely moves. Treat it as "a research lead that might work," not "nearly working."

## Stage-by-stage

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it and the engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, readable from script | [M] / 14.00 [R] | **Demonstrated** (userland disclosure, not a kernel read) |
| 2 | Canvas2D UAF in-process R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720): bidirectional alias over Canvas2D numeric fields; DAZ float handling zeroes any pointer, so no leak by itself | [M] | **Demonstrated** (WebProcess-side only) |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by an attacker buffer; forged-vtable dispatch redirects the instruction pointer in WebContent | [M] walk / [R] redirect | **Demonstrated** (walk reproduced on a 2nd board; redirect capture uncommitted) |
| 4 | Native execution + ROP syscalls | `thr_create(430)`/`thr_new(455)` start real ring-3 threads; a child runs BSD syscalls via the loader trampoline; `fcall_with_rax` | [M] (14.10 loader) | **Demonstrated** (ring-3 only; CS masked to RPL3, IOPL forced 0) |
| 5 | KASLR base oracle | SIGSEGV page-fault-code oracle classifies kernel addresses mapped/not-mapped; recovers image base, size, per-boot slide | [M] (14.10) | **Demonstrated** (presence, NOT a read; 14.10 only) |
| 6 | WebKit code-exec on 14.00 | galberik-derived forged-vtable chain; 14.00 offset/calibration files; measured 14.00 vtable geometry matching 14.10 | [R] end-to-end / [M]-in-repo + [M] geometry | **Demonstrated** (full `VERDICT 88` run externally attributed) |
| --- | **== THE LINE ==** | **everything above is demonstrated userland/browser work; everything below is [ANALYSIS] only, never run on a console** | --- | --- |
| 7 | IPMI H5 corruption | disconnect (cmd `0x520`) frees a `ConnectRequest` while a connecting thread (cmd `0x400`) holds a stale pointer; a 3rd thread reclaims the slot -> candidate double-free / type confusion in UMA zone `...e228` | [I] | **Analysis only** - never run; double-free not established |
| 8 | Concurrency for the race | `thr_new(455)` (bench-noted working on 14.00), backup: hijack a pre-existing WebKit Worker stack and wake it via `postMessage` | [I] | **Analysis only** - syscall-from-hijacked-worker never completed |
| 9 | Integrated KASLR self-leak | read kernel-heap pointers embedded in the overlapped `ConnectRequest` (`+0x68` connection-block, `+0x70` ChannelBufCtrl), then walk from a heap address to an object holding a text pointer to derive kbase | [I] | **Analysis only** - heap-to-text walk entirely unproven |
| 10 | Kernel R/W delivery | IPv6 RTHDR / pipe-buffer bridge built AFTER corruption+leak; 4-byte or buffer-redirect kread/kwrite | [I] | **Analysis only** - not a standalone bug; RTHDR cross-zone reclaim was retracted |
| 11 | Jailbreak | walk `pidhashtbl` to self proc, patch `ucred` (uid/ruid/prison/caps/authid) and filedesc root/cdir to `rootvnode` | [I] | **Analysis only** - roadmap; first step is a primitive the project lacks |

## The chain, in prose

### Stages 1 to 6 - the demonstrated userland foundation

The entry is a WebKit `FontFaceSet::load()` use-after-free that discloses two live WebProcess-heap pointers to script (`POCs/01-fontface-uaf-heap-leak.md`, [M] on 14.10, reported cross-firmware on 14.00). A separate Canvas2D reentrancy UAF gives an in-process read/write alias but leaks no pointer of its own (`POCs/02-canvas-uaf-rw-primitive.md`, [M]). The same `CSSFontFace` UAF, reclaimed by an attacker buffer, drives a forged-vtable dispatch that redirects the instruction pointer inside WebContent (`POCs/03-userland-rip-control.md`; the leak-and-walk is [M] and reproduced on a second board, the controlled redirect is [R]). From the loader context, real ring-3 threads and child BSD syscalls are demonstrated (`POCs/04-native-exec-rop-syscalls.md`, [M]), with the explicit caveat that this is a userland syscall primitive only: CS is masked to RPL 3 and IOPL forced to 0, and no kernel race has landed. A page-fault-code oracle recovers the kernel image base and per-boot slide on 14.10 but leaves a read sentinel intact for every kernel address, so it measures presence and not content (`POCs/05-kaslr-base-oracle.md`, [M]). Finally, a 14.00 code-execution path exists in the tree with calibrated 14.00 offsets and measured vtable geometry matching 14.10; its full end-to-end `VERDICT 88` run plus on-console notification is externally attributed, graded [R] (`POCs/06-webkit-codeexec-14.00.md`).

These six stages are genuine, but `POCs/README.md` and `POCs/CHAIN.md` state plainly that they do not compose into controlled kernel memory corruption, and `findings/PROGRESS_AUDIT.md` scores every on-device kernel read/write check at 0.

```
=====================================================================
   THE LINE
   Everything ABOVE is demonstrated userland / browser work
   (mostly 14.10; the 14.00 end-to-end code-exec run is externally
   reported). Everything BELOW is [ANALYSIS] ONLY: static
   decompilation of a 14.22 firmware kernel dump, never run on a
   console. No kernel read, no kernel write, no corruption, no
   jailbreak has been shown.
=====================================================================
```

### Stage 7 - IPMI H5 corruption [I]

The plan reads, from the 14.22 decompilation, that the IPMI connect handler (cmd `0x400`) allocates a `ConnectRequest` from a dedicated UMA zone, links it, drops a client reference, and sleeps in `conn_wait`; a concurrent disconnect (cmd `0x520`) finds that request, wakes the sleeper, unlinks and frees it, and the connecting thread then resumes holding a now-stale stack pointer (`findings/kernel/ipmi_h5_exploitation_plan.md`, `POCs/07-ipmi-h5-double-free.md`). The dispatcher applies no auth-ID check to the four commands this plan uses (create, destroy, connect, disconnect).

The corrective audit is the load-bearing caveat here. `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` walked the same functions and downgraded the result to a "conditional stale-pointer race candidate": the second free is not established by the static path, timely same-zone slot reuse before the waiter wakes is not guaranteed by UMA behavior, the cross-zone reclaim the earlier plan assumed is unsupported, and the list-unlink is not an automatic arbitrary write. Its three-outcome table makes the risk explicit: the most likely outcome of the stale pointer is a linked-bit or list-neighbor assertion, which is a kernel panic (console crash or reboot), not a usable primitive. `findings/kernel/rw_candidates_1422_2026-12-04.md` repeats that H5 still needs "a live concurrent trigger, safe overlap observation, and a concrete read/write bridge," none of which exist. Whether syscall 622 is even reachable from the sandbox is untested and is the plan's own open question #1.

### Stage 8 - concurrency for the race [I]

The race needs two or three real threads in one process, and `conn_wait` sleeps with flags `0x3000` (no PCATCH), so a signal cannot interrupt it; the single-thread signal variant is dead (`findings/kernel/concurrency_options_ranked.md`, `findings/kernel/h5_readiness.md`). The primary plan is `thr_new(455)`, which bench notes record as working on 14.00 even though it returns -1 in the 14.10 sandbox; this has not been exercised in the retail 14.00 chain. The backup is hijacking a pre-existing WebKit Worker thread: `findings/kernel/worker_hijack_plan.md` describes locating a Worker by its `0x80000` stack size via the thread list at `libkernel_web + 0x6C218`, laying a ROP chain at the run-loop return slot, and waking it with `postMessage`. `findings/kernel/h5_readiness.md` is candid that this methodology is bench-proven on 14.00 but that actually issuing a syscall from the hijacked worker was never completed, and that the live load chain does not contain an H5 implementation at all (the large `kernel.js` is dead code, not served).

### Stage 9 - integrated KASLR self-leak [I] (this chain's distinguishing step)

This is what makes this variant "integrated": it bootstraps KASLR from the H5 bug rather than from a standalone pre-bug leak. That design choice is not forced by a dead AF_ROUTE path. The AF_ROUTE RTA_AUTHOR stack over-read does fire on retail 14.00 and on 14.10 as a read-only kernel-stack disclosure that yields a per-boot slide, using MotoSquid's `payload.probe25.js` layout: `rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, an `RTA_DST` with `sa_len=0x58` (AF_INET, 127.0.0.1) and an `RTA_AUTHOR` with `sa_len=0xff` (AF_INET6). The reply is ~456 bytes with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and reflects kernel pointers at ~4 sites; the one field that matters is the oversized `RTA_DST sa_len=0x58`, which makes the copy run past the end of the request so the AUTHOR region reflects kernel stack data. This supersedes the "dead / sanitized" verdict in `findings/kernel/af_route_leak_status.md` (2026-12-01): that doc tested a request whose oversized AUTHOR sockaddr is discarded by RTM_GET and so does not leak, which remains true for that specific request only; the correction was accepted by the maintainer and committed to master (commit 8c533757) as issue #357, and independently re-verified in PR #365 (five 14.00 boots, 37/37 asserts). Grades: the firing is externally reported on 14.00 (five cold boots) = [R], and measured on the project's own bench on 14.10 (four boots, raw host beacons) = [M]. Note the hard limits: this is a slide, not an absolute base, and it is read-only - not a kernel read primitive, not a write, not corruption, not a jailbreak, and (see below) CVE-2026-3038 is the distinct PF_ROUTE stack *overflow*, which may be patched on 14.00 and must not be conflated with this read-only over-read. `findings/kernel/kaslr_defeat_strategy.md` nonetheless pursues the bug-integrated route: once the H5 type confusion produces overlapping `ConnectRequest` objects, read the kernel-heap pointers stored at `+0x68` (connection-block) and `+0x70` (ChannelBufCtrl), then "walk from a heap address to a kernel object that contains a text pointer (vtable, function pointer)" to derive the kernel base.

Two honest problems sit inside this step. First, the walk itself is a sketch: no concrete heap object holding a reachable text pointer is identified, and the candidate heap-to-text ideas in `findings/kernel/insane_ideas_BANK_2026-12-07.md` (kinfo_proc deep scan, stack-canary matching, TLS chain walks) are explicitly speculative and gated or unproven. Second, there is a circularity: `findings/kernel/h5_readiness.md` notes that "corrupting the right field still needs the zone address," i.e. the absolute, slide-adjusted zone address, which is exactly what the KASLR step is trying to produce. The leak and the corruption each want the other to have happened first. The read-only AF_ROUTE slide does not break this particular circle: it discloses a text-segment slide, not the heap-zone address the corruption targeting needs, so it helps with kbase but not with the zone-address dependency.

### Stage 10 - kernel R/W delivery (IPv6 RTHDR / pipe bridge) [I]

With a corruption primitive and a base, the plan builds a reusable read/write out of an IPv6 RTHDR or pipe-buffer overlap (`findings/kernel/rw_candidates_1422_2026-12-04.md`). That document is emphatic that this is "not an independent vulnerability": it "requires an already confirmed pointer leak and controlled corruption," and a pointer leak is not an arbitrary read and an arbitrary read is not an arbitrary write. The H5 audit specifically retracted the cross-zone RTHDR reclaim of the request slot as unsupported, so the bridge would have to be rebuilt on a different footing. The alternative sysctl OID kind-flip delivery (`POCs/09-sysctl-oid-krw-delivery.md`) is also available but, as that POC states, its kind-flip is driven by an AIO waiter-node decrement rather than by H5, it consumes a corruption primitive rather than producing one, and its own status list marks the kind-flip and kread/kwrite steps "NOT YET IMPLEMENTED." Either way this stage is inert until stages 7 to 9 succeed.

### Stage 11 - jailbreak [I]

The endgame is the standard FreeBSD/PS5 credential patch: walk `pidhashtbl` to the self proc, read `ucred`, zero uid and ruid, point `cr_prison` at `prison0`, set the Sony capability words and auth id, then repoint the filedesc current and root directories at `rootvnode` (`POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/verified_offsets_14.22.md`). Every offset is a 14.22 static value asserted to carry to 14.00/14.10; the roadmap's own banner is "Nothing here has been run on a console," it flags thread-credential (`td_ucred`) and Sony MAC-policy caveats as unresolved, and it notes any success would be tethered only because Secure Boot re-verifies the kernel each boot. A wrong offset or stale slide on a live write is a likely panic.

## What this chain does NOT prove

- **Not run on hardware past code-execution.** Every stage from 7 onward was produced by static decompilation of a 14.22 kernel dump and has never executed on a console or an emulator. There is no committed capture for any kernel stage.
- **No kernel read.** No kernel byte has been read at a known kernel address by this chain on any firmware. The stage-5 oracle measures the base (presence), not content.
- **No kernel write and no controlled corruption.** The H5 double-free that the whole chain hangs on is not established by static analysis; the best-supported reading is a conditional stale-pointer race candidate.
- **Reachability is untested.** Whether syscall 622 and its four commands can even be issued from the WebKit/loader sandbox has never been checked. If filtered pre-dispatch, the chain ends at stage 7.
- **This variant's bug-integrated KASLR self-leak is unproven and circular.** No concrete heap object holding a usable text pointer is identified, and the step that needs the base may itself need the base. A separate read-only AF_ROUTE RTA_AUTHOR per-boot slide leak does fire ([R] on 14.00 / [M] on 14.10, MotoSquid layout), so KASLR is not a hard blocker; but it yields a slide only, not absolute addresses, and turning that slide into usable absolute addresses still needs per-firmware RVAs the repo does not hold.
- **Concurrency is unbuilt on the retail chain.** `thr_new` on retail 14.00 and the syscall-from-hijacked-worker step are both uncompleted.
- **Panic / console-crash is a realistic outcome.** The dominant failure mode of the H5 race is a kernel assertion panic; a mis-patch in stage 11 is likewise a likely crash.
- **No jailbreak.** No privilege was raised, no sandbox or jail escaped. Stage 11 is a roadmap whose first prerequisite does not exist.
- **Reliability is unknown.** There is no win-rate, no success/failure denominator, and no recovery record for any kernel stage, because nothing kernel-side has run.

## Cited files (each verified by reading)

Demonstrated userland/browser stages:
- `POCs/01-fontface-uaf-heap-leak.md` - FontFace UAF heap-pointer disclosure. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - Canvas2D in-process R/W channel. [M]
- `POCs/03-userland-rip-control.md` - userland RIP control (walk [M], redirect [R]).
- `POCs/04-native-exec-rop-syscalls.md` - native execution and ROP syscalls, ring-3 only. [M]
- `POCs/05-kaslr-base-oracle.md` - per-boot KASLR base oracle, presence not a read. [M]
- `POCs/06-webkit-codeexec-14.00.md` - 14.00 code-exec path; end-to-end externally attributed. [R] / [M]-in-repo

Kernel-stage analysis (all [I], static only):
- `POCs/07-ipmi-h5-double-free.md` - the H5 corruption POC and its retractions.
- `POCs/09-sysctl-oid-krw-delivery.md` - the alternative OID kind-flip R/W delivery.
- `POCs/10-jailbreak-endgame-ucred.md` - the ucred/rootvnode patch roadmap.
- `findings/kernel/ipmi_h5_exploitation_plan.md` - the primary H5 plan (three-thread sequence, zone/offsets, 1-to-5% win-rate, panic failure mode).
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit downgrading H5 to a conditional stale-pointer race candidate.
- `findings/kernel/h5_readiness.md` - verified zone/offsets and the architectural gaps, including the circular "zone address still needed" note and the dead `kernel.js` load-chain reality.
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - the R/W-bridge audit; RTHDR/pipe is not an independent vulnerability.
- `findings/kernel/concurrency_options_ranked.md` - thread options; signals cannot interrupt `conn_wait`.
- `findings/kernel/worker_hijack_plan.md` - the pre-sandbox Worker-stack hijack methodology and its uncompleted syscall step.
- `findings/kernel/kaslr_defeat_strategy.md` - the integrated-self-leak plan (heap-ptr then heap-to-text walk).
- `findings/kernel/af_route_leak_status.md` - tested a discarded-AUTHOR request that does not leak (true for that request only); superseded for the MotoSquid layout by issue #357 (accepted on master, commit 8c533757; re-verified in PR #365), under which the AF_ROUTE RTA_AUTHOR over-read fires as a read-only per-boot slide leak ([R] on 14.00 / [M] on 14.10).
- `findings/kernel/insane_ideas_BANK_2026-12-07.md` - the speculative heap-to-text / KASLR idea bank.
- `findings/kernel/verified_offsets_14.22.md` - 14.22 proc/thread/ucred offsets used by the jailbreak plan.
- `findings/PROGRESS_AUDIT.md` - the weighted rubric; kernel read/write 0/4 verified, no end-to-end run.
- `POCs/CHAIN.md`, `POCs/README.md`, `POCs/METHODOLOGY.md` - the honest chain map, POC index, and grading method.

## Scope and limits

- **Bottom line:** there is no working jailbreak here. Stages 1 to 6 are demonstrated userland/browser primitives (mostly 14.10; 14.00 end-to-end code-exec is externally reported). Stages 7 to 11 are static-analysis plans that have never run on a console, and this particular assembly adds an unproven heap-to-text KASLR walk and a retracted-reclaim R/W bridge on top of an H5 double-free that static analysis does not establish.
- **Firmware identity** for the on-device stages is as reported by the captured sessions; this is an offline documentation pass, not independent reproduction. Kernel-stage offsets are 14.22 values asserted, not confirmed, to transfer to 14.00/14.10.
- **No new offsets, shellcode, or runnable exploit** are introduced here beyond what the cited committed documents already publish; the pseudocode summaries above are restatements of those docs.
- Treat this as a research lead to validate, step by step, behind a reachability check for syscall 622 - not as a working or near-working exploit.