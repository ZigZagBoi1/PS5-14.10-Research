# FULL CHAIN 03: Pre-sandbox Worker-stack hijack -> IPMI H5 (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE, not a working jailbreak.** This document assembles one specific end-to-end chain from the repo's primitives. Stages 1 - 6 are demonstrated userland/browser work (mostly measured on 14.10; the 14.00 end-to-end code-exec run is externally reported). Every kernel stage of this chain - the concurrency vehicle executing a kernel syscall, the IPMI H5 memory corruption, the KASLR defeat on retail 14.00, the kernel read/write delivery, and the jailbreak patch - is **static analysis of a decompiled 14.22 firmware dump and has never been run on a console.** No kernel read, no kernel write, no controlled corruption, and no jailbreak has been demonstrated by this chain or any other in this repo.

Grades, as used throughout the repo (`POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Where a stage mixes grades, the weakest load-bearing part sets the headline.

```
+-------------------------------------------------------------------+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~5%                 |
|                                                                   |
|  Reasoning: the hardest *demonstrated* piece (planting a ROP      |
|  chain on a real second thread and waking it) is bench-proven on  |
|  14.00, but it was never carried through to an actual syscall,    |
|  the IPMI H5 double-free itself is not established by static      |
|  analysis (dominant modeled outcome is a panic). Retail-14.00     |
|  KASLR now has a read-only per-boot slide leak, but turning that  |
|  slide into absolute addresses still needs per-firmware RVAs.     |
|  Several independent, untested gates multiply.                    |
|                                                                   |
|  Odds are CONDITIONAL on syscall 622 (IPMI) being reachable from  |
|  the sandbox - which is UNTESTED. If 622 is filtered pre-dispatch,|
|  the whole kernel half is dead and the odds collapse toward 0.    |
|                                                                   |
|  SINGLE BIGGEST BLOCKER: there is no demonstrated path from the   |
|  H5 corruption to kernel R/W. The second free and timely slot     |
|  reuse are unproven; a hijacked worker that fires disconnect      |
|  perfectly still most likely produces a kernel-assertion panic,   |
|  not a primitive.                                                 |
+-------------------------------------------------------------------+
```

This is a CANDIDATE because no kernel R/W has ever been demonstrated in this repo; even the strongest chain here is well under 50%. Nothing below should be read as "almost working."

## Why this particular chain

Of the concurrency options, this one does **not** depend on a new-thread syscall succeeding from the sandbox. `thr_new`/`fork`/`rfork` are reported to return -1 on the 14.10 sandbox, and the signal-only single-thread variant is dead because `conn_wait` sleeps with flags `0x3000` (no PCATCH, not signal-interruptible) (`findings/kernel/concurrency_options_ranked.md`, `findings/kernel/h5_readiness.md`). The pre-sandbox Worker-stack hijack sidesteps that block: the Workers were created by WebKit **before** the sandbox was applied, so no post-sandbox thread creation is needed. Crucially, the single hardest mechanical step - laying a ROP chain onto a real second thread's stack and waking it - is the one piece the 14.00 bench actually exercised (p1131/p1132/p1219), up to planting the chain and the wake (`findings/kernel/worker_hijack_plan.md`). That is the rationale for ranking it ahead of the other concurrency paths; it is not evidence that the kernel half works.

## The chain, stage by stage

Each row carries the grade of its weakest load-bearing part and whether it was demonstrated on hardware or is analysis only.

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it; engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, read from script | [M] / 14.00 [R] | Demonstrated userland (14.10 measured; 14.00 reported) |
| 2 | Canvas2D UAF in-process R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720) aliases Canvas2D numeric fields; bidirectional WebProcess R/W, no pointer leak (DAZ zeroes it) | [M] | Demonstrated userland (14.10) |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by attacker buffer, forged vtable dispatched, instruction pointer redirected in WebContent | [M] walk / [R] redirect | Demonstrated userland (walk 14.10 measured + 2nd board; redirect reported) |
| 4 | Native exec + ROP syscalls | `thr_create`/`thr_new` real ring-3 threads; child issues real BSD syscalls via `fn_addr`; `fcall_with_rax` | [M] | Demonstrated userland, ring-3 only (14.10 loader context) |
| 5 | KASLR base oracle | SIGSEGV page-fault-code oracle recovers kernel image base/size/slide per boot; presence only, NOT a read | [M] | Demonstrated userland (14.10); presence, not content |
| 6 | WebKit code-exec path on 14.00 | galberik-derived forged-vtable chain; 14.00 vtable base/slot geometry measured, matches 14.10; full end-to-end `VERDICT 88` externally reported | [R] end-to-end / [M]-in-repo + [M] geometry | Demonstrated userland (14.00 end-to-end externally attributed) |
| --- | **=== THE LINE: everything above is demonstrated userland/browser work. Everything below is [I] static analysis of a 14.22 kernel dump, NEVER run on a console. No kernel read, write, corruption, or jailbreak has been shown. ===** | | | |
| 7a | Concurrency: pre-sandbox Worker-stack hijack | Walk pthread list at `libk+0x6C218`, find `stack_size(+0xB0)==0x80000`, lay disconnect ROP onto run-loop return slot at `stack_base+0x7FDD8` via batch `store_rax` writes, wake with `worker.postMessage('go')` | [I] (plant+wake bench-proven on 14.00 [R]; syscall-from-worker NOT completed) | Analysis (vehicle partly bench-proven, never carried to a syscall) |
| 7b | Corruption: IPMI H5 double-free / type confusion | disconnect (`0x520`) frees a `ConnectRequest` in zone `...e228` while connect (`0x400`) holds a stale stack pointer; reclaim, corrupt `+0x68`/`+0x70` | [I] | Analysis only, never run |
| 8 | KASLR on retail 14.00 | AF_ROUTE RTA_AUTHOR over-read fires as a read-only kernel-stack disclosure (MotoSquid `payload.probe25.js` layout), giving a per-boot slide with cross-check sites; converting the slide to absolute addresses still needs per-firmware RVAs the repo lacks | [R] 14.00 / [M] 14.10 (leak); RVA map [I] | Leak demonstrated on-device; RVA map analysis |
| 9 | Kernel R/W delivery | IPv6-RTHDR / pipe-buffer bridge after corruption+leak, or sysctl OID kind-flip (flip `oid_kind` `0x80`->`0x70`, repoint `oid_arg1`, 4-byte sysctl R/W) | [I] | Analysis only, never run |
| 10 | Jailbreak endgame | PID-hash walk to `ucred`, patch uid/ruid/prison/caps/authid, repoint filedesc root to `rootvnode` | [I] | Roadmap only, never run |

## What this chain does NOT prove

This is the load-bearing section. Read it before quoting anything above.

- **Not run on hardware past code-exec.** Stages 1 - 6 are userland/browser primitives; the farthest any reaches is WebProcess code execution. Nothing in stages 7 - 10 was executed on a PS5 or an emulator. There is no committed capture of any kernel-stage step (`POCs/CHAIN.md`, `POCs/07-ipmi-h5-double-free.md`).
- **No kernel read, no kernel write, no controlled corruption.** `findings/PROGRESS_AUDIT.md` scores verified kernel read 0/4, verified kernel write 0/4, and end-to-end 0/4. The H5 free/reuse audit states the dump does not support a claim of stable double-free, arbitrary kernel read, or arbitrary kernel write (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`).
- **The double-free itself is not established.** A second static pass over the same IPMI functions downgraded the plan to a *conditional stale-pointer race candidate*: the second free is not shown by the static path, and timely same-zone slot reuse before the waiter wakes is not guaranteed by the allocator (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`). The earlier IPv6-RTHDR cross-zone reclaim and the list-unlink arbitrary-write ideas were retracted in the same audit.
- **Reachability is untested.** Whether syscall 622 and the four IPMI commands (`2`, `3`, `0x400`, `0x520`) can even be issued from the WebKit/loader sandbox has never been checked on a console; the dispatcher has no auth gate on those four commands, but that says nothing about a pre-dispatch syscall filter (`findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_readiness.md`). This is the gate the odds are conditional on.
- **The worker vehicle was never carried to a syscall.** The 14.00 bench proved walking to a Worker, planting a chain at `stack_base+0x7FDD8`, and waking via `postMessage`. It did **not** complete an actual syscall from the hijacked worker, and did not run the H5 race through it (`findings/kernel/worker_hijack_plan.md`, `findings/kernel/h5_readiness.md`).
- **Workers may not exist to hijack.** The galberik Guide page may contain zero Web Workers. Creating one with `new Worker(...)` is gated on the same post-sandbox thread-creation block as `thr_new`, so if that is blocked, there may be nothing to hijack and no way to make one (`findings/kernel/worker_hijack_plan.md`, `findings/kernel/concurrency_options_ranked.md`).
- **KASLR on retail 14.00 is partly solved: a read-only per-boot slide leaks, but absolute addresses do not.** The AF_ROUTE RTA_AUTHOR over-read fires on both 14.00 and 14.10 as a read-only kernel-stack disclosure, yielding a per-boot slide with cross-check sites (identical low16 across boots, consistent deltas). The firing request is MotoSquid's `payload.probe25.js` layout (`rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, RTA_DST `sa_len=0x58` AF_INET 127.0.0.1, RTA_AUTHOR `sa_len=0xff` AF_INET6); the oversized DST `sa_len=0x58` is the one field that matters, running the copy past the end of the request so the AUTHOR region reflects kernel stack data. On 14.00 the firing is externally reported (sanechkin79, 5 cold boots) [R]; on 14.10 it is measured on this project's bench (4 boots, raw host beacons) [M], and independently re-verified in PR #365 (five 14.00 boots, 37/37 asserts). This supersedes the earlier "no kernel pointer" result: issue #357, accepted on master (commit `8c533757`), overrides the "dead" verdict in `findings/kernel/af_route_leak_status.md` for the MotoSquid layout - that doc's result holds only for the discarded-AUTHOR request it tested, whose oversized AUTHOR sockaddr RTM_GET discards. What the leak does NOT give: it is read-only, not a kernel read or write or any corruption, and it is a slide, not an absolute base - turning the slide into usable absolute addresses still needs per-firmware RVAs that nobody in the repo holds. CVE-2026-3038 (the distinct PF_ROUTE stack *overflow*) may be patched on 14.00, but that is a different bug and does not bear on this read-only over-read. The stage-5 fault-code oracle recovers a base on 14.10 but measures presence, not content.
- **The R/W delivery consumes a primitive it does not have.** The sysctl OID kind-flip is a delivery mechanism, not a corruption bug; its own status list marks the kind-flip and kread/kwrite steps "NOT YET IMPLEMENTED" and the enabling race "BUILT ... but NOT FIRED yet" (`POCs/09-sysctl-oid-krw-delivery.md`, `findings/kernel/sysctl_oid_krw_technique.md`). The IPv6/pipe bridge is likewise not a standalone vulnerability and needs a confirmed leak plus controlled corruption first (`findings/kernel/rw_candidates_1422_2026-12-04.md`).
- **Panic / console-crash is a realistic outcome.** The plan's own estimate is a low per-attempt win rate (on the order of 1 to 5 percent) with the linked-bit assertion panic as the dominant failure mode; double-frees that corrupt UMA metadata panic on the next zone allocation (`findings/kernel/ipmi_h5_exploitation_plan.md`). Attempting the race on a console most likely crashes or reboots it.
- **No jailbreak.** The ucred/rootvnode patch is a roadmap whose first line is a kernel R/W primitive the project does not have; its own banner reads "Nothing here has been run on a console" (`POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/jailbreak_endgame.md`).
- **14.22 offsets, 14.00/14.10 targets.** All kernel addresses and struct offsets are from the 14.22 static image and are asserted, not measured, to carry to 14.00/14.10 (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`).

## The chain, mechanism by mechanism (as analyzed)

### Entry and userland execution (stages 1 - 6, demonstrated)

The WebKit path reaches userland code execution: the FontFace UAF discloses two live WebProcess-heap pointers to script (`POCs/01-fontface-uaf-heap-leak.md`); the Canvas2D UAF gives a WebProcess-side read/write channel (`POCs/02-canvas-uaf-rw-primitive.md`); a forged vtable redirects the instruction pointer inside WebContent (`POCs/03-userland-rip-control.md`); and from the loader context, real ring-3 threads issue real BSD syscalls (`POCs/04-native-exec-rop-syscalls.md`). A per-boot kernel image base is recovered as *presence* by the fault-code oracle (`POCs/05-kaslr-base-oracle.md`). The 14.00 code-exec path is carried with measured vtable geometry and an externally reported end-to-end `VERDICT 88` (`POCs/06-webkit-codeexec-14.00.md`). None of this reads or writes kernel memory. This is where demonstrated work stops.

### Stage 7a - Concurrency via pre-sandbox Worker-stack hijack [I]

All [I] except where a bench grade is noted. The WebKit process starts with roughly 12 threads; Worker threads carry a `0x80000` (512 KB) stack, distinct from the 64 KB internal threads and the 2 MB main thread. The intended procedure (`findings/kernel/worker_hijack_plan.md`, `findings/kernel/h5_readiness.md`):

1. Read `*(libk+0x6C218)` to reach the first pthread, walk the linked list, and select one whose `+0xB0` stack size equals `0x80000`; read its stack base from `+0xA8`. The arbitrary userland *read* needed for this walk already works in the live batch model (the CSS oracle), so the walk is feasible.
2. Lay a disconnect ROP chain onto the worker stack at `stack_base+0x7FDD8` (the run-loop return slot). The write is done with the ROP write-what-where that `rop.js` already emits (`pop rdi <addr>; mov [rdi], rax; ret`), one qword at a time, so no JS arbitrary-write primitive is required.
3. Wake the worker from JS with `worker.postMessage('go')`; it returns through the planted chain and executes IPMI disconnect while the main thread is blocked in connect-wait.

Steps 1 and 2 and the wake are the bench-proven part on 14.00 [R]. What was never done: firing an actual syscall from the hijacked worker, and running the H5 sequence through it. The chain-planting and wake are also not implemented in the live served load chain today (`findings/kernel/h5_readiness.md`).

### Stage 7b - IPMI H5 corruption [I]

The connect handler (cmd `0x400`) for an unanswered server allocates a `ConnectRequest` from UMA zone `0xffffffff8277e228` (14.22 unslid), links it on the global request list, and sleeps in `conn_wait` (flags `0x3000`), keeping the request pointer on its stack. The disconnect handler (cmd `0x520`) locates the request, unlinks it under locks, releases the locks, then frees the channel object (`+0x70`, zone `...e230`) and the request; there is an unlocked interval before the free. On waking, the connecting thread passes its now-stale pointer to the finish routine, which asserts on a "linked" flag (`findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/h5_readiness.md`). Three outcomes are modeled: still-linked (no corruption), freed-but-not-reused (assertion panic), or slot-reused-by-a-new-same-zone-request (the candidate type confusion). Only the third is useful, and whether the finish routine accepts it and later frees it is **not proven** to yield a double-free or R/W. H5 is ranked first among the catalogued bugs by apparent exploitability, but the same ranking labels its reliability only "Medium" (`findings/kernel/aio_deep_analysis.md`).

### Stage 8 - KASLR on retail 14.00 [R]/[M], read-only slide available; RVA map missing

The chain needs a per-boot slide (and ultimately absolute addresses) to use any 14.22 zone/global address. The AF_ROUTE RTA_AUTHOR over-read fires on both 14.00 and 14.10 as a read-only kernel-stack disclosure, using MotoSquid's `payload.probe25.js` layout (`rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, RTA_DST `sa_len=0x58` AF_INET 127.0.0.1, RTA_AUTHOR `sa_len=0xff` AF_INET6). The reply is ~456 bytes with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and carries kernel pointers at roughly four sites; the oversized DST `sa_len=0x58` is the field that makes the copy overrun so the AUTHOR region reflects kernel stack data. Without it the AUTHOR sockaddr is discarded - that is the old non-firing request recorded in `findings/kernel/af_route_leak_status.md` (2026-12-01), whose "no kernel pointer" result remains true only for that discarded-AUTHOR request. Issue #357, accepted on master (commit `8c533757`) and re-verified in PR #365 (five 14.00 boots, 37/37 asserts), supersedes that doc's "dead" verdict for the MotoSquid layout. Grades: the 14.00 firing is externally reported (sanechkin79, 5 cold boots) [R]; the 14.10 firing is measured on this project's bench (4 boots, raw host beacons) [M]. The disclosure yields a per-boot slide with cross-check sites (identical low16 across boots, consistent deltas), but it is read-only - not a kernel read, not a write, not corruption - and it is a slide, not an absolute base. What is still missing on retail 14.00 is the per-firmware RVA mapping that would turn the slide into usable absolute addresses against the 14.22 offset table; nobody in the repo holds those RVAs. (CVE-2026-3038, the separate PF_ROUTE stack *overflow*, may be patched on 14.00; it is a different vulnerability and does not apply to this read-only over-read.) The documented H5 self-bootstrap fallback - reading kernel heap pointers out of the H5-confused `ConnectRequest` (`+0x68` connection block, `+0x70` channel) - remains circular for this chain and is unneeded given the slide leak, since landing the corruption on the right field already presupposes the zone address (`findings/kernel/kaslr_defeat_strategy.md`).

### Stage 9 - Kernel R/W delivery [I], depends on 7b and 8

Given a corruption primitive and a base, the sysctl OID kind-flip aims a controlled write/decrement at a read-only OID's `oid_kind` high byte (`0x80`->`0x70`), repoints `oid_arg1` at a chosen kernel address, and then reads/writes 4 bytes at a time through ordinary sysctl calls (`POCs/09-sysctl-oid-krw-delivery.md`, `findings/kernel/sysctl_oid_krw_technique.md`). The IPv6-RTHDR / pipe-buffer bridge is the alternate construction, valid only after a confirmed leak plus corruption (`findings/kernel/rw_candidates_1422_2026-12-04.md`). Neither has been demonstrated; both are inert without stages 7b and 8.

### Stage 10 - Jailbreak endgame [I], roadmap

With kernel R/W and a resolved slide, walk `pidhashtbl` to find our proc (`proc+0xBC == pid`, chain via `proc+0xC0`), read `ucred` at `proc+0x40`, then write `cr_uid`/`cr_ruid` = 0, `cr_prison` = `&prison0`, the Sony capability words and auth id, and repoint `filedesc` (`proc+0x48`) `fd_cdir`/`fd_rdir` at `rootvnode` (`POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/verified_offsets_14.22.md`, `findings/kernel/jailbreak_endgame.md`). Open caveats in the source: the thread credential copy (`td_ucred`) may also need patching, and Sony's MAC policy module may need neutralizing. Even a hypothetical success is tethered only; Secure Boot re-verifies the kernel each boot.

## Compounded odds (why ~5%, conditional)

This chain reaches a jailbreak only if, in sequence: (a) syscall 622 is reachable from the sandbox - untested; (b) a hijackable Worker exists or can be created - untested and gated on the same block as `thr_new`; (c) a syscall actually fires from the hijacked worker - never completed on the bench; (d) the H5 race produces timely same-zone reuse rather than a panic - not established by static analysis; (e) the confusion is bridged to kernel R/W - undesigned; (f) the per-boot slide is turned into usable absolute addresses on retail 14.00 - a read-only slide leak now works (AF_ROUTE RTA_AUTHOR, [R] 14.00 / [M] 14.10), but the per-firmware RVA mapping that converts it to absolute addresses is still missing; and (g) the ucred/rootvnode patch lands with 14.22-derived offsets on a 14.00/14.10 target - inferred. Several of these are independent and untested, and at least one (d) has no demonstrated solution at all. A rough honest product of these lands well under one in ten. ~5% is this document's estimate, and it is conditional on gate (a): if syscall 622 is filtered pre-dispatch, the kernel half is dead and the odds collapse toward 0.

## Evidence (committed files, each graded)

- `POCs/CHAIN.md` - the full intended chain and the honest boundary line. [M-in-repo]
- `POCs/README.md`, `POCs/METHODOLOGY.md` - the POC index and grading method. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` ... `POCs/06-webkit-codeexec-14.00.md` - stages 1 - 6, demonstrated userland/browser. [M] / [R]
- `POCs/07-ipmi-h5-double-free.md` - stage 7b corruption candidate, static analysis only. [I]
- `POCs/09-sysctl-oid-krw-delivery.md`, `POCs/10-jailbreak-endgame-ucred.md` - stages 9 and 10 plans, never run. [I]
- `findings/kernel/worker_hijack_plan.md` - the Worker-stack hijack methodology; plant+wake bench-proven on 14.00, syscall-from-worker not completed. [I] / bench [R]
- `findings/kernel/concurrency_options_ranked.md`, `findings/kernel/h5_readiness.md` - the concurrency block (`thr_new` -1 on 14.10, `conn_wait` non-interruptible), and the architectural gaps for H5. [I]
- `findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the H5 plan and its corrective audit (conditional stale-pointer race, second free unproven, dominant outcome panic). [I]
- `findings/kernel/aio_deep_analysis.md` - the ranked bug table placing H5 first with "Medium" reliability. [I]
- `findings/kernel/af_route_leak_status.md`, `findings/kernel/kaslr_defeat_strategy.md` - the 2026-12-01 "no kptr" result for the discarded-AUTHOR RTM_GET request (valid only for that request); superseded for the firing MotoSquid layout by issue #357 (accepted on master, commit `8c533757`) and PR #365, which establish the AF_ROUTE RTA_AUTHOR over-read as a read-only per-boot slide leak ([R] 14.00 / [M] 14.10). KASLR self-bootstrap from the H5 confusion stays circular and is unneeded given the slide. [R]/[M] leak; [I] RVA map
- `findings/kernel/sysctl_oid_krw_technique.md`, `findings/kernel/rw_candidates_1422_2026-12-04.md` - R/W delivery mechanisms, both dependent on an unmet corruption primitive. [I]
- `findings/kernel/verified_offsets_14.22.md`, `findings/kernel/jailbreak_endgame.md` - 14.22 offset tables and the ucred/rootvnode roadmap, nothing run. [I]
- `findings/kernel/insane_ideas_BANK_2026-12-07.md` - the idea bank that includes the libkernel thread-list kernel-pointer scan feeding this chain's leak attempts. [I]
- `findings/PROGRESS_AUDIT.md` - the rubric: verified kernel read/write 0, no end-to-end run, "what is missing is a kernel read, not the base." [M-in-repo]

## Scope and limits

The honest bottom line: there is no full jailbreak-chain POC. Stages 1 - 6 are demonstrated userland/browser primitives (mostly 14.10; the 14.00 end-to-end code-exec is externally reported). Stages 7 - 10 are static-analysis plans that have never run on a console. This chain's specific selling point - the Worker-stack hijack - solves only the concurrency vehicle, and even that was never carried through to a syscall on the bench. The corruption-to-R/W bridge and the jailbreak patch remain open; retail-14.00 KASLR now has a read-only per-boot slide leak (AF_ROUTE RTA_AUTHOR, [R] 14.00 / [M] 14.10), with only the per-firmware RVA mapping to absolute addresses still missing; and the most probable outcome of actually attempting the kernel half is a console panic. All kernel offsets are 14.22 values asserted, not measured, to transfer to the live target. No new offsets, shellcode, or runnable exploit code are introduced here beyond what the cited committed documents already publish. Treat this as a research lead to validate, not a working or near-working exploit.