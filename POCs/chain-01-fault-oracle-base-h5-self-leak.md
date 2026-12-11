# FULL CHAIN 01: Fault-oracle base + H5 self-leak (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE chain, NOT a working jailbreak. Stages 1 to 6 are demonstrated userland/browser primitives (measured mostly on retail 14.10; the 14.00 end-to-end code-execution run is externally reported, not locally measured). EVERY kernel stage - the IPMI H5 corruption, the KASLR composition on retail 14.00, the kernel read/write delivery, and the jailbreak patch - is static analysis of a decompiled 14.22 kernel image and has NEVER been run on a console. No kernel read, no kernel write, no controlled corruption, and no privilege escalation has been shown on any firmware.**

This document composes one specific candidate chain out of the repo's committed primitives and analysis. It is an honest map of where demonstrated work stops and paper design begins, not a claim that the chain works. It introduces no new offsets, no shellcode, and no runnable exploit; it summarizes mechanisms already published in the cited committed docs.

Grades, as used throughout the repo (`POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

---

```
+===================================================================+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:   ~6%               |
|                                                                   |
|  Reasoning: the one genuine improvement here is that the          |
|  fault-code oracle (POC 05) can supply the kernel TEXT base,      |
|  which the H5 heap-only self-leak cannot produce - that breaks    |
|  the chicken-and-egg where H5 cannot locate its own UMA zone.     |
|  But every kernel stage is static-only, no kernel R/W has ever    |
|  been demonstrated on any firmware, and the gating steps are      |
|  stacked and independent.                                         |
|                                                                   |
|  This 6% is CONDITIONAL on an untested gate: syscall-622 (IPMI)   |
|  reachability from the WebKit/loader sandbox. If cmd 622 is       |
|  filtered before dispatch, the odds collapse toward 0%.           |
|                                                                   |
|  SINGLE BIGGEST BLOCKER: the H5 corruption primitive itself is    |
|  not proven. The static path does NOT establish the second free;  |
|  the dominant modeled outcome of the stale pointer is a           |
|  linked-bit-assertion kernel PANIC, and the type-confusion ->     |
|  R/W bridge is undesigned.                                        |
+===================================================================+
```

Why not higher: this chain needs, in sequence, all of (a) 622 reachable from the sandbox [untested], (b) real concurrency on retail 14.00 [reported working on bench, not on this chain], (c) a won double-free rather than a panic [not established, panic is the dominant outcome], (d) a type-confusion-to-R/W bridge [undesigned], (e) the fault oracle valid on retail 14.00 rather than only 14.10 [unconfirmed], and (f) 14.22 offsets that transfer to 14.00 [asserted, not measured]. These are independent gates; their product is small even when each is read generously. The ideation estimate for this composition was 9%; after reading the sources, the unproven second free plus the panic-dominant failure mode and the stacked untested gates put the honest figure lower, at about 6%.

## The chain, stage by stage

Each row lists its mechanism, its grade, and whether it is demonstrated on hardware or static analysis. "Demonstrated" never means kernel compromise.

| # | Stage | Mechanism | Grade | Demonstrated vs analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims the chunk; engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, read from script | [M] / 14.00 [R] | Demonstrated userland (no kernel, no self-address) |
| 2 | Canvas2D UAF in-process R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720); bidirectional alias over Canvas2D numeric fields; DAZ zeroes floats so no pointer leak | [M] | Demonstrated userland (WebProcess only) |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by attacker buffer; forged-vtable dispatch redirects the instruction pointer inside WebContent | [M] walk / [R] redirect | Demonstrated userland |
| 4 | Native exec + ROP syscalls | `thr_create(430)`/`thr_new(455)` start real ring-3 threads; a child issues BSD syscalls through the loader trampoline; `fcall_with_rax` | [M] (14.10 loader) | Demonstrated userland (ring 3 only, no priv raise) |
| 5 | KASLR base oracle | SIGSEGV handler reads the x86 page-fault error code to classify kernel addresses as mapped/not-mapped; recovers kernel image base, size, per-boot slide | [M] (14.10) | Demonstrated userland - PRESENCE, NOT a read |
| 6 | WebKit code-exec path on 14.00 | galberik-derived forged-vtable chain; 14.00 offset/calibration files; measured 14.00 vtable base/slot geometry matching 14.10; end-to-end `VERDICT 88` run | [R] end-to-end / [M]-in-repo + [M] geometry | Demonstrated userland (14.00 run externally reported) |

```
=====================================================================
   THE LINE
   Everything ABOVE is demonstrated userland / browser work
   (mostly 14.10; the 14.00 end-to-end code-exec run is externally
   reported). Everything BELOW is [ANALYSIS] only: static
   decompilation of a 14.22 firmware kernel dump, NEVER run on a
   console. No kernel read, no kernel write, no corruption, no
   jailbreak has been shown.
=====================================================================
```

| # | Stage | Mechanism | Grade | Demonstrated vs analysis |
|---|---|---|---|---|
| 7 | Corruption: IPMI H5 double-free | disconnect (cmd `0x520`) frees a `ConnectRequest` while the connecting thread (cmd `0x400`) holds a stale pointer; a third thread re-connects to reuse the freed UMA-zone slot; type confusion within the zone | [I] | ANALYSIS ONLY - never run; second free NOT established |
| 8 | Concurrency for the race | `thr_new(455)` real threads (reported working on 14.00 bench, returns -1 on 14.10 sandbox); fallback = pre-sandbox Worker-stack hijack (RA at `stack+0x7FDD8`, wake via `postMessage`) | [I] / bench [R] | ANALYSIS - syscall-from-hijacked-worker never completed |
| 9 | KASLR composition on retail 14.00 | fault-code oracle (stage 5) supplies the kernel TEXT base, giving absolute zone/global addresses; H5's overlapped `ConnectRequest` `+0x68`/`+0x70` then supplies a live kernel-HEAP pointer | [I] (oracle is [M] on 14.10 only) | ANALYSIS - oracle unconfirmed on retail 14.00 |
| 10 | R/W delivery: IPv6 RTHDR / pipe-buffer bridge | after corruption + leak, corrupt `pipe_buffer.buffer` (`+0x10`) to redirect a victim pipe, then `kread`/`kwrite` | [I] | ANALYSIS - not an independent vuln; needs stage 7 first |
| 11 | Jailbreak: ucred / rootvnode patch | `pidhashtbl` walk to self proc, read `ucred`, zero uid/ruid, point `cr_prison` at `prison0`, set Sony caps/authId, repoint filedesc root to `rootvnode` | [I] | ANALYSIS - roadmap, nothing run |

## How the pieces are meant to compose (the ideation rationale)

The one thing this chain adds over a pure H5 self-leak is a solution to a circular dependency. H5's overlapped `ConnectRequest` can, if the confusion ever lands, expose kernel-heap pointers at `+0x68` (connection-state pointer) and `+0x70` (channel pointer) - but to corrupt the *right* field you must already know the absolute address of the `ConnectRequest` UMA zone (published unslid at `0xffffffff8277e228`, with the adjacent channel zone at `...e230`; `h5_readiness.md`). Those are text-relative image addresses, so you need the kernel text base to place them. The pure self-leak gives a heap pointer but not the text base, so it cannot locate its own zone - chicken and egg.

The fault-code oracle (POC 05) measures the kernel image base and per-boot slide directly, independent of any kernel bug. Supplying that base turns the published zone RVAs into live addresses, so H5 then only has to supply a live heap pointer, which its own confusion is argued to do (`kaslr_defeat_strategy.md`, Phase B). The intended flow:

1. Enter via the WebKit path (stages 1 to 3, or the 14.00 code-exec path of stage 6) and obtain userland execution.
2. Run the fault-code oracle to recover the kernel text base and per-boot slide (stage 5). *This is a 14.10 result; it is unconfirmed on retail 14.00.*
3. Confirm syscall 622 and its commands `2`/`3`/`0x400`/`0x520` are reachable from the sandbox. **Untested - potential hard stop.**
4. Stand up real concurrency: `thr_new` worker threads, or the pre-sandbox Worker-stack hijack (`worker_hijack_plan.md`, `concurrency_options_ranked.md`).
5. Run the H5 disconnect-vs-connect race to try for a double-free / type confusion in zone `...e228` (stage 7).
6. Read the overlapped `ConnectRequest` `+0x68`/`+0x70` to obtain a live kernel-heap pointer; combine with the oracle's text base to fix all target addresses (stage 9).
7. Build a 4-byte R/W via the IPv6 RTHDR / pipe-buffer bridge (stage 10).
8. Apply the ucred/rootvnode patch (stage 11).

Steps 3 through 8 are paper design, graded [I] throughout. The transition from step 2 to step 3 is the dividing line in the table above.

### Pseudocode (summarized from the cited roadmap, understanding only)

This is reproduced in summary from `POCs/10-jailbreak-endgame-ucred.md` and `findings/kernel/verified_offsets_14.22.md`. It assumes working `kread`/`kwrite` helpers and a resolved slide, neither of which the project has:

```
precondition: kernel read/write primitive   <-- NOT ACHIEVED
precondition: KASLR slide resolved           <-- oracle is 14.10 only / unconfirmed on 14.00

1. locate self via pidhashtbl + (pid & mask) bucket, follow hash chain, match p_pid
2. ucred = kread64(proc + 0x40); zero cr_uid/cr_ruid; point cr_prison at prison0;
   set Sony cap words and authid
3. fd = kread64(proc + 0x48); point fd_cdir/fd_rdir at rootvnode
4. verify getuid() == 0; attempt to open "/"
```

## Honest reading of each kernel stage

- **Stage 7 (H5) is a conditional stale-pointer race candidate, not a primitive.** A corrective in-repo audit walked the same decompiled handlers and found the second free is *not* established by the static path, that a timely same-zone reuse before the waiter wakes is *not* guaranteed by UMA behavior, that the earlier cross-zone IPv6 reclaim idea is unsupported, and that the list unlink is not an automatic arbitrary write (it checks both neighbor links and can panic). The three modeled outcomes are: old request still linked (no corruption), freed-but-not-reused (stale pointer -> linked-bit/list assertion -> **panic**), and slot reused (candidate type confusion, *not proven* to yield a double-free or R/W). The dominant failure mode is the panic (`h5_free_reuse_audit_1422_2026-12-04.md`, `ipmi_h5_exploitation_plan.md`, `h5_readiness.md`).
- **Stage 8 (concurrency) is unbuilt.** The race needs two to three real threads in one process. `conn_wait` sleeps with flags `0x3000` (no PCATCH), so a signal cannot interrupt it - the single-thread signal variant is dead. `thr_new` is reported working on the 14.00 bench but returns -1 on the 14.10 sandbox and is untested on this retail 14.00 chain. The Worker-stack hijack methodology (stack size `0x80000`, thread list at `libk+0x6C218`, run-loop RA at `stack+0x7FDD8`, wake via `postMessage`) is bench-proven, but actually issuing a syscall from a hijacked worker was never completed (`concurrency_options_ranked.md`, `worker_hijack_plan.md`, `h5_readiness.md`).
- **Stage 9 (KASLR composition) leans on a 14.10-only, presence-only oracle.** POC 05 is explicit that it measures mapped-vs-not-mapped, not content, that a read chain left the sentinel intact for every kernel address, and that it is a 14.10 result. Its applicability to retail 14.00 is unconfirmed. The previously documented AF_ROUTE stack leak does *not* fire on 14.00 (the route reply is rebuilt from the matched route and carries no kernel pointer; the request-echo over-read is assessed sanitized), which is why this chain substitutes the oracle for the base (`POCs/05-kaslr-base-oracle.md`, `af_route_leak_status.md`).
- **Stage 10 (R/W delivery) is not an independent vulnerability.** The IPv6 RTHDR / pipe-buffer bridge can expose or redirect kernel pointers only *after* a corruption primitive creates aliasing, and the pipe construction needs known pipe addresses plus a controlled write to the buffer pointer. Read and write are separate proof obligations and neither has been shown (`rw_candidates_1422_2026-12-04.md`, `verified_offsets_14.22.md`). Note also an internal inconsistency to be honest about: the sysctl OID kind-flip documented in `sysctl_oid_krw_technique.md` is driven by AIO `submit_cmd` waiter nodes (Relapse-style), *not* by H5, so the delivery doc and this chain's corruption source differ; this chain uses the pipe-buffer bridge instead.
- **Stage 11 (jailbreak) is a roadmap whose first line is a capability the project does not have.** Every offset is from the 14.22 image; the live targets are 14.00/14.10 and their global addresses differ; the layout match across builds is an assumption. A wrong offset or stale slide on a live write is a likely kernel panic. Even a hypothetical success is tethered only, because PS5 Secure Boot re-verifies the kernel each boot (`POCs/10-jailbreak-endgame-ucred.md`).

## What this chain does NOT prove

- **Not run on hardware past code-exec.** No part of stages 7 to 11 has been executed on a PS5 or an emulator. There is no committed capture for any kernel stage. The demonstrated work stops at userland code execution (stage 6, and that 14.00 run is externally reported).
- **No kernel read.** No kernel byte has been read at a known kernel address by this chain on any firmware. The fault oracle measures base/slide by presence, not content.
- **No kernel write.** No kernel byte has been written.
- **No controlled kernel corruption.** The H5 double-free is *not proven*; the static path does not establish the second free, and same-zone reuse is not guaranteed.
- **Reachability is untested.** Whether syscall 622 and commands `2`/`3`/`0x400`/`0x520` reach the IPMI dispatcher from the WebKit/loader sandbox has never been checked on a console. It may be filtered pre-dispatch. This is a potential showstopper.
- **Panic / console crash is the realistic outcome.** The modeled dominant result of attempting the H5 race is a linked-bit-assertion kernel panic (a crash or reboot), not a clean retry. A mis-aimed write in stages 10 or 11 is likewise a likely panic.
- **No jailbreak achieved.** uid=0, jail escape, and filesystem access are described, not reached. No privilege has been escalated.
- **Reliability is unknown.** No win-rate, no success/failure denominator, and no recovery record exist for any kernel stage. The plan's own per-attempt win-rate guess is on the order of 1 to 5 percent, and it is a guess, not a measurement.
- **14.22 offsets, asserted to 14.00.** All kernel addresses and struct offsets are from the 14.22 static image and are asserted, not measured, to carry to 14.00/14.10.

The repo's own weighted rubric scores demonstrated kernel read/write with every on-device verification check at 0, and states the missing piece is a kernel read at a known address, not the base (`findings/PROGRESS_AUDIT.md`). Nothing in this document contradicts that. Treat this chain as a research lead to be validated, not as a working or near-working exploit.

## Component POCs and committed analysis cited

Userland/browser stages (demonstrated, graded in-repo):

- `POCs/01-fontface-uaf-heap-leak.md` - stage 1, FontFace UAF heap-pointer disclosure. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2, Canvas2D in-process R/W channel. [M]
- `POCs/03-userland-rip-control.md` - stage 3, userland RIP control (walk [M], redirect [R]).
- `POCs/04-native-exec-rop-syscalls.md` - stage 4, native exec + ROP syscalls, ring-3 only. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, per-boot KASLR base oracle (presence, not a read). [M] 14.10
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, 14.00 code-exec path; end-to-end externally attributed. [R] / [M]-in-repo
- `POCs/METHODOLOGY.md` - how results are produced and graded.
- `POCs/README.md`, `POCs/CHAIN.md` - the POC index and the committed full-chain status statement.

Kernel stages (static analysis only, [I]):

- `POCs/07-ipmi-h5-double-free.md` - stage 7, IPMI H5 double-free POC (static analysis, 14.22 dump).
- `POCs/09-sysctl-oid-krw-delivery.md` - a kernel R/W delivery mechanism (needs a corruption primitive it does not have).
- `POCs/10-jailbreak-endgame-ucred.md` - stage 11, ucred/rootvnode patch roadmap, nothing run.
- `findings/kernel/ipmi_h5_exploitation_plan.md` - the H5 bug sequence, zone/offsets, win-rate guess, panic failure mode, and the untested 622-reachability question.
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit; three-outcome table; "conditional stale-pointer race candidate", second free and R/W bridge not proven.
- `findings/kernel/h5_readiness.md` - verified 14.22 zone/global addresses, the concurrency and load-chain gaps.
- `findings/kernel/concurrency_options_ranked.md` - the ranked concurrency options for the race.
- `findings/kernel/worker_hijack_plan.md` - the pre-sandbox Worker-stack hijack methodology and what it did not complete.
- `findings/kernel/kaslr_defeat_strategy.md` - the KASLR situation and the "integrated into the exploit" composition idea.
- `findings/kernel/af_route_leak_status.md` - the on-device finding that the AF_ROUTE recipe does not fire on 14.00 (no kptr in the reply).
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - the IPv6/pipe bridge as a post-corruption construction, not an independent vuln.
- `findings/kernel/sysctl_oid_krw_technique.md` - the sysctl OID kind-flip (AIO-driven in the doc, noted as differing from this chain's source).
- `findings/kernel/verified_offsets_14.22.md` - the 14.22 proc/ucred/filedesc offsets and jailbreak write plan.
- `findings/PROGRESS_AUDIT.md` - the weighted rubric; kernel R/W verification checks all at 0.

## Scope and limits

- The honest bottom line: there is no working jailbreak here. Stages 1 to 6 are demonstrated userland/browser primitives (mostly 14.10; the 14.00 end-to-end run is externally reported). Stages 7 to 11 are static-analysis plans that have never run on a console.
- No POC files exist for a demonstrated stage 8, 9, 10, or 11; the stage numbering is a map of the intended chain, not a count of demonstrated exploits. Only `POCs/01` through `POCs/10` and `CHAIN.md` are committed, and `07`/`09`/`10` are themselves graded [I] analysis.
- The missing piece is a kernel read at a known kernel address, and on retail 14.00 even the base is unconfirmed by the fault oracle (a 14.10 result).
- Reachability, reliability, and recovery are all unmeasured for the kernel stages. Panic is the realistic outcome of attempting them.
- No runnable exploit, new offsets, or shellcode are introduced here beyond what the cited committed documents already publish.