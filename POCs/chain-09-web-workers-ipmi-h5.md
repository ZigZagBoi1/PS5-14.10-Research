# FULL CHAIN 09: Web Workers -> IPMI H5 (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE chain, NOT a working jailbreak. Stages 1-6 are demonstrated userland/browser primitives (measured mostly on 14.10; the 14.00 end-to-end code-exec run is externally reported, not locally measured). Every kernel stage of this chain - the IPMI H5 memory corruption, the heap-to-text leak, the kernel read/write delivery, the retail-14.00 KASLR defeat, and the ucred/rootvnode jailbreak patch - is static analysis of a decompiled 14.22 firmware dump that has NEVER been run on a console. No kernel read, no kernel write, no controlled corruption, and no privilege raise has been shown on any firmware.**

This document assembles one specific variant of the project's intended chain and grades it honestly. It introduces no new offsets, shellcode, or runnable exploit; it summarizes pseudocode already published in the cited committed docs. Grades follow `POCs/METHODOLOGY.md`:

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Where a stage mixes grades, the weakest load-bearing part sets the headline. This candidate's defining choice is its concurrency mechanism: spawning OS threads at the JavaScript level with `new Worker(...)` plus a `MessageChannel`, instead of the raw `thr_new` syscall or the pre-sandbox worker-stack hijack. That single choice is also its single biggest weakness.

```
+====================================================================+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK: ~3%                   |
|  (conditional - see note)                                          |
|                                                                    |
|  Reasoning: no kernel read/write has ever been demonstrated on any |
|  firmware (PROGRESS_AUDIT: 0/4 kernel read, 0/4 kernel write,      |
|  0/4 end-to-end), and this variant's concurrency primitive is the  |
|  one the project's own model predicts will FAIL. Even the best     |
|  chain here is far under 50%; this one is below the generic H5     |
|  estimate because its thread-creation path is the weakest option.  |
|                                                                    |
|  SINGLE BIGGEST BLOCKER: `new Worker(...)` is post-sandbox thread  |
|  creation and very likely hits the same gate that blocks           |
|  thr_new/pthread_create on the sandboxed browser process. If       |
|  Workers do not spawn, this variant has no concurrency and cannot  |
|  run the race at all - and even if they do spawn, every downstream |
|  H5 unknown (syscall 622 reachability, a real second free, a R/W   |
|  bridge, the KASLR slide->absolute RVA map) remains unproven.      |
|                                                                    |
|  CONDITIONAL: the gating step (does a sandboxed Worker spawn and    |
|  issue independent syscalls?) is UNTESTED. If that one-line        |
|  feature test fails, the odds for THIS variant collapse toward 0   |
|  and the chain must fall back to the worker-stack hijack path.     |
+====================================================================+
```

Why 3% and not the generic H5 figure: the IPMI H5 plan is itself only a "conditional stale-pointer race candidate" after in-repo review (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`), its trigger-syscall reachability from the sandbox is untested (`findings/kernel/ipmi_h5_exploitation_plan.md`), and retail-14.00 KASLR is not fully solved but no longer a hard blocker: a read-only per-boot slide leak is available (the AF_ROUTE `RTA_AUTHOR` over-read, [R] on 14.00 / [M] on 14.10, MotoSquid layout), and what is still missing is the per-firmware RVA mapping that would turn that slide into usable absolute addresses (`findings/kernel/af_route_leak_status.md`, whose "dead" verdict is superseded for the MotoSquid layout by issue #357, accepted on master, commit 8c533757, and holds only for the discarded-AUTHOR request it tested). This variant adds a concurrency mechanism the project predicts fails (`findings/kernel/concurrency_options_ranked.md`: "Web Workers likely FAIL"), so it ranks below a chain that uses the bench-proven worker-stack hijack for the same race. The percentage is an editorial estimate of a paper design, not a measured success rate.

## Stage-by-stage

Each row carries its grade and whether it is demonstrated on hardware or analysis only. "Demonstrated" means on-device at the grade shown; it never means kernel compromise.

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF -> heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it and the engine writes two live WebProcess-heap pointers at +0x58/+0x68, readable from script | [M] (14.00 cross-fw [R]) | Demonstrated (userland address disclosure, not a kernel read) |
| 2 | Canvas2D UAF -> in-process R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720) gives a bidirectional alias over Canvas2D numeric fields; DAZ float handling means it leaks no pointer by itself | [M] | Demonstrated (WebProcess-side only, reads/writes no kernel memory) |
| 3 | Userland RIP control | Reclaim the `CSSFontFace` UAF with an attacker buffer, dispatch a forged vtable, redirect the instruction pointer inside WebContent | [M] walk / [R] redirect | Demonstrated (walk measured; controlled redirect is an uncommitted bench result) |
| 4 | Native exec + ROP syscalls | From the loader context, `thr_create`/`thr_new` start real ring-3 threads; a child issues BSD syscalls via `fn_addr` ROP and `fcall_with_rax` | [M] | Demonstrated (ring-3 syscall primitives only; CS masked to RPL 3, IOPL 0; no privilege raise) |
| 5 | KASLR base oracle | A SIGSEGV handler reads the x86 page-fault error code to classify kernel addresses, recovering kernel image base, size, and per-boot slide | [M] (14.10) | Demonstrated (presence, NOT a read; supervisor bit enforced, sentinel intact) |
| 6 | WebKit code-exec on 14.00 | galberik-derived 14.00 userland code-execution path; 14.00 offset/calibration files and measured vtable geometry matching 14.10 | [R] end-to-end / [M]-in-repo | Demonstrated-in-repo; full 14.00 `VERDICT 88` run externally attributed, absolute 14.00 base unresolved |

```
=====================================================================
   THE LINE
   Everything ABOVE is demonstrated userland / browser work
   (mostly 14.10; 14.00 end-to-end code-exec is externally reported).
   Everything BELOW is [ANALYSIS] only: static decompilation of a
   firmware kernel dump, NEVER run on a console. For THIS variant the
   first below-the-line step (spawning a sandboxed Web Worker) is also
   untested, and the project's own model predicts it fails.
=====================================================================
```

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| C | Concurrency: Web Workers | `new Worker(...)` + `MessageChannel`; connect on the main thread, disconnect/reconnect from Worker threads making independent syscalls | [I] + UNTESTED | Analysis only; Worker spawn in the sandbox is untested and predicted to fail |
| 7 | Kernel corruption: IPMI H5 | disconnect (cmd 0x520) frees a `ConnectRequest` while a connecting thread (cmd 0x400) holds a stale pointer; a reconnect reclaims the slot; aim at a double-free / type confusion and corrupt +0x68/+0x70 | [I] | Analysis only; never run; downgraded in-repo to a conditional stale-pointer race |
| 8 | KASLR / leak: H5-self heap leak | read a kernel heap pointer out of the overlapped `ConnectRequest` (+0x68 connection-block ptr, +0x70 channel ptr), then walk heap -> an object holding a text pointer -> kbase | [I] | Analysis only; the standalone AF_ROUTE `RTA_AUTHOR` leak does fire ([R] 14.00 / [M] 14.10) but is read-only and yields only a per-boot slide, not absolute addresses |
| 9 | Kernel R/W delivery | sysctl OID kind-flip (flip `oid_kind` 0x80->0x70, redirect `oid_arg1`, 4-byte sysctl kread/kwrite), or an IPv6 RTHDR / pipe-buffer bridge, built AFTER corruption | [I] | Analysis only; a delivery mechanism, not a standalone bug; requires a primitive that does not exist |
| 10 | Jailbreak endgame | walk `pidhashtbl` to our proc, read `p_ucred`, patch uid/ruid/cr_prison/sceCaps/sceAuthId, repoint filedesc root/cdir vnodes to `rootvnode` | [I] | Analysis only; a roadmap whose step zero (kernel R/W) is unmet |

## The chain, stage by stage

### Stage 1 - FontFace UAF heap-pointer leak [M] (14.00 cross-firmware [R])
A same-size `ArrayBuffer` reclaims the freed 192-byte `CSSFontFace` and the engine writes two live WebProcess-heap pointers into it at +0x58/+0x68, readable from JavaScript. This is a userland address disclosure, not a kernel read. Cross-firmware confirmation on 14.00 is reported, not locally measured.
POC: `POCs/01-fontface-uaf-heap-leak.md`.

### Stage 2 - Canvas2D UAF in-process R/W channel [M]
A Canvas2D reentrancy UAF (CVE-2026-43720) yields a bidirectional alias over Canvas2D transform/numeric fields: a WebProcess-side read/write channel that touches no kernel memory and, per the POC, does not even leak a heap pointer by itself.
POC: `POCs/02-canvas-uaf-rw-primitive.md`.

### Stage 3 - Userland RIP control via forged vtable [M] walk / [R] redirect
The UAF is reclaimed by an attacker buffer and a forged vtable is dispatched, redirecting the instruction pointer inside WebContent. The leak-and-walk is [M] locally and reproduced on a second board [R]; the controlled redirect itself is a collaborator-bench result with no committed capture, so it is [R]. Landing it on a useful absolute address is still blocked on the text-base mechanism.
POC: `POCs/03-userland-rip-control.md`.

### Stage 4 - Native execution + ROP syscalls [M] (loader context)
From the loader's context, `thr_create(430)`/`thr_new(455)` start real ring-3 threads with attacker RIP/registers, and a child issues real BSD syscalls through the loader trampoline. These are userland ring-3 syscall primitives only: no privilege raise, no kernel race landed. This is the loader entry, distinct from the WebKit entry of stages 1 through 3.
POC: `POCs/04-native-exec-rop-syscalls.md`.

### Stage 5 - KASLR base oracle: presence, NOT a read [M] (14.10)
A SIGSEGV handler reads the page-fault error code to classify kernel addresses as mapped or not, recovering the kernel image base, size, and per-boot slide. A read against those addresses left the sentinel intact for every kernel address: this measures presence, not content, and it is a 14.10 result.
POC: `POCs/05-kaslr-base-oracle.md`.

### Stage 6 - WebKit code-exec path on 14.00 [R] end-to-end / [M]-in-repo
The tree carries a 14.00 userland code-execution path (galberik-derived), 14.00 offset/calibration files flagged calibrated, and a measured 14.00 vtable base/slot geometry matching 14.10. The full end-to-end 14.00 run (`VERDICT 88` plus an on-console notification) is externally attributed, from an external tester running a pinned external commit with no local console contact, so it is [R], in-progress, not [M]. The absolute 14.00 image base and the byte-identity of the 14.00/14.10 WebKit segments remain unresolved.
POC: `POCs/06-webkit-codeexec-14.00.md`.

---

**THE LINE. Everything below is [I] analysis only and has never run on a console.**

---

### Stage C - Concurrency via Web Workers [I] + UNTESTED - the defining choice of this variant
The IPMI H5 race needs at least two threads executing kernel code at once: one parked in connect-wait while another disconnects and a third reconnects to reclaim the freed slot. The signal-based single-thread variant is dead because `conn_wait` sleeps with flags `0x3000` and is not `PCATCH`-interruptible (`findings/kernel/h5_readiness.md`, `findings/kernel/concurrency_options_ranked.md`). This variant proposes the cleanest-looking concurrency: create OS threads from JavaScript with `new Worker(...)`, wire a `MessageChannel`, run connect on the main thread, and run disconnect/reconnect from Workers that each make their own syscalls. The wake is trivial (`postMessage`) and there is no ROP-pivot or longjmp gymnastics.

The problem is structural and the repo states it plainly. The concurrency analysis ranks Web Workers as option 2 but its key-insight section concludes the sandbox is applied after process initialization, so "Existing internal threads CAN be hijacked (created pre-sandbox)", "New thread creation is blocked (thr_new, pthread_create post-sandbox)", and "**Web Workers likely FAIL** (attempt to create threads post-sandbox)" (`findings/kernel/concurrency_options_ranked.md`). The worker-hijack plan repeats the dependency: creating a Worker "works only if thread creation is allowed; same gate as thr_new" (`findings/kernel/worker_hijack_plan.md`, `findings/kernel/h5_readiness.md`). `thr_new` returns -1 on the 14.10 sandbox; it is reported to work on a 14.00 bench but has not been exercised in the retail 14.00 browser chain (`findings/kernel/thread_creation_alternatives.md`). SharedArrayBuffer is absent on this build, but Workers do not require SAB, so the only real question is whether the spawn itself is permitted. That question is untested. A one-line feature test (`typeof Worker`, then an actual `new Worker` spawn and a round-trip `postMessage`) is the cheap gate that must pass before this variant is worth building; the repo lists exactly that test (`findings/kernel/concurrency_options_ranked.md`). If it fails, the correct fallback is the bench-proven pre-sandbox worker-stack hijack (RA at stack_base+0x7FDD8, Workers located via libk+0x6C218 by stack_size==0x80000, woken by `postMessage`), which does not create a new thread and so is not subject to this gate (`findings/kernel/worker_hijack_plan.md`).
Analysis files: `findings/kernel/concurrency_options_ranked.md`, `findings/kernel/worker_hijack_plan.md`, `findings/kernel/h5_readiness.md`, `findings/kernel/thread_creation_alternatives.md` [I].

### Stage 7 - Kernel memory corruption: IPMI H5 double-free [I] - NOT demonstrated
The plan: the IPMI disconnect handler (cmd 0x520) frees a `ConnectRequest` while a connecting thread (cmd 0x400) still holds a raw pointer to it; a reconnecting thread reclaims the freed UMA slot, and the first thread later operates on, and may free again, an object that now belongs to someone else, yielding a double-free or type confusion aimed at corrupting the request's +0x68 (connection-block pointer) or +0x70 (channel pointer). The four commands (create 2, destroy 3, connect 0x400, disconnect 0x520) carry no auth-ID check in the decompiled dispatcher, and the request is a dedicated ~0x1C8-byte UMA-zone object (image zone `0xffffffff8277e228` in the unslid 14.22 dump). All of this is from static decompilation; the plan's own header reads "Static analysis only; nothing tested on console," and it flags that whether syscall 622 is even reachable from the sandbox is untested. A later in-repo audit walked the same functions and downgraded the claim: the second free is not established by the static path, automatic same-zone slot reuse before the waiter resumes is not guaranteed, the cross-zone reclaim the earlier plan assumed is unsupported, and the list-unlink is not an automatic arbitrary write because the kernel checks both neighbor links and can panic. The dominant failure mode is a linked-bit-assertion kernel panic, not a clean retry.
POC / analysis files: `POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/h5_readiness.md`, `findings/kernel/rw_candidates_1422_2026-12-04.md` [I].

### Stage 8 - KASLR / leak: H5-self heap leak [I] - depends on Stage 7
A standalone read-only pre-bug slide leak IS available on retail 14.00: the AF_ROUTE `RTA_AUTHOR` over-read fires on BOTH 14.00 and 14.10 as a read-only kernel-stack disclosure. The firing request is MotoSquid's `payload.probe25.js` layout (rtm_msglen=0x1f0, rtm_type=RTM_GET, rtm_addrs=0x41, RTA_DST sa_len=0x58 for AF_INET 127.0.0.1, RTA_AUTHOR sa_len=0xff for AF_INET6); the one load-bearing field is the oversized DST sa_len=0x58, which runs the copy past the end of the request so the AUTHOR region reflects kernel stack data (without it the AUTHOR sockaddr is discarded and nothing leaks). The reply is ~456 bytes with rtm_addrs=0x47 (the kernel sets the AUTHOR bit) and exposes kernel pointers at ~4 sites, giving a per-boot slide with cross-check sites (identical low16 across boots, consistent deltas). Grades: on 14.00 the firing is externally reported (five cold boots) = [R]; on 14.10 it is measured on the project bench (4 boots, raw host beacons) = [M]; it was independently re-verified in PR #365 (five 14.00 boots, 37/37 asserts). This leak is read-only: it is NOT a kernel read primitive, NOT a write, NOT corruption, and it yields a SLIDE, not an absolute base - turning the slide into usable absolute addresses still needs per-firmware RVAs that nobody in the repo holds. Do not conflate this read-only over-read with CVE-2026-3038, the distinct PF_ROUTE stack overflow, which may indeed be patched on 14.00; that patch is not evidence this leak is dead. The earlier "does not fire / no kernel pointer" verdict applied to a different request whose oversized AUTHOR sockaddr is discarded by RTM_GET, and remains true only for that discarded-AUTHOR request. The stage-5 fault-code oracle is a separate mechanism that measures presence, not content, and is a 14.10 result. This variant can additionally take KASLR from the bug itself: read a kernel heap pointer out of the overlapped `ConnectRequest` at +0x68/+0x70, then walk from that heap pointer to an object holding a text pointer (vtable or function pointer) to derive kbase. That integrated-KASLR approach the strategy doc endorses has a hard dependency on a working Stage 7 corruption and on knowing the zone address, so it is purely a design; the AF_ROUTE slide leak does not share that dependency but, being read-only and slide-only, does not substitute for the per-firmware RVA mapping either.
Analysis files: `POCs/08-aio-p9-2-submit-cmd-race.md` (fallback corruption lead, downgraded to static-only), `findings/kernel/af_route_leak_status.md` (whose "dead" verdict is superseded for the MotoSquid layout by issue #357, accepted on master, commit 8c533757, and holds only for the discarded-AUTHOR request it tested), `findings/kernel/kaslr_defeat_strategy.md`, `findings/state/STATUS.md` (CVE-2026-3038, the distinct PF_ROUTE overflow, patched on 14.00) [I].

### Stage 9 - Kernel R/W delivery [I] - depends on Stages 7 and 8
With a corruption primitive and a base, convert to a clean 4-byte read/write. Primary: the sysctl OID kind-flip (flip a read-only OID's `oid_kind` permission byte 0x80->0x70, overwrite `oid_arg1` to a chosen kernel address, then read/write through ordinary `sysctl` calls). Note the cited kind-flip write-up is driven by AIO `submit_cmd` waiter nodes in the Relapse style, not by H5; the two differ and neither is demonstrated. Secondary: an IPv6 RTHDR / pipe-buffer bridge built after corruption and a leak. Both are delivery mechanisms, not independent vulnerabilities; each requires an already-confirmed pointer leak and controlled corruption, and read and write are separate proof obligations. None of this has been run.
Analysis files: `POCs/09-sysctl-oid-krw-delivery.md`, `findings/kernel/sysctl_oid_krw_technique.md`, `findings/kernel/rw_candidates_1422_2026-12-04.md`, `findings/kernel/verified_offsets_14.22.md` [I].

### Stage 10 - Jailbreak endgame: ucred / rootvnode patch [I] - roadmap
With a kernel R/W and a base, walk `pidhashtbl` (bucket `pid & pidhash_mask`, follow the `proc+0xC0` hash chain, match `proc+0xBC`), read `proc+0x40` (p_ucred), zero uid/ruid, point `cr_prison` at `prison0`, set the Sony capability words and auth id, and repoint the filedesc root/cdir vnodes to `rootvnode`. Every offset is 14.22-static; the live targets are 14.00/14.10 and their global addresses differ. The source carries the banner "Nothing here has been run on a console." Step zero (a working kernel read/write) is unmet.
POC / analysis files: `POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/jailbreak_endgame.md`, `findings/kernel/verified_offsets_14.22.md` [I].

## Intended control flow (as analyzed, not re-authored)

1. Enter via WebKit (stages 1 through 3) or the loader (stage 4) and obtain userland execution; on 14.00 the code-exec path is stage 6 ([R] end-to-end).
2. Feature-test Web Workers: spawn a `new Worker` and round-trip a `postMessage`. If this fails, abandon this variant and fall back to worker-stack hijack. This gate is UNTESTED.
3. Reach the IPMI trigger (syscall 622) from the sandbox. UNTESTED; the syscall may be filtered pre-dispatch (stage 7).
4. Run the connect-vs-disconnect-vs-reconnect race across main thread and Workers to produce a double-free / type confusion (stage 7, [I]).
5. Leak a kernel heap pointer from the overlapped request and walk to kbase (stage 8, [I]); a standalone read-only AF_ROUTE `RTA_AUTHOR` slide leak is also available ([R] 14.00 / [M] 14.10, MotoSquid layout) but yields only a per-boot slide, not absolute addresses.
6. Convert corruption into a 4-byte sysctl (or IPv6/pipe) read/write (stage 9, [I]).
7. Patch ucred/filedesc to escape the sandbox and jail (stage 10, [I] roadmap).

Steps 2 through 7 are a paper design. The transition from step 1 to step 2 is the dividing line above, and step 2 itself is the gating unknown for this specific variant.

## What this chain does NOT prove

- **Not run on hardware past code-exec.** No kernel stage (C, 7, 8, 9, 10) has been executed on a console. The bug mechanics, struct layouts, zone addresses, timing windows, and every exploitation step are [I] inferred from a decompiled 14.22 dump. The userland stages stop at code execution; nothing above the line reaches kernel memory (`POCs/README.md`, `POCs/CHAIN.md`).
- **No kernel read.** The project has no demonstrated arbitrary kernel read at a known kernel address on any firmware. The base is measured on 14.10 by the fault-code oracle (presence, not content); reading at a known address is not done (`findings/PROGRESS_AUDIT.md`: 0/4 verified kernel read).
- **No kernel write and no controlled corruption.** `findings/PROGRESS_AUDIT.md` scores verified kernel write 0/4 and end-to-end 0/4. The H5 double-free is unproven even as a stable second free; the in-repo audit reduces it to a conditional stale-pointer race candidate (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`).
- **Reachability is untested.** Whether a sandboxed Web Worker even spawns, and whether syscall 622 is reachable from the browser sandbox, are both unknown and untested. The concurrency model predicts Workers fail; the IPMI plan flags 622 reachability as untested.
- **Panic / console-crash is a realistic outcome.** The plan involves double-frees and list-corruption paths whose failure mode on real hardware is a kernel panic (for example the linked-bit assertion), not a clean retry. No win-rate, success/failure denominator, or recovery record exists for any kernel stage.
- **Jailbreak not achieved.** uid=0, jail escape, and filesystem access are described, not reached. No privilege has been escalated. Retail-14.00 KASLR is no longer a hard blocker: a read-only per-boot slide leak is available (the AF_ROUTE `RTA_AUTHOR` over-read, [R] 14.00 / [M] 14.10, MotoSquid layout; issue #357, commit 8c533757, supersedes the "dead" verdict in `findings/kernel/af_route_leak_status.md` for that layout, which holds only for the discarded-AUTHOR request it tested), but turning that slide into usable absolute addresses still needs per-firmware RVAs the repo does not hold (`findings/state/STATUS.md`).
- Even the demonstrated userland stages do not compose into kernel corruption on their own (`POCs/README.md`).

This is not "almost working." The chain stops at a hard boundary, and this variant's first step past that boundary is predicted to fail.

## Scope and limits

- Honest bottom line: there is no full jailbreak-chain POC. Stages 1 through 6 are demonstrated userland/browser primitives (mostly 14.10; 14.00 end-to-end externally reported). Stage C and stages 7 through 10 are static-analysis plans that have never run on a console, and stage C's gating feature test is additionally unperformed.
- Only `POCs/01` through `POCs/10` and `POCs/CHAIN.md` exist as POC documents; the kernel stages are backed by `findings/kernel/` analysis files, not by demonstrated results. Do not read the stage numbering as ten demonstrated POCs.
- Kernel-stage offsets are from the 14.22 image and are asserted, not confirmed, to transfer to 14.00/14.10 (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/kaslr_defeat_strategy.md`).
- No runnable exploit, new offsets, or shellcode are introduced here beyond what the cited committed documents already publish (`POCs/METHODOLOGY.md`, `findings/STRATEGY.md`).