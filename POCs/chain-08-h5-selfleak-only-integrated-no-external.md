# FULL CHAIN 08: H5-selfleak-only-integrated (no external oracle) (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE chain. Stages 1 through 6 are demonstrated userland/browser primitives (mostly on retail 14.10; the 14.00 end-to-end code-exec run is externally reported, not locally measured). Every kernel stage of this chain - the IPMI H5 corruption, the self-leak KASLR recovery on retail 14.00, the kernel read/write delivery, and the jailbreak patch - is static analysis of a decompiled firmware kernel dump and has NEVER been run on a console. No kernel read, no kernel write, no controlled corruption, and no jailbreak has been shown.**

This document assembles one specific candidate variant of the project's intended WebKit-to-jailbreak chain. It introduces no new offsets, shellcode, or runnable exploit. It only composes and grades work already published in the cited committed files. For the project's neutral map of the whole chain and the demonstrated/analysis boundary, see `POCs/CHAIN.md`.

---

```
+-------------------------------------------------------------------+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~3%                 |
|                                                                   |
|  Reasoning: no kernel read, write, or corruption has ever been    |
|  shown on any firmware (PROGRESS_AUDIT.md scores kernel R/W 0/10). |
|  This "self-leak only" variant removes the external KASLR          |
|  dependency but in exchange demands the single H5 overlap be       |
|  stable enough to be READ (heap-pointer leak) AND THEN used for a  |
|  controlled CORRUPTION - a strictly stronger requirement than one  |
|  confused access, which is itself unproven and panic-dominant.     |
|                                                                   |
|  This number is CONDITIONAL on an untested gating step: whether    |
|  the IPMI syscall (622) and its 4 commands are even reachable from |
|  the WebKit/loader sandbox. That has never been checked on a       |
|  console. If 622 is filtered pre-dispatch, the odds are ~0%.       |
|                                                                   |
|  SINGLE BIGGEST BLOCKER: the H5 overlap must survive being used    |
|  twice (leak, then corrupt) while even a single confused access is |
|  unproven and its most likely outcome is a kernel-assertion PANIC. |
+-------------------------------------------------------------------+
```

The 3% sits at the low end of the project's own 1-to-5-percent per-attempt estimate for the H5 race (`findings/kernel/ipmi_h5_exploitation_plan.md`), kept low because the double-use (read-then-corrupt) requirement of this variant is harder, not easier, than a one-shot confused access, and because it still sits behind the untested syscall gate. Treat it as an order-of-magnitude honesty signal, not a measured win-rate. There is no measured win-rate, because nothing in the kernel half has run.

## Grading

Every claim carries a grade, as used throughout this repo (`POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Where a stage mixes grades, the weakest load-bearing part sets the headline.

## What this variant is

This is the "KASLR from the bug itself" variant of the IPMI H5 chain. It is defined by three choices:

1. **Corruption:** the same IPMI H5 `ConnectRequest` disconnect-vs-connect double-free / type confusion analyzed in `POCs/07-ipmi-h5-double-free.md`.
2. **KASLR:** recovered entirely from the overlapped `ConnectRequest` itself (leak the kernel heap pointers at `+0x68`/`+0x70`, then walk to a kernel object holding a text pointer to recover the base), with NO dependence on the stage-5 fault-code oracle and no dependence on the separate AF_ROUTE RTA_AUTHOR slide leak (which does fire read-only on both firmwares but yields only a per-boot slide that still needs a per-firmware RVA mapping to become usable absolute addresses - see stage 7b). This follows `findings/kernel/kaslr_defeat_strategy.md`, whose own conclusion is "KASLR defeat is INTEGRATED into the exploit."
3. **Concurrency:** a `thr_new(455)` three-thread race first, falling back to the pre-sandbox Worker-stack hijack from `findings/kernel/worker_hijack_plan.md` if `thr_new` is blocked on retail 14.00.
4. **R/W delivery:** the IPv6 RTHDR / pipe-buffer bridge built from the same overlap (`findings/kernel/rw_candidates_1422_2026-12-04.md`), optionally fronted by the sysctl OID kind-flip (`POCs/09-sysctl-oid-krw-delivery.md`) for a clean repeatable 4-byte primitive.

**Why this variant exists (rationale):** it hedges against the fault-code KASLR oracle (stage 5) not porting cleanly to retail 14.00, and against the AF_ROUTE RTA_AUTHOR stack leak giving only a read-only per-boot *slide* that still needs a per-firmware RVA mapping to become usable absolute addresses (the leak itself does fire on both firmwares - [R] on 14.00, [M] on 14.10 - with the MotoSquid layout; see stage 7b and `findings/kernel/af_route_leak_status.md` as superseded by issue #357). By leaking and corrupting from one bug, the chain needs no separate pre-bug KASLR primitive. **The cost of that hedge is the biggest blocker above:** the overlap now has to be stable enough to read twice.

## The chain, stage by stage

"Demonstrated" means on-device at the grade shown; it never means kernel compromise. The grade is the weakest load-bearing part of the stage.

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it and the engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, readable from script | [M] (14.00 cross-fw [R]) | Demonstrated userland |
| 2 | Canvas2D UAF in-process R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720) aliases Canvas2D numeric fields; WebProcess-side only, no pointer leak (DAZ zeroes it) | [M] | Demonstrated userland |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by an attacker buffer; forged vtable dispatch redirects the instruction pointer inside WebContent | [M] walk / [R] redirect | Demonstrated userland |
| 4 | Native execution + ROP syscalls | `thr_create(430)`/`thr_new(455)` start real ring-3 threads; a child issues BSD syscalls via `fn_addr`/`fcall_with_rax`. Ring-3 only, no privilege raise | [M] (14.10 loader) | Demonstrated userland |
| 5 | KASLR base oracle | SIGSEGV page-fault-code oracle classifies kernel addresses as mapped/not-mapped; recovers base/size/slide. Presence, NOT a read | [M] (14.10) | Demonstrated userland (not used by this variant) |
| 6 | WebKit code-exec on 14.00 | 14.00 userland code-exec path (galberik-derived); calibrated 14.00 offsets; measured 14.00 vtable geometry matching 14.10. End-to-end `VERDICT 88` + on-console notification externally attributed | [R] end-to-end / [M]-in-repo | Reported end-to-end (14.00) |
| | **================= THE LINE =================** | **Above: demonstrated userland/browser (mostly 14.10; 14.00 end-to-end reported). Below: STATIC ANALYSIS ONLY, never run on a console.** | | |
| 7 | IPMI H5 corruption | disconnect (`0x520`) frees a `ConnectRequest` while a connecting thread (`0x400`) holds a stale pointer across the `conn_wait` sleep; a reconnect reclaims the same `~0x1C8`-byte UMA slot (zone `...e228`), yielding candidate type confusion | [I] | Analysis - NOT demonstrated |
| 7b | Self-leak KASLR (integrated) | read the overlapped `ConnectRequest` `+0x68`/`+0x70` kernel heap pointers, then walk to a kernel object holding a text pointer (vtable/fptr) to recover kbase | [I] | Analysis - NOT demonstrated |
| 8 | Kernel R/W delivery | IPv6 RTHDR / pipe-buffer bridge built from the same overlap; optionally a sysctl OID `oid_kind` kind-flip (`0x80..` to `0x70..`) + `oid_arg1` redirect for a clean 4-byte sysctl read/write | [I] | Analysis - NOT demonstrated |
| 9 | Jailbreak endgame | PID-hash walk to our `proc`, read `ucred`, patch uid/ruid/`cr_prison`/Sony caps/authId, repoint `fd_cdir`/`fd_rdir` at `rootvnode` | [I] | Analysis - NOT demonstrated |

Stages 1 through 6 compose into userland code execution. They do **not** on their own compose into controlled kernel memory corruption (`POCs/README.md`). Everything from stage 7 down is a paper design.

## Stage detail (below the line, all [I])

### Stage 7 - IPMI H5 corruption (the only bug in this chain)

Read from the 14.22 decompilation. The connect handler (cmd `0x400`) for an unanswered server allocates a `ConnectRequest` from UMA zone `0xffffffff8277e228` (unslid 14.22), links it on a global list, drops its client reference, and sleeps in `conn_wait`. A disconnect (cmd `0x520`) locates the request, wakes the sleeper, unlinks and frees it (and its channel object from the adjacent zone `...e230`). The connecting thread kept the request pointer on its stack and, on waking, may call the finish routine with a now-stale pointer. The request is `~0x1C8` bytes with a connection-state pointer at `+0x68` and a channel pointer at `+0x70`. The dispatcher applies no auth-ID check to the four commands used here (create `2`, destroy `3`, connect `0x400`, disconnect `0x520`). See `POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_readiness.md`.

The corrective audit `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` narrows this to a *conditional stale-pointer race candidate*: the second free is **not** established by the static path, timely same-zone reuse is **not** guaranteed, and the most likely outcome of the stale pointer is a kernel assertion (panic), not a usable primitive. That audit governs. The three possible outcomes when the first thread resumes are: old request still linked (no corruption), old request freed with slot not reused (panic risk), or old slot reused by a new same-zone request (the candidate type confusion, whose acceptance by the finish routine is not proven).

### Stage 7b - KASLR from the bug itself (the defining choice of this variant)

Per `findings/kernel/kaslr_defeat_strategy.md` (Phases B through D) and the strategic pivot recorded in `findings/kernel/af_route_leak_status.md` (note: issue #357, accepted on master at commit 8c533757, supersedes that doc's "dead" verdict for the MotoSquid layout - the doc's "no kptr" result holds only for the discarded-AUTHOR request it tested), this variant does not use any standalone pre-bug text leak. Instead:

- From the confused/overlapped `ConnectRequest`, read `+0x68` (connection-block pointer) and `+0x70` (channel pointer). These are kernel **heap** addresses, not the text base.
- Walk from a leaked heap pointer to a kernel object that contains a text pointer (a vtable or function pointer), then compute `kbase = leaked_text_ptr - known_function_offset` and page-align/2MB-align as appropriate.
- With kbase, every 14.22-derived global (`prison0`, `rootvnode`, `pidhashtbl`, `pidhash_mask`, the IPMI zone `...e228`) is `kbase + offset`, asserted stable across builds.

This is attractive only on paper. It avoids depending on the separate AF_ROUTE RTA_AUTHOR slide leak - not because that leak is dead (it is not), but because the per-boot slide it yields still needs a per-firmware RVA mapping, which nobody in the repo holds, to become usable absolute addresses. To be precise about the AF_ROUTE status: the RTA_AUTHOR over-read DOES fire as a read-only kernel-stack disclosure on both 14.00 and 14.10 with MotoSquid's `payload.probe25.js` layout (`rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, RTA_DST `sa_len=0x58` AF_INET 127.0.0.1, RTA_AUTHOR `sa_len=0xff` AF_INET6). The reply is ~456 bytes with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and reflects kernel pointers at ~4 sites. The load-bearing field is the oversized DST `sa_len=0x58`, which makes the copy run past the end of the request so the AUTHOR region reflects kernel stack data; without it the AUTHOR is discarded (that discarded-AUTHOR request is the only one the old `af_route_leak_status.md` "no kptr" result applies to - now superseded for the firing MotoSquid layout by issue #357, accepted on master at commit 8c533757 and independently re-verified in PR #365 across five 14.00 boots, 37/37 asserts). Graded: [R] on 14.00 (externally reported, five cold boots) and [M] on 14.10 (project bench, four boots, raw host beacons). This is a read-only disclosure yielding a per-boot *slide* only (identical low16 across boots, consistent deltas) - not a kernel read, not a write, not corruption, and not an absolute kernel base. (This read-only over-read is distinct from CVE-2026-3038, the PF_ROUTE stack overflow assessed patched on 14.00; the two must not be conflated.) The self-leak variant instead makes the chain depend on reading the overlap **before** corrupting it, and on the heap-to-text walk existing from whatever field the confusion actually exposes. Neither has been shown.

### Stage 8 - Kernel R/W delivery

The IPv6 RTHDR / pipe-buffer bridge is explicitly **not an independent vulnerability**: it can redirect or expose kernel pointers only *after* a corruption primitive creates aliasing (`findings/kernel/rw_candidates_1422_2026-12-04.md`). A pointer leak is not arbitrary read; arbitrary read is not arbitrary write; each is a separate unmet proof obligation. Optionally, the sysctl OID kind-flip (`POCs/09-sysctl-oid-krw-delivery.md`, `findings/kernel/sysctl_oid_krw_technique.md`) converts a one-shot controlled write into a clean 4-byte-at-a-time sysctl read/write by flipping `oid_kind` and repointing `oid_arg1`; that technique also "consumes" a corruption primitive and does not produce one, and its own status list marks the kind-flip and kread/kwrite steps "NOT YET IMPLEMENTED."

### Stage 9 - Jailbreak endgame

With kernel R/W and kbase, the plan is the standard FreeBSD/PS5 patch: walk `pidhashtbl` to find our `proc`, read `proc+0x40` (`ucred`), write `cr_uid`/`cr_ruid` = 0, `cr_prison` = `&prison0`, Sony caps = -1, a privileged authId, then repoint `fd_cdir`/`fd_rdir` (`proc+0x48` filedesc) at `rootvnode`. Roughly 4 reads plus 9 writes. See `POCs/10-jailbreak-endgame-ucred.md` and `findings/kernel/verified_offsets_14.22.md`. The source roadmap's own banner is "Nothing here has been run on a console," and it flags `td_ucred` (thread credential copy) and Sony's MAC policy as unresolved caveats. Any success would be tethered only (Secure Boot re-verifies the kernel each boot).

## Concurrency for the race

The race needs two to three real threads in one process. `conn_wait` sleeps with flags `0x3000` (no PCATCH), so it cannot be interrupted by a signal; the single-thread signal variant is dead (`findings/kernel/concurrency_options_ranked.md`, `findings/kernel/h5_readiness.md`). Order of preference:

1. **`thr_new(455)` three-thread race (test first).** Bench notes report `thr_new`/`thr_create` work on 14.00 (only the 14.10 sandbox returns -1); this is untested on the retail 14.00 chain. Thread A connects and sleeps, Thread B disconnects (frees), Thread C reconnects (reclaims).
2. **Pre-sandbox Worker-stack hijack (fallback).** WebKit's Worker threads are created before sandboxing. Find them via `libk + 0x6C218` (stack size `0x80000`), lay a disconnect ROP chain onto the run-loop return slot at `stack_base + 0x7FDD8` using batch ROP store-writes, and wake with `postMessage`. `findings/kernel/worker_hijack_plan.md` grades the methodology bench-proven on 14.00 but records that a syscall from the hijacked worker was **not** completed, and that the live load chain does not include the H5 implementation.

Both paths are unbuilt in the live batch harness; `findings/kernel/h5_readiness.md` notes the batch model is a single linear ROP chain that cannot run a two-thread race, and that `native_call` is broken after its pivot.

## What this chain does NOT prove

This is the load-bearing section.

- **Not run on hardware past code-exec.** Stages 7 through 9 have never executed on a PS5 or in an emulator. There is no committed capture for any of them. [I]
- **No kernel read.** No kernel byte has been read at a known kernel address by this chain, on any firmware. The self-leak KASLR step and the whole R/W delivery assume a read that does not exist. `findings/PROGRESS_AUDIT.md` scores the "Demonstrated kernel read/write" bucket at 0/10 with every sub-check 0 (0/4 verified read, 0/4 verified write, 0/2 independent evidence); the separate complete-exploit bucket is likewise unmet. (The audit's summary table labels the in-active-development R/W line 6/10; the on-device verification checks are what sit at 0.)
- **No kernel write.** No kernel byte has been written. The 13-operation jailbreak patch is a wish-list predicated on a primitive that does not exist.
- **No controlled corruption.** The H5 double-free itself is not established by the static path; the audit's best-supported reading is a conditional stale-pointer race candidate. The R/W bridge and the sysctl kind-flip both *consume* a corruption primitive rather than producing one.
- **Reachability is UNTESTED.** Whether syscall 622 and the four commands can be issued from the WebKit/loader sandbox has never been checked on a console; the syscall may be filtered pre-dispatch. This is the chain's gating step, and the odds above are conditional on it.
- **Panic / console-crash is realistic.** Double-frees, list-unlinks, a stale-pointer finish path, a permission-byte flip, and repointing live kernel pointers all have a kernel-assertion panic as a documented, likely outcome. A panic means the console crashes or reboots.
- **Reliability is unknown.** There is no measured win-rate, no success/failure denominator, and no recovery record for any kernel stage. A race that is designed is not a race that has landed.
- **Jailbreak not achieved.** uid=0, jail escape, and filesystem access are described, not achieved. No privilege has been escalated.
- **Offsets are 14.22 and inferred.** All kernel addresses/offsets come from the 14.22 static image and are asserted, not confirmed, to transfer to retail 14.00/14.10. A wrong offset on a live write is a likely panic, not a clean failure.
- **The self-leak variant adds a requirement, not a guarantee.** Removing the external KASLR oracle does not make corruption more likely; it makes the overlap carry two jobs (leak, then corrupt) instead of one.

None of the above should be read as "almost working." The chain stops hard at THE LINE.

## Evidence (committed files, each graded)

- `POCs/CHAIN.md` - the neutral full-chain map and the demonstrated/analysis boundary. [M-in-repo]
- `POCs/README.md` - POC index; the honest statement that stages 1 through 5 do not compose into kernel corruption and every on-device kernel-R/W check is 0. [M-in-repo]
- `POCs/METHODOLOGY.md` - how results are produced and graded. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` - stage 1, FontFace UAF heap-pointer disclosure. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2, Canvas2D in-process R/W channel. [M]
- `POCs/03-userland-rip-control.md` - stage 3, userland RIP control (walk [M], redirect [R]).
- `POCs/04-native-exec-rop-syscalls.md` - stage 4, native execution + ROP syscalls, ring-3 only. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, per-boot KASLR base oracle (presence, not a read); not used by this variant. [M]
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, 14.00 code-exec path; end-to-end externally attributed. [R] / [M]-in-repo
- `POCs/07-ipmi-h5-double-free.md` - stage 7, the IPMI H5 corruption candidate. [I]
- `POCs/09-sysctl-oid-krw-delivery.md` - stage 8, optional sysctl OID kind-flip R/W delivery. [I]
- `POCs/10-jailbreak-endgame-ucred.md` - stage 9, ucred/rootvnode patch roadmap. [I]
- `findings/kernel/ipmi_h5_exploitation_plan.md` - H5 bug sequence, `ConnectRequest` layout/zone, 1-to-5 percent win-rate estimate, panic failure mode, open reachability question. [I]
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit; "conditional stale-pointer race candidate," second free not established, panic dominant, not shown to apply to 14.00/14.10. [I]
- `findings/kernel/h5_readiness.md` - verified 14.22 zone/global addresses and the architectural gaps (KASLR first, batch model cannot run a 2-thread race, `conn_wait` non-interruptible, kernel.js dead code). [I]
- `findings/kernel/kaslr_defeat_strategy.md` - the integrated self-leak KASLR plan (Phases B through D): heap pointer from the confusion, walk to a text pointer, compute kbase. [I]
- `findings/kernel/af_route_leak_status.md` (2026-12-01) - recorded "no kptr in the reply" for the request it tested, whose oversized AUTHOR sockaddr is discarded by RTM_GET; that result holds only for that discarded-AUTHOR request. SUPERSEDED for the firing case by issue #357 (accepted on master, commit 8c533757; independently re-verified in PR #365, five 14.00 boots, 37/37 asserts): the RTA_AUTHOR over-read does fire as a read-only kernel-stack slide leak on both firmwares with the MotoSquid layout. This variant routes around it for independence, not because it is dead. [M] for the old doc's "no kptr" observation on its own discarded-AUTHOR request; [R] 14.00 / [M] 14.10 for the firing MotoSquid layout
- `findings/kernel/concurrency_options_ranked.md` - the ranked concurrency options and the pre-sandbox-hijack model. [I]
- `findings/kernel/worker_hijack_plan.md` - the Worker-stack hijack methodology, bench-proven on 14.00, with syscall-from-worker not completed. [I] / [R] for the bench observations it cites
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - the IPv6/pipe bridge as a post-corruption construction, not an independent vulnerability. [I]
- `findings/kernel/sysctl_oid_krw_technique.md` - the sysctl OID kind-flip mechanism and its "NOT YET IMPLEMENTED" status. [I]
- `findings/kernel/aio_deep_analysis.md` - the ranked bug table placing H5 first (HIGH exploitability, Medium reliability). [I]
- `findings/kernel/verified_offsets_14.22.md` - the 14.22 proc/ucred/filedesc offsets, the pidhashtbl walk, and the jailbreak write plan. [I]
- `findings/kernel/insane_ideas_BANK_2026-12-07.md` - the KASLR/leak ideation bank from which the self-leak-only framing is drawn. [I]
- `findings/PROGRESS_AUDIT.md` - the weighted rubric: kernel read/write 0/10, no end-to-end run, "what is missing is a kernel read, not the base." [M-in-repo]
- `findings/STRATEGY.md` - the current position: browser-only path, kernel R/W not demonstrated. [M-in-repo]
- `findings/state/STATUS.md` - CVE-2026-3038 (PF_ROUTE) assessed patched on 14.00. [R]

## Scope and limits

- **Bottom line:** this is not a working or near-working exploit. Stages 1 through 6 are demonstrated userland/browser primitives (mostly 14.10; 14.00 end-to-end code-exec externally reported). Stages 7 through 9 are static-analysis plans that have never run on a console.
- The self-leak-only framing is a hedge against the fault-code KASLR oracle not porting to 14.00 and against the AF_ROUTE RTA_AUTHOR slide leak (which does fire read-only on both firmwares, [R] 14.00 / [M] 14.10) still needing a per-firmware RVA mapping to become usable absolute addresses; its cost is a strictly stronger stability requirement on a single unproven, panic-dominant primitive.
- Kernel-stage offsets are from the 14.22 image and are asserted, not confirmed, to transfer to retail 14.00/14.10.
- Reachability (syscall 622 from the sandbox), reliability, and recovery are all unmeasured. Panic is a realistic outcome of attempting the kernel half.
- This document runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed documents already publish.