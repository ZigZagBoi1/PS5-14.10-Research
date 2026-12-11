# FULL CHAIN 04: Forge-SGDT KASLR + IPMI H5 double-free + Worker-stack hijack (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE chain. Stages 1 through 6 are demonstrated userland/browser primitives (mostly on 14.10; the 14.00 end-to-end code-exec run is externally reported, not locally measured). EVERY kernel stage in this chain - the forge-SGDT KASLR defeat on retail 14.00, the IPMI H5 memory corruption, the kernel read/write delivery, and the jailbreak patch - is static analysis of a decompiled 14.22 firmware dump and has NEVER been run on a console. No kernel read, no kernel write, no controlled corruption, and no jailbreak has been shown.**

This document composes one specific candidate chain out of the repo's demonstrated userland primitives and its most-developed (but unproven) kernel-bug analyses. It exists to be honest about where the chain really stands, not to claim a jailbreak. Read the ODDS box and the "What this chain does NOT prove" section before quoting anything else.

Grades, as used throughout the repo (see `POCs/METHODOLOGY.md`, `POCs/CHAIN.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Where a stage mixes grades the weakest load-bearing part sets the headline.

---

```
=====================================================================
   ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~4%
   (and only CONDITIONAL on the gating step below)

   One-line reasoning: the userland entry is real, but the kernel
   half is a stack of four-plus independent, never-run gates - any
   one of which can be a hard zero - and the dominant static failure
   mode at the corruption step is a kernel-assertion PANIC, not a
   clean retry.

   GATING STEP (untested): whether IPMI syscall 622 and its four
   commands are even reachable from the WebKit/loader sandbox.
   If 622 is filtered pre-dispatch, the odds are 0. The 4% figure
   is CONDITIONAL on 622 being reachable.

   SINGLE BIGGEST BLOCKER: H5's second free and the reclaim-to-R/W
   bridge are entirely unproven. The best-supported static reading
   is a conditional stale-pointer race whose most likely outcome is
   a conn_finish linked-bit-assertion panic. Even the concurrency
   step (a syscall issued from a hijacked Worker) was never
   completed on the 14.00 bench.
=====================================================================
```

Why well under 50%, and well under the 7% rough estimate this candidate was seeded with: this chain multiplies several untested conditions that do not yet have any on-device evidence - the gadget forge plus a ring-3 SGDT/SIDT that could be blocked by UMIP, syscall-622 reachability, a syscall fired from a hijacked Worker, an H5 second free, and a reclaim-to-R/W bridge. The repo's own weighted rubric scores demonstrated kernel read/write at 0 on every on-device verification check (`findings/PROGRESS_AUDIT.md`). A chain whose every kernel link is [I] and whose gating link is untested cannot honestly be rated near even.

## Chain composition (what this candidate actually is)

- **Entry (demonstrated):** WebKit FontFace UAF leak, Canvas2D R/W channel, userland RIP control, native execution plus ROP syscalls, and the 14.00 code-exec path. Stages 1 through 6 below.
- **KASLR (analysis + read-only slide leak):** a gadget-forge SGDT/SIDT read of the GDT/IDT base. This is not the only KASLR path: a read-only per-boot slide leak is available on both firmwares - the AF_ROUTE `RTA_AUTHOR` kernel-stack over-read ([R] on 14.00, [M] on 14.10; MotoSquid layout, Stage 9 below). That leak is read-only (no kernel R/W) and yields a per-boot slide, not an absolute base; turning the slide into usable absolute addresses still needs per-firmware RVAs the repo does not hold, so KASLR on retail 14.00 is neither a hard blocker nor fully solved. The forge-SGDT path is carried because it reads an absolute base directly. Either way the KASLR step yields only a base/slide, never R/W, so H5 is still mandatory for actual R/W.
- **Corruption (analysis):** IPMI H5 disconnect-vs-connect double-free of a `ConnectRequest`, the repo's highest-ranked corruption candidate with verified zone/field offsets. Stage 7 below.
- **Concurrency (analysis, methodology bench-proven):** hijack a pre-existing 0x80000-stack WebKit Worker to run the disconnect while the main thread blocks in `conn_wait`; `thr_new` is the preferred alternative if reachable on retail 14.00. Stage 7 note below.
- **R/W delivery (analysis):** H5 same-zone reclaim corrupts `ConnectRequest +0x68`/`+0x70`, then an IPv6 RTHDR / pipe-buffer bridge (or the sysctl OID kind-flip) builds 4-byte read/write. Stage 8 below.
- **Jailbreak (roadmap):** ucred and filedesc patch. Stage 10 below.

## The chain, stage by stage

Each stage carries its grade and the committed file(s) that back it. "Demonstrated" always means on-device userland/browser work at the grade shown; it never means kernel compromise.

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it; engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, readable from script | [M] 14.10 / [R] 14.00 | Demonstrated (userland address disclosure, not a kernel read) |
| 2 | Canvas2D UAF R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720): bidirectional alias over Canvas2D numeric fields; DAZ zeroes floats so no pointer leak | [M] | Demonstrated (WebProcess-side only) |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by attacker buffer; forged vtable dispatched; instruction pointer redirected inside WebContent | [M] walk / [R] redirect | Demonstrated (userland RIP, no kernel) |
| 4 | Native exec + ROP syscalls | `thr_create`/`thr_new` start real ring-3 threads; child issues real BSD syscalls via `fn_addr`; `fcall_with_rax` | [M] 14.10 loader | Demonstrated (ring-3 syscalls only; CS masked RPL 3, IOPL 0) |
| 5 | KASLR base oracle | SIGSEGV handler reads the x86 page-fault error code to classify kernel addresses; recovers image base, size, per-boot slide | [M] 14.10 | Demonstrated (presence, NOT a read; 14.10 only) |
| 6 | WebKit code-exec path on 14.00 | galberik-derived forged-vtable chain; 14.00 offset/calibration files; measured 14.00 vtable base/slot geometry matching 14.10; `VERDICT 88` end-to-end | [R] end-to-end / [M]-in-repo + [M] geometry | Demonstrated-ish (14.00 end-to-end externally attributed, not locally measured) |
| --- | **================= THE LINE =================** | **Everything above is demonstrated userland/browser work. Everything below is [ANALYSIS] only: static decompilation of a firmware dump, NEVER run on a console.** | --- | --- |
| 9 | KASLR on retail 14.00 (forge-SGDT) | `mmap(RW)` -> write SGDT/SIDT bytes -> `mprotect(RX)` -> `CALL`; read GDT/IDT base = kernel VA; host subtracts the known image offset and 2MB-aligns | [I] | Analysis only, never run (UMIP could block ring-3 SGDT/SIDT; W to X is inferred HV-only) |
| 7 | Kernel corruption (IPMI H5) | disconnect (cmd 0x520) frees a `ConnectRequest` while the connecting thread (cmd 0x400) holds a stale pointer; same-zone reclaim; target double-free / type confusion | [I] | Analysis only, never run |
| 7c | Concurrency (Worker-stack hijack) | plant a disconnect-ROP at a 0x80000-stack Worker's run-loop RA (stack+0x7FDD8), wake with `postMessage` while the main thread blocks in `conn_wait`; `thr_new` preferred if reachable | [I] (methodology [R] on 14.00 bench) | Analysis only; syscall-from-hijacked-worker never completed |
| 8 | Kernel R/W delivery | corrupt `ConnectRequest +0x68` conn-block / `+0x70` ChannelBufCtrl, build R/W via IPv6 RTHDR / pipe-buffer bridge; or sysctl OID kind-flip (`oid_kind` 0x80->0x70, repoint `oid_arg1`) | [I] | Analysis only, never run (consumes a corruption primitive that does not exist) |
| 10 | Jailbreak (ucred/rootvnode) | PID-hash walk to our proc, patch ucred (uid/ruid/prison/caps/authid), repoint filedesc root/cur to `rootvnode` | [I] | Roadmap only, never run |

## Stage detail (summarized from the cited committed docs; no new offsets or exploit code introduced)

### Stages 1 through 6 - the demonstrated entry

These are real on-device primitives. None of them reads or writes kernel memory.

- **Stage 1** (`POCs/01-fontface-uaf-heap-leak.md`): a JavaScript-only disclosure of two WebProcess-heap pointers. It does not disclose the address of attacker-owned memory (no self-address), so a fake object still cannot be aimed by itself. The disclosure window is unstable. Cross-firmware 14.00 confirmation is reported, not locally measured.
- **Stage 2** (`POCs/02-canvas-uaf-rw-primitive.md`): a bidirectional alias over Canvas2D transform/numeric fields. Values pass through float getters/setters, DAZ zeroes heap pointers read as float64, so it leaks no pointer and is not even an arbitrary WebProcess R/W.
- **Stage 3** (`POCs/03-userland-rip-control.md`): the per-boot leak-and-walk is [M] (reproduced on a second board), the controlled redirect is a collaborator-bench [R]. Landing the redirect on a useful absolute address is still blocked on the text-base mechanism.
- **Stage 4** (`POCs/04-native-exec-rop-syscalls.md`): ring-3 BSD syscalls only. CS is masked to RPL 3 and IOPL forced to 0, so no privilege raise; no kernel race has landed; a child fault on a user-space address kills the whole loader.
- **Stage 5** (`POCs/05-kaslr-base-oracle.md`): recovers image base/size/slide from the page-fault error code. A read chain left the `0xDEADBEEF` sentinel intact for every kernel address - the supervisor bit is enforced, so this is presence, not content, and it is a 14.10 result.
- **Stage 6** (`POCs/06-webkit-codeexec-14.00.md`): the 14.00 vtable slot deltas (s0 through s7) are byte-identical to 14.10 across 3 slides [M], and the VP-to-boundary distance `0x7F00000` is [M]. But the full end-to-end 14.00 run (`VERDICT 88` plus notification) is externally attributed, the absolute 14.00 image base is [I] (layout A vs B ambiguity), and calibration is per-unit.

### THE LINE

Everything above runs on a console. Everything below has only been reasoned from a decompiled 14.22 kernel image. Per `POCs/CHAIN.md` and `POCs/README.md`, the demonstrated stages "do not yet compose into controlled kernel memory corruption."

### Stage 9 - Forge-SGDT KASLR on retail 14.00 [I]

The chain needs a kernel base on retail 14.00. The standalone KASLR picture is no longer "all dead": a read-only per-boot slide leak IS available on both firmwares. The AF_ROUTE `RTA_AUTHOR` kernel-stack over-read fires as a read-only disclosure when driven with MotoSquid's `payload.probe25.js` layout - `rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, an `RTA_DST` of `sa_len=0x58` (AF_INET, 127.0.0.1), and an `RTA_AUTHOR` of `sa_len=0xff` (AF_INET6). The ~456-byte reply comes back with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and reflects kernel-stack data at roughly four pointer sites. The one field that matters is the oversized DST `sa_len=0x58`: it makes the copy run past the end of the request so the AUTHOR region reflects kernel stack contents; without it the AUTHOR sockaddr is discarded by RTM_GET and nothing leaks. This fires on 14.00 (externally reported - sanechkin79, five cold boots - so [R]) and is measured on the project's own bench on 14.10 (four boots, raw host beacons, so [M]), and it was independently re-verified in PR #365 (five 14.00 boots, 37/37 asserts). The earlier "does not fire / no kernel pointer / sanitized" verdict in `findings/kernel/af_route_leak_status.md` (2026-12-01) predates this: that doc tested a different request whose oversized AUTHOR sockaddr is the discarded one, so its "no kptr" result holds only for that discarded-AUTHOR request and is superseded for the MotoSquid layout by issue #357 (accepted on master, commit 8c533757). Keep this distinct from CVE-2026-3038, which is the PF_ROUTE stack *overflow* - a separate vulnerability that may well be patched/assessed-patched on 14.00; "CVE-2026-3038 patched" is not evidence that this read-only `RTA_AUTHOR` over-read is dead. What the leak does NOT give: it is read-only - no kernel read primitive, no kernel write, no corruption, no jailbreak - and it yields a per-boot slide (identical low16 across boots, consistent deltas as cross-check sites), not an absolute kernel base. Turning that slide into usable absolute addresses still needs per-firmware RVAs that nobody in the repo holds, which is why this chain still carries the forge-SGDT base read. The stage-5 fault-code oracle remains 14.10 and presence-only (`findings/kernel/af_route_leak_status.md`, `findings/kernel/kaslr_defeat_strategy.md`, `POCs/05-kaslr-base-oracle.md`).

The forge idea (bank ideas #132, #207, #239 in `findings/kernel/insane_ideas_BANK_2026-12-07.md`) sidesteps that: `mmap` a RW page, write the SGDT bytes (`0F 01 07 C3`) or SIDT bytes (`0F 01 0F C3`), `mprotect` it to RX, `CALL` it, and read back the GDT/IDT base - a kernel VA - then subtract the known image offset and 2MB-align to get the base. The rationale for believing the W to X transition is allowed is that IDA shows `sys_mprotect` has no `PROT_EXEC` check and passes the bits straight to `vm_map_protect`, so W^X is enforced only at the HV layer, which must permit W to X because the Wasm JIT does (#239). The open risk the bank itself flags: if UMIP is enabled on this Zen 2 part, ring-3 SGDT/SIDT raise `#UD` and the forge yields nothing (fallbacks to RDTSC/CPUID timing are sketched but weaker). This is all [I]: nothing here has been forged or executed on a console, and the forge only produces a base, so H5 remains mandatory for actual R/W.

### Stage 7 - IPMI H5 corruption [I], and the concurrency it needs [I]

H5 is the repo's primary and highest-ranked corruption candidate (`findings/kernel/aio_deep_analysis.md` ranks it #1, HIGH exploitability, Medium reliability, above AIO P9-2). The reading (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_readiness.md`): IPMI connect (cmd 0x400) allocates a `ConnectRequest` from UMA zone `0xffffffff8277e228` (14.22 unslid, roughly 0x1C8 bytes), links it, drops its client ref, and sleeps in `conn_wait`; a concurrent disconnect (cmd 0x520) unlinks, wakes, and frees the request and its channel object while the connecting thread still holds a stale stack pointer. The four commands used (create 2, destroy 3, connect 0x400, disconnect 0x520) have no auth-ID check in the dispatcher.

A corrective audit (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`) downgraded the plan to a *conditional stale-pointer race candidate*: the second free is not established by the static path, timely same-zone reuse is not guaranteed by UMA, the earlier IPv6 cross-zone reclaim and list-unlink-write ideas were retracted, and the most likely outcome of the stale pointer is a `conn_finish` linked-bit assertion - a kernel panic, not a primitive. The plan estimates a 1 to 5 percent per-attempt win rate as a guess, not a measurement.

**Concurrency (stage 7c):** `conn_wait` sleeps with flags 0x3000 (no PCATCH), so a signal cannot interrupt it - the single-thread variant is dead. Real threads are mandatory. The repo's bench-proven methodology (`findings/kernel/worker_hijack_plan.md`, `findings/kernel/concurrency_options_ranked.md`) is to hijack a pre-existing WebKit Worker: walk the pthread list at `libk+0x6C218`, find a Worker by `stack_size == 0x80000`, lay a disconnect-ROP at `stack_base+0x7FDD8` using batch `store_rax` writes, then `worker.postMessage('go')` to make it return through the planted chain. `h5_readiness.md` confirms the write plumbing exists (the batch model can emit `pop rdi; mov [rdi], rax; ret`), but is explicit that the 14.00 bench never completed the step that actually issues a syscall from a hijacked Worker, that `kernel.js` is dead code not loaded by the live page, and that `thr_new` reachability from the retail 14.00 chain is itself untested (it works on the 14.00 bench but returns -1 in the 14.10 sandbox). `thr_new(455)` is the preferred alternative if a probe confirms it on retail 14.00.

### Stage 8 - kernel R/W delivery [I]

If the race ever yields two pointers into one `ConnectRequest` slot, the plan corrupts the connection-block pointer (`+0x68`) or ChannelBufCtrl pointer (`+0x70`) toward attacker-known memory and builds read/write through the IPv6 RTHDR / pipe-buffer bridge, which `findings/kernel/rw_candidates_1422_2026-12-04.md` is explicit is "not an independent vulnerability" - it needs an already-confirmed leak and corruption first, and read and write are separate proof obligations. The alternative delivery is the sysctl OID kind-flip (`POCs/09-sysctl-oid-krw-delivery.md`): flip a read-only OID's `oid_kind` high byte (0x80 to 0x70), repoint `oid_arg1`, and move 4 bytes per `sysctl` call. That doc is blunt that it is a delivery mechanism that consumes a corruption primitive it does not have, that the kind-flip in its own source is driven by an AIO submit_cmd waiter node (Relapse-style), not by H5, and that its enabling steps are marked "NOT YET IMPLEMENTED." Struct offsets come from `findings/kernel/verified_offsets_14.22.md` and are asserted, not measured, to carry to 14.00.

### Stage 10 - jailbreak [I] roadmap

With a hypothetical R/W and a base, `POCs/10-jailbreak-endgame-ucred.md` and `findings/kernel/jailbreak_endgame.md` describe a PID-hash walk (`pidhashtbl`, `proc+0xBC` == our PID, `proc+0xC0` chain), then 4 reads plus 9 writes: ucred `+0x04`/`+0x08` uid/ruid to 0, `+0x30` cr_prison to `prison0`, `+0x60`/`+0x68` Sony caps, `+0x58` authid, and filedesc `+0x08`/`+0x10` to `rootvnode`. The roadmap's own banner is "Nothing here has been run on a console." Offsets are 14.22; the thread credential copy (`td_ucred`) and Sony's MAC policy are flagged as unresolved caveats; success would be tethered only (Secure Boot re-verifies each boot).

## What this chain does NOT prove

- **Not run on hardware past code-execution.** The entry (stages 1 through 6) is demonstrated userland/browser work (mostly 14.10; 14.00 end-to-end code-exec externally reported). Every kernel stage (9, 7, 7c, 8, 10) is static analysis of a 14.22 dump and was never executed on a console or in an emulator. There is no committed capture for any of them.
- **No kernel read, no kernel write, no controlled corruption.** `findings/PROGRESS_AUDIT.md` scores demonstrated kernel read/write with every on-device verification check at 0 (0/4 verified read, 0/4 verified write, 0/2 kernel-vs-userland discrimination). `findings/STRATEGY.md` states kernel R/W is not demonstrated. The H5 double-free is not established by the static path.
- **Reachability is untested and gating.** Whether IPMI syscall 622 (and commands 2, 3, 0x400, 0x520) can even be issued from the WebKit/loader sandbox has never been checked on a console. The same is untested for the forge's `mmap`/`mprotect` path, the SGDT/SIDT instructions (UMIP), and `thr_new` on the retail 14.00 chain. If any of these is filtered or blocked, that sub-chain is a hard zero.
- **Panic / console-crash is the realistic outcome.** The dominant static failure mode at stage 7 is a `conn_finish` linked-bit assertion panic. A bad corruption, a stale slide, or a wrong 14.22-vs-14.00 offset at stages 8 or 10 is also a likely kernel panic. There is no measured win-rate, panic rate, or recovery record for any kernel stage.
- **Jailbreak not achieved.** uid=0, jail escape, and filesystem access are described, not reached. Stage 10's first precondition (a working kernel R/W) does not exist, and even a hypothetical success would be tethered only.
- **Offsets are 14.22 and inferred.** Every kernel address and struct offset is from the 14.22 static image and is asserted, not measured, to transfer to retail 14.00/14.10.

## Method and tools

- **Stages 1 through 6:** probes run against the researcher's own retail PS5 on an isolated LAN, captured via the host tooling and a beacon channel, dated captures retained; graded [M] only when the raw capture is committed, otherwise [R] (`POCs/METHODOLOGY.md`). The 14.00 end-to-end datapoint is externally attributed.
- **Stages 9, 7, 7c, 8, 10:** static reverse engineering only - Ghidra/IDA decompilation of the 14.22 (and 13.60) firmware images, FreeBSD symbol matching, and struct/offset derivation. No console or emulator was involved in producing the kernel-stage analysis.
- This is an offline documentation pass. It runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed docs already publish.

## Evidence (committed files, each graded)

- `POCs/README.md`, `POCs/METHODOLOGY.md`, `POCs/CHAIN.md` - the POC index, grading method, and the honest full-chain boundary statement. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` - stage 1. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2. [M]
- `POCs/03-userland-rip-control.md` - stage 3 (walk [M], redirect [R]).
- `POCs/04-native-exec-rop-syscalls.md` - stage 4, ring-3 only. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, presence not a read. [M]
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, 14.00 end-to-end externally attributed. [R] / [M]-in-repo
- `POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/h5_readiness.md` - stage 7 corruption and its downgrade; verified zone/field offsets; concurrency gap. [I]
- `findings/kernel/worker_hijack_plan.md`, `findings/kernel/concurrency_options_ranked.md` - stage 7c concurrency; methodology bench-proven on 14.00, syscall-from-worker not completed. [I] / methodology [R]
- `findings/kernel/insane_ideas_BANK_2026-12-07.md` (ideas #132, #207, #239) - stage 9 gadget forge and the mprotect/W^X reasoning. [I]
- `findings/kernel/af_route_leak_status.md`, `findings/kernel/kaslr_defeat_strategy.md` - stage 9 context. The AF_ROUTE `RTA_AUTHOR` over-read fires as a read-only per-boot slide leak on both firmwares (MotoSquid layout); issue #357 (accepted on master, commit 8c533757) supersedes `af_route_leak_status.md`'s "no kptr / dead" verdict, which holds only for the discarded-AUTHOR request that doc tested. [R] 14.00 / [M] 14.10 for the firing leak; the "no kptr" observation stays valid for the old discarded-AUTHOR request only.
- `POCs/09-sysctl-oid-krw-delivery.md`, `findings/kernel/sysctl_oid_krw_technique.md`, `findings/kernel/rw_candidates_1422_2026-12-04.md`, `findings/kernel/verified_offsets_14.22.md` - stage 8 R/W delivery and its hard dependency on a corruption primitive. [I]
- `POCs/08-aio-p9-2-submit-cmd-race.md`, `findings/kernel/aio_deep_analysis.md` - the fallback corruption candidate and the bug ranking placing H5 first. [I]
- `POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/jailbreak_endgame.md` - stage 10 roadmap, "nothing run on a console." [I]
- `findings/PROGRESS_AUDIT.md`, `findings/STRATEGY.md` - kernel R/W 0 on every on-device check; browser-only path; kernel R/W not demonstrated. [M-in-repo]

## Scope and limits

- **Bottom line:** this is a candidate composition, not a working or near-working exploit. The entry is demonstrated; the KASLR defeat, the corruption, the concurrency syscall, the R/W bridge, and the jailbreak are all unproven analysis, and the gating reachability question is untested.
- **No POC files exist for stages 7 through 10.** They link to `findings/kernel/` analysis docs because there is nothing demonstrated to document.
- Firmware identity for the on-device stages is as reported by the captured sessions; this is an offline documentation pass, not independent reproduction or firmware attestation. Kernel-stage offsets are 14.22 and are not shown to transfer to 14.00/14.10.
- Treat every kernel-stage claim here as a research lead to validate, not as a result.