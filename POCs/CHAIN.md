# CHAIN.md: the full intended WebKit-to-jailbreak chain, stage by stage

**Status: [ANALYSIS] - the kernel half of this chain is static analysis only, never run on a console. The userland/browser half is demonstrated on retail hardware (mostly 14.10; the 14.00 end-to-end code-exec run is externally reported), but does not reach kernel memory.**

This file is the single honest answer to one question: *is there a full, working jailbreak-chain proof-of-concept here?* The answer is **no**. What follows is the whole chain the project is trying to build, stage by stage, with one prominent line marking exactly where demonstrated work stops and static analysis begins. Each stage carries its grade and links to the committed file that backs it.

Grades, as used throughout this repo (see `POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Grading is deliberately conservative. Where a stage mixes grades, the weakest load-bearing part sets the headline.

## Summary

The chain is designed as: WebKit memory-safety bug to a userland read/leak, then userland instruction-pointer control, then native execution and syscalls, then a kernel memory-corruption primitive, then a kernel read/write delivery, then a KASLR defeat on the target firmware, and finally a credential/jail patch for a jailbreak.

Stages 1 through 6 are demonstrated userland and browser primitives plus attack-surface measurements, graded per the committed POCs. They do **not** compose into controlled kernel memory corruption. Everything from stage 7 onward (the kernel memory-corruption bug, the kernel read/write delivery, and the jailbreak patch) is **static analysis of a decompiled firmware kernel dump** and has not been run on a console. The one on-device exception is the retail-14.00 KASLR leak of stage 9: the AF_ROUTE `RTA_AUTHOR` read-only over-read does fire on hardware (14.00 [R], 14.10 [M]), but it yields a per-boot *slide*, not an absolute base, and still needs per-firmware RVAs to be usable. Per `findings/PROGRESS_AUDIT.md`, every on-device kernel read/write verification check is 0 (0/4 verified kernel read, 0/4 verified kernel write, 0/4 end-to-end), the chain is "assembled in code" but has no on-device end-to-end run, and the specific thing still missing is a kernel *read* at a known kernel address.

## What it (the analysis) establishes

- A map of the intended chain with a clear, defensible boundary between what has been shown on hardware and what has only been reasoned from decompilation.
- That the demonstrated portion is real: a script-readable WebKit heap-pointer disclosure, a WebProcess-side read/write channel, userland RIP control, native execution with real syscalls, and a per-boot KASLR base oracle - each with a committed POC and, where graded [M], a committed raw capture.
- That the kernel portion is a set of plausible, source-grounded exploitation *plans* (an IPMI double-free race, a sysctl OID kind-flip for kernel R/W, a ucred/rootvnode patch), with struct layouts and offsets taken from static decompilation of the 14.22 image and asserted-but-unconfirmed to carry to 14.00/14.10.
- That the retail-14.00 KASLR gate now has a working read-only per-boot slide leak, but still no absolute base: the AF_ROUTE `RTA_AUTHOR` over-read fires on both 14.00 ([R]) and 14.10 ([M]) in the MotoSquid layout, disclosing kernel-stack data as a per-boot slide. It is not a kernel read, and it does not by itself yield an absolute kernel base - turning the slide into usable absolute addresses still needs per-firmware RVAs that nobody in the repo holds.

## What this does NOT prove

- **Not demonstrated on hardware** for any kernel stage. The kernel bugs (stage 7+) were found by static analysis of a decompiled firmware kernel dump and were **never executed on a console**. Their bug mechanics, struct layouts, offsets, timing windows, and exploitation plans are all **[I] inferred**.
- **No working kernel read.** No kernel write. No controlled kernel memory corruption. `findings/PROGRESS_AUDIT.md` scores "Demonstrated 14.10 kernel read/write" at 0/10 with every sub-check at 0.
- **No jailbreak.** No privilege raise was achieved; the credential/jail patch (stage 10) is a roadmap, not a result.
- **Reachability is untested.** Whether the kernel bug's trigger syscall (for example the IPMI dispatcher) is even reachable from the WebKit/loader sandbox is **unknown** - the syscall may be filtered pre-dispatch. The IPMI plan itself flags this as untested.
- **Reliability is unknown.** No win-rate, no success/failure denominator, and no recovery record exist for any kernel stage. A race that is "designed" is not a race that has "landed."
- **Panic/console-crash is a real outcome.** The kernel plans involve double-frees and list-corruption paths whose failure mode on real hardware is a kernel panic, not a clean retry.
- Even the demonstrated userland stages (1 through 6) do **not** chain into kernel corruption on their own; `POCs/README.md` states plainly that they "do not yet compose into controlled kernel memory corruption."

None of the above should be read as "almost working." The chain stops at a hard boundary, described below.

## The chain, stage by stage

Each stage lists its grade and the committed file(s) that back it. "Demonstrated" means on-device with the grade shown; it never means kernel compromise.

### Stage 1 - FontFace UAF heap-pointer leak [M] (14.00 cross-firmware [R])
`FontFaceSet::load()` frees a `CSSFontFace`; a same-size `ArrayBuffer` reclaims the 192-byte chunk and the engine writes two live WebProcess-heap pointers into it at `+0x58`/`+0x68`, readable from script. This is a JavaScript-only userland address disclosure, not a kernel read. Cross-firmware confirmation on 14.00 is reported, not locally measured.
POC: `POCs/01-fontface-uaf-heap-leak.md`.

### Stage 2 - Canvas2D UAF in-process R/W channel [M]
A `getContext('2d')` reentrancy UAF (tracked as CVE-2026-43720) yields a bidirectional alias over Canvas2D transform/numeric fields. This is a WebProcess-side read/write channel only; it reads and writes no kernel memory, and (per the POC) does not even leak a heap pointer by itself because of DAZ float handling.
POC: `POCs/02-canvas-uaf-rw-primitive.md`.

### Stage 3 - Userland RIP control via forged vtable [M] walk / [R] redirect
The `CSSFontFace` UAF is reclaimed by an attacker buffer and a forged vtable is dispatched, redirecting the instruction pointer inside WebContent. The per-boot leak-and-walk is [M] locally and reproduced on a second board [R]; the controlled `0x41414141` redirect itself is a collaborator-bench result whose raw capture is not committed here, so it is graded **[R]**. Landing the redirect on a useful absolute address is still blocked on the text-base mechanism.
POC: `POCs/03-userland-rip-control.md`.

### Stage 4 - Native execution + ROP syscalls [M] (14.10 loader context)
From the loader's Lua context on 14.10, `thr_create(430)`/`thr_new(455)` start real ring-3 threads with attacker RIP/registers, and a child issues real BSD syscalls through the loader trampoline. These are **userland ring-3 syscall primitives only** - no privilege raise (CS masked to RPL 3, IOPL forced to 0), no kernel race has landed. Note this is the loader entry, distinct from the WebKit entry of stages 1 through 3.
POC: `POCs/04-native-exec-rop-syscalls.md`.

### Stage 5 - KASLR base oracle: presence, NOT a read [M] (14.10)
A SIGSEGV handler reads the x86 page-fault error code to classify kernel addresses as mapped/not-mapped, recovering the kernel image base, size, and per-boot slide. A read chain against those addresses left the sentinel intact for every kernel address: the supervisor bit is enforced, so this measures **presence, not content**. It is not a kernel read, and it is a 14.10 result.
POC: `POCs/05-kaslr-base-oracle.md`.

### Stage 6 - WebKit code-exec path on 14.00 [R] end-to-end / [M]-in-repo + [M] geometry
The tree carries a 14.00 userland code-execution path (galberik-derived), 14.00 offset/calibration files flagged calibrated, and a measured 14.00 CSSFontFace vtable base/slot geometry that matches 14.10. The **full end-to-end 14.00 run (`VERDICT 88` plus on-console notification) is externally attributed**, from an external tester running a pinned external commit with no local console contact - graded **[R]**, in-progress, not [M]. The absolute 14.00 image base and the byte-identity of the 14.00/14.10 WebKit segments remain unresolved.
POC: `POCs/06-webkit-codeexec-14.00.md`.

```
=====================================================================
   THE LINE
   Everything ABOVE is demonstrated userland / browser work
   (mostly 14.10; 14.00 end-to-end code-exec is externally reported).
   Everything BELOW is [ANALYSIS] only: static decompilation of a
   firmware kernel dump, NEVER run on a console. No kernel read,
   no kernel write, no corruption, no jailbreak has been shown.
=====================================================================
```

### Stage 7 - A kernel memory-corruption primitive (IPMI "H5" double-free) [I] - NOT demonstrated
The plan: the IPMI disconnect handler frees a `ConnectRequest` while a connecting thread still holds a raw pointer to it, a three-thread race reclaims the freed slot with a second request, and a stale pointer yields a double-free / type confusion that is leveraged into a corruption primitive. The bug, its struct layouts, its UMA zone, and the race sequence are **entirely from static decompilation** of the dump; the plan's own header reads "Static analysis only; nothing tested on console," and it explicitly notes the trigger syscall's reachability from the sandbox is untested. There is **no committed POC document** for this stage and nothing has been run.
Analysis file: `findings/kernel/ipmi_h5_exploitation_plan.md` [I].

### Stage 8 - Kernel R/W delivery (sysctl OID kind-flip) [I] - depends on Stage 7
The plan: use a corruption primitive (the IPMI H5 double-free of stage 7, or the AIO submit_cmd waiter-node path the cited `sysctl_oid_krw_technique.md` actually describes - the two differ, and neither is demonstrated) to flip a read-only sysctl OID's `oid_kind` permission byte to writable, then overwrite `oid_arg1` to point at a chosen kernel address, then read/write 4 bytes at a time through ordinary `sysctl` calls. Offsets and the kind byte transition are taken from the static 14.22 analysis and *asserted* to carry to 14.00. This has a hard dependency on stage 7, which is not demonstrated, so this stage is purely a design.
Analysis file: `findings/kernel/sysctl_oid_krw_technique.md` [I].

### Stage 9 - KASLR defeat on retail 14.00 - read-only per-boot slide leak [R] 14.00 / [M] 14.10, no absolute base
The chain needs a kernel base on retail 14.00. There is now a working read-only leak that yields a per-boot slide: the AF_ROUTE `RTA_AUTHOR` over-read **fires on both 14.00 and 14.10** as a read-only kernel-stack disclosure, in MotoSquid's `payload.probe25.js` layout (`rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, `RTA_DST` `sa_len=0x58` AF_INET/127.0.0.1, `RTA_AUTHOR` `sa_len=0xff` AF_INET6). The one load-bearing field is the oversized `RTA_DST` `sa_len=0x58`: it drives the copy past the end of the request so the AUTHOR region reflects kernel-stack data; without it the AUTHOR is discarded (that discarded-AUTHOR request is the old "dead" recipe). The reply is ~456 bytes with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and carries kernel pointers at ~4 sites, with cross-check structure across boots (identical low16, consistent deltas). On 14.00 the firing is externally reported (sanechkin79, 5 cold boots), graded **[R]**; on 14.10 it is measured on the project bench (4 boots, raw host beacons), graded **[M]**. Note that CVE-2026-3038 is a *different* bug - the PF_ROUTE stack **overflow** - which may indeed be patched on 14.00; it must not be conflated with this read-only `RTA_AUTHOR` over-read, and "CVE-2026-3038 patched" is not evidence that the read-only leak is dead. What this leak gives is a per-boot **slide**, not an absolute base: it is not a kernel read, not a kernel write, not corruption, not a jailbreak. Turning the slide into usable absolute addresses still needs a per-firmware RVA mapping onto the 14.22 offset table that nobody in the repo holds. So retail-14.00 KASLR is **not** unsolved and **not** fully solved: the read-only slide leak works, and the per-firmware RVA mapping is the remaining gap. The stage-5 fault-code oracle separately recovers a base, but it is a 14.10 result and measures presence, not content.
Analysis files: `findings/kernel/af_route_leak_status.md` (2026-12-01; its "no kptr / dead" verdict is now **superseded** for the MotoSquid layout by issue #357, accepted on master as commit `8c533757` and independently re-verified in PR #365 - five 14.00 boots, 37/37 asserts; the doc's result holds only for the discarded-AUTHOR request it tested), `findings/state/STATUS.md` (CVE-2026-3038, the distinct PF_ROUTE stack overflow, assessed patched on 14.00).

### Stage 10 - Jailbreak endgame: ucred / rootvnode patch [I] - roadmap
The plan: with a kernel R/W (stage 8) and a base (stage 9), walk to the process's `ucred`, zero the uid/ruid, point `cr_prison` at `prison0`, set the Sony capability words, and repoint the filedesc root to `rootvnode`. Every offset is from the static 14.22 decompilation; the document's own header says "Offline roadmap. Nothing here has been run on a console." There is **no committed POC** and no on-device result.
Analysis file: `findings/kernel/jailbreak_endgame.md` [I].

## Exploitation plan (as analyzed)

The intended control flow, as already written up in the cited committed docs (summarized here, not re-authored):

1. Enter via WebKit (stages 1 through 3) or the loader (stage 4) and obtain userland execution.
2. Reach the kernel bug's trigger from the sandbox - **untested**; the syscall may be filtered pre-dispatch (stage 7).
3. Win the IPMI disconnect-vs-connect race to produce a double-free / type confusion (stage 7, [I]).
4. Convert the corruption into a 4-byte sysctl read/write primitive via the OID kind-flip (stage 8, [I]).
5. Defeat KASLR on the live console - a read-only per-boot slide leak is available (AF_ROUTE `RTA_AUTHOR`, [R] on 14.00 / [M] on 14.10, MotoSquid layout), but converting the slide into usable absolute addresses still needs per-firmware RVAs (stage 9).
6. Patch `ucred`/filedesc to escape the sandbox and jail (stage 10, [I] roadmap).

Steps 3, 4, and 6 are a paper design, and step 5 now has a working read-only slide leak but not yet the per-firmware RVA mapping to use it. The transition from step 2 to step 3 is the dividing line above.

## Method & tools

- **Userland/browser stages (1 through 6):** probes run against the researcher's own retail PS5 on an isolated LAN, delivered via the host tooling and a beacon channel, with dated raw captures retained (`POCs/METHODOLOGY.md`). On-device results are graded [M] only when the raw capture is committed here; otherwise [R].
- **Kernel stages (7 through 10):** **static reverse engineering only** - Ghidra/IDA decompilation of the firmware kernel image (13.60 and 14.22), FreeBSD symbol matching, and struct/offset derivation. No console was contacted for these stages, and no function-level emulation result is presented as on-device behavior. All conclusions here are **[I] inferred** from the dump.
- This document is an offline documentation pass; it runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed docs already publish.

## Evidence (committed files, each graded)

- `POCs/README.md` - the POC index and the honest chain-status statement that stages 1 through 5 do not yet compose into kernel corruption and every on-device kernel-R/W check is 0. [M-in-repo]
- `POCs/METHODOLOGY.md` - how results are produced and graded. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` - stage 1, FontFace UAF heap-pointer disclosure. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2, Canvas2D in-process R/W channel. [M]
- `POCs/03-userland-rip-control.md` - stage 3, userland RIP control (walk [M], redirect [R]). [M]/[R]
- `POCs/04-native-exec-rop-syscalls.md` - stage 4, native execution + ROP syscalls, ring-3 only. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, per-boot KASLR base oracle (presence, not a read). [M]
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, 14.00 code-exec path; end-to-end externally attributed. [R] / [M]-in-repo
- `findings/kernel/ipmi_h5_exploitation_plan.md` - stage 7, IPMI H5 double-free plan; "Static analysis only, nothing tested on console." [I]
- `findings/kernel/sysctl_oid_krw_technique.md` - stage 8, sysctl OID kind-flip R/W plan. [I]
- `findings/kernel/af_route_leak_status.md` - stage 9, records a "no kptr" result for the *discarded-AUTHOR* request it tested (still valid for that request); **superseded** for the MotoSquid layout by issue #357 (master commit `8c533757`, re-verified in PR #365 - five 14.00 boots, 37/37 asserts), under which the AF_ROUTE `RTA_AUTHOR` over-read fires as a read-only kernel-stack slide leak on 14.00 [R] / 14.10 [M]. [I] / [M] for the on-device "no kptr" observation of the old request
- `findings/state/STATUS.md` - stage 9, CVE-2026-3038 (PF_ROUTE) assessed patched on 14.00. [R]
- `findings/kernel/jailbreak_endgame.md` - stage 10, ucred/rootvnode patch roadmap; "Nothing here has been run on a console." [I]
- `findings/PROGRESS_AUDIT.md` - the weighted rubric: kernel read/write 0/10 verified, complete chain not demonstrated end to end, "what is missing is a kernel read, not the base." [M-in-repo]
- `findings/STRATEGY.md` - the current position: Lua kernel surface exhausted, browser-only path, kernel R/W not demonstrated. [M-in-repo]

## Scope & limits

- **The honest bottom line:** there is no full jailbreak-chain POC. Stages 1 through 6 are demonstrated userland/browser primitives (mostly on 14.10; 14.00 end-to-end code-exec is externally reported). Stages 7 through 10 are static-analysis plans that have never run on a console.
- **Stages 7 through 10 are static analysis, not demonstrated POCs.** They are written up as `[I]` analysis documents (`POCs/07-ipmi-h5-double-free.md`, `POCs/08-aio-p9-2-submit-cmd-race.md`, `POCs/09-sysctl-oid-krw-delivery.md`, `POCs/10-jailbreak-endgame-ucred.md`) and are backed by the `findings/kernel/` decompilation docs - there is nothing demonstrated on hardware to document. Do not read the stage numbering as implying ten demonstrated exploits; only `POCs/01` through `POCs/06` are demonstrated, and `07` through `10` are analysis of static leads.
- **The missing piece is a kernel read at a known kernel address.** The base is measured on 14.10 (presence, not content); reading memory at a known kernel address is not done on any firmware. On retail 14.00 a read-only per-boot slide leak is available (AF_ROUTE `RTA_AUTHOR`, stage 9), but it is a slide rather than an absolute base and still needs per-firmware RVAs to be usable.
- **Reachability, reliability, and recovery are all unmeasured** for the kernel stages. Panic is a realistic outcome of attempting them.
- Firmware identity for the on-device stages is as reported by the captured sessions; this is an offline documentation pass, not independent reproduction or firmware attestation. Kernel-stage offsets are from the 14.22 image and are asserted, not confirmed, to transfer to 14.00/14.10.
- No runnable exploit, new offsets, or shellcode are introduced here beyond what the cited committed documents already publish.