# FULL CHAIN 02: thr_new(14.00) -> IPMI H5 double-free -> sysctl OID R/W (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE. This is one proposed composition of the project's primitives, not a working exploit. Stages 1 through 6 are demonstrated userland/browser work (mostly on retail 14.10; the 14.00 end-to-end code-exec run is externally reported). EVERY kernel stage of this chain - the IPMI H5 corruption, the KASLR defeat on retail 14.00, the sysctl OID read/write, and the jailbreak patch - is static analysis of a decompiled 14.22 firmware dump and has NEVER been run on a console. No kernel read, no kernel write, no controlled corruption, and no jailbreak has been shown.**

Grades, as used throughout this repo (see `POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Where a stage mixes grades, the weakest load-bearing part sets the headline. The kernel half of this chain is uniformly **[I]**.

---

## ODDS BOX

```
=====================================================================
  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~5%
  (conditional: if syscall 622 is NOT reachable from the sandbox,
   or thr_new fails on the retail-14.00 chain, the odds are ~0%)

  One-line reasoning: no kernel read, write, or corruption has ever
  been demonstrated on any firmware; this chain is a conjunction of
  several untested or unproven steps, and the most-analyzed step (H5)
  is assessed to most likely PANIC the console rather than yield a
  clean double-free.

  SINGLE BIGGEST BLOCKER: there is no demonstrated second free and no
  demonstrated R/W bridge. On real hardware the dominant H5 outcome is
  a conn_finish linked-bit-assertion PANIC (crash/reboot), not a usable
  double-free - compounded by untested syscall-622 reachability from
  the sandbox and untested thr_new on the retail-14.00 galberik chain.
=====================================================================
```

Why well under 50 percent, stated plainly: the repository's own progress audit scores demonstrated kernel read/write at 0/10 with every on-device verification check at 0, and the complete-chain gate has no end-to-end run (`findings/PROGRESS_AUDIT.md`). An exploit that has never produced a single kernel read or write, and whose corruption step is assessed more likely to crash than to succeed, cannot honestly be rated a coin flip. The 5 percent is an editorial judgement of the joint probability that every untested link happens to hold.

---

## The composition

This candidate stitches together four pieces, each already written up in the cited committed docs. It introduces no new offsets, shellcode, or runnable exploit code.

- **Entry / execution:** WebKit on 14.00 (galberik-derived) to userland read + RIP control + ROP syscalls (stages 1 through 6, demonstrated).
- **Concurrency:** raw `thr_new(455)` with a stack-pivot start function (Approach 2 of `findings/kernel/thread_creation_alternatives.md`), to run two to three real threads. Bench notes report `thr_new` works on 14.00 while it returns -1 in the 14.10 WebKit sandbox; this is UNTESTED on the retail-14.00 galberik chain (`findings/kernel/concurrency_options_ranked.md`, `findings/kernel/h5_readiness.md`). [I]
- **Corruption:** IPMI H5 - a disconnect (cmd `0x520`) versus connect (cmd `0x400`) double-free/UAF of a roughly `0x1C8`-byte `ConnectRequest` in UMA zone `...e228`, syscall 622, with no auth gate on cmds `2`/`3`/`0x400`/`0x520` (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/h5_readiness.md`). [I]
- **KASLR + R/W delivery:** bootstrap the kernel base from the H5 confusion itself (read heap pointers at `+0x68`/`+0x70`, then walk to a text-bearing object), then build read/write. Note the composition gap below. [I]

---

## Stage-by-stage table

| Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|
| 1. FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it; engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, readable from script | [M] 14.10 / [R] 14.00 | Demonstrated (userland disclosure, not a kernel read) |
| 2. Canvas2D UAF R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720); bidirectional alias over Canvas2D numeric fields; no pointer leak by itself (DAZ zeroes it) | [M] 14.10 | Demonstrated (WebProcess-side only) |
| 3. Userland RIP control | `CSSFontFace` UAF reclaimed by attacker buffer; forged vtable dispatch redirects RIP in WebContent | [M] walk / [R] redirect | Demonstrated (userland only) |
| 4. Native exec + ROP syscalls | `thr_create`/`thr_new` real ring-3 threads; child issues BSD syscalls via trampoline; `fcall_with_rax` | [M] 14.10 loader | Demonstrated (ring-3 syscalls only, no privilege raise) |
| 5. KASLR base oracle | SIGSEGV fault-code oracle recovers kernel image base/size/slide per boot | [M] 14.10 | Demonstrated (presence, NOT a read; 14.10 only) |
| 6. WebKit code-exec on 14.00 | galberik-derived path; calibrated 14.00 offsets; measured vtable geometry matching 14.10; `VERDICT 88` plus on-console notification externally attributed | [R] end-to-end / [M]-in-repo + [M] geometry | Demonstrated (14.00 end-to-end externally reported) |
| ===== **THE LINE - everything below is [I] static analysis, NEVER run on a console** ===== | | | |
| 7. Concurrency: raw `thr_new` + stack pivot | `thr_new(455)` with a `pop rsp`-style start function to spawn worker threads A (sleeps in `conn_wait`), B (disconnect), C (re-connect) | [I] | Analysis only; `thr_new` untested on retail-14.00 chain, blocked on 14.10 |
| 8. Corruption: IPMI H5 double-free | disconnect `0x520` vs connect `0x400` frees a `ConnectRequest` the connecting thread still points to; re-connect reclaims the slot; stale pointer -> hoped double-free/type confusion | [I] | Analysis only; second free NOT established, dominant outcome is PANIC |
| 9. KASLR on retail 14.00 from the confusion | read kernel heap pointers in the overlapped `ConnectRequest` (`+0x68`/`+0x70`), walk heap to a vtable/fptr-bearing object to derive kbase | [I] | Analysis only; a standalone read-only per-boot SLIDE leak IS available (AF_ROUTE `RTA_AUTHOR`, [R] 14.00 / [M] 14.10, MotoSquid layout) but yields a slide not absolute addresses; this H5 heap-to-text walk is still undesigned |
| 10. R/W delivery: sysctl OID kind-flip | flip `oid_kind` `0x80`->`0x70`, redirect `oid_arg1`, 4-byte sysctl kread/kwrite | [I] | Analysis only; the cited technique is AIO-driven, not H5 (see gap) |
| 11. Jailbreak: ucred / rootvnode patch | walk `pidhashtbl` to our proc, patch `ucred` uid/ruid/prison/caps/authid, repoint filedesc root to `rootvnode` | [I] | Analysis only; roadmap predicated on a primitive that does not exist |

Stages 1 through 6 are the same demonstrated primitives indexed in `POCs/README.md`. Stages 7 through 11 have **no POC files**; they link to `findings/kernel/` analysis docs because there is nothing demonstrated to document.

---

## The composition gap you must not gloss over

The headline name says "IPMI H5 -> sysctl OID R/W," but the two cited docs do not actually connect. The sysctl OID kind-flip in `findings/kernel/sysctl_oid_krw_technique.md` flips `oid_kind` and overwrites `oid_arg1` by driving **AIO `submit_cmd(669)` waiter nodes** (a Relapse-style increment primitive), **not** by using the IPMI H5 confusion. So an H5-based chain cannot simply "use" that doc's R/W: it would instead have to build the IPv6-RTHDR or pipe-buffer bridge on top of the confusion, and `findings/kernel/rw_candidates_1422_2026-12-04.md` is explicit that that bridge is "**not an independent vulnerability**" and "requires an already confirmed pointer leak and controlled corruption." Neither bridge has been demonstrated, and neither has even been designed to a concrete primitive (`POCs/07-ipmi-h5-double-free.md`, step 4: "No part of step 4 is designed to the point of a concrete primitive"). This chain therefore has a seam between stage 8 and stage 10 that is pure paper.

---

## What this chain does NOT prove

This is the load-bearing section. Read it before quoting anything above.

- **Not run on hardware past code-exec.** The last on-device fact in this chain is userland code execution (stage 6, externally reported on 14.00; demonstrated on 14.10 for stages 1 through 5). Every kernel step - concurrency bring-up, the H5 race, the KASLR bootstrap, the R/W delivery, and the ucred patch - was produced by static decompilation of the 14.22 image and **never executed on a console** (`POCs/CHAIN.md`, `POCs/07-ipmi-h5-double-free.md`, `POCs/10-jailbreak-endgame-ucred.md`). [I]
- **No kernel read, no kernel write, no controlled corruption shown.** The corrective audit states the dump "does not yet support a claim of stable double free, arbitrary kernel read, arbitrary kernel write, or applicability to 14.00/14.10" (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`). The progress rubric scores kernel R/W at 0/10 with every on-device check at 0 (`findings/PROGRESS_AUDIT.md`). [I]
- **Reachability is untested.** Whether syscall 622 and the specific IPMI commands `2`/`3`/`0x400`/`0x520` are even issuable from the WebKit/loader sandbox has never been checked on a console; the syscall may be filtered before dispatch. This is the plan's own open question #1 and a potential hard stop, not a detail (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`). The chain's odds are conditional on this gating step. [I]
- **Concurrency is unbuilt and may be blocked.** The race needs two to three real threads. `conn_wait` sleeps with flags `0x3000` (not PCATCH), so a signal cannot interrupt it and the single-thread signal variant is dead. `thr_new` works on the 14.00 bench per notes but returns -1 in the 14.10 sandbox, and it is untested on the retail-14.00 galberik chain; the batch harness is a single linear ROP chain that cannot run a two-thread race, and no worker thread-entry mechanism is built in the live load path (`findings/kernel/h5_readiness.md`, `findings/kernel/concurrency_options_ranked.md`). [I]
- **Panic / console-crash is the realistic outcome.** The H5 analysis names the `conn_finish` linked-bit assertion as the main risk and estimates a 1 to 5 percent per-attempt win rate; of the three possible outcomes when the waiter resumes, two are "no corruption" or "assert/panic," and only one is the hoped-for type confusion whose acceptance "is **not proven**" (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`). A panic crashes or reboots the console. [I]
- **KASLR on retail 14.00 is not a hard blocker, but it is not fully solved either.** A read-only per-boot SLIDE is available: the AF_ROUTE `RTM_GET` `RTA_AUTHOR` over-read fires on BOTH 14.00 and 14.10 as a read-only kernel-stack disclosure, using MotoSquid's `payload.probe25.js` layout (`rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, `RTA_DST` `sa_len=0x58` AF_INET `127.0.0.1`, `RTA_AUTHOR` `sa_len=0xff` AF_INET6). The oversized `RTA_DST` `sa_len=0x58` is the load-bearing detail: it runs the copy past the end of the request so the AUTHOR region reflects kernel stack data; the reply is ~456 bytes with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and carries kernel pointers at ~4 sites with identical low16 and consistent deltas across boots. This SUPERSEDES the earlier "dead" read in `findings/kernel/af_route_leak_status.md`: issue #357 (accepted on master, commit `8c533757`), re-verified in PR #365 (five 14.00 boots, 37/37 asserts), establishes the firing. That doc's "no kernel pointer" result holds only for the DISCARDED-AUTHOR request it tested (no oversized `RTA_DST`, so the AUTHOR sockaddr is discarded by `RTM_GET`), not for the MotoSquid layout. What this leak does NOT give: it is a SLIDE, not an absolute kernel base - turning the slide into usable absolute addresses still needs per-firmware RVAs that nobody in the repo holds; it is not a kernel read, not a write, not corruption, not a jailbreak. Do not conflate this read-only over-read with CVE-2026-3038, the DISTINCT PF_ROUTE stack OVERFLOW that may indeed be patched/assessed-patched on 14.00; a patched CVE-2026-3038 is not evidence that this read-only leak is dead. The stage-5 fault-code oracle is 14.10 and measures presence, not content. This chain as composed still derives KASLR from the H5 confusion firing first and then an undesigned heap-to-text walk (`findings/kernel/kaslr_defeat_strategy.md`); the AF_ROUTE slide leak is an available alternative that is still gated on the missing per-firmware RVA mapping. [R] 14.00 / [M] 14.10 for the leak; [I] for this chain's H5-derived KASLR.
- **Jailbreak not achieved.** The ucred/rootvnode patch is a roadmap whose step zero (a working kernel R/W) is unmet; every offset is 14.22 and inferred, writing a wrong offset into a live kernel does not fail cleanly, and even a hypothetical success is tethered (Secure Boot prevents persistence) (`POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/jailbreak_endgame.md`). [I]
- **14.22 dump, not 14.00/14.10.** All zone addresses, struct offsets, and globals come from the 14.22 image and are asserted, not confirmed, to carry to the live targets (`findings/kernel/h5_readiness.md`, `findings/kernel/sysctl_oid_krw_technique.md`). [I]

None of the above should be read as "almost working." The chain stops hard at THE LINE.

---

## The intended control flow (as analyzed, not re-authored)

1. Enter via WebKit on 14.00 and obtain userland execution, read, and RIP control (stages 1 through 6, demonstrated).
2. Reach the IPMI dispatcher from the sandbox - **UNTESTED**; syscall 622 may be filtered pre-dispatch (stage 7/8). [I]
3. Bring up concurrency with `thr_new` + a stack-pivot start function, spawning thread A (connect `0x400`, sleeps in non-interruptible `conn_wait`), thread B (disconnect `0x520`, frees the request), thread C (re-connect `0x400`, hopes to reclaim the freed zone slot). `thr_new` on the retail-14.00 chain is untested (stage 7). [I]
4. Win the race so thread A resumes on a stale pointer, aiming for a double-free / same-type confusion in zone `...e228`. The second free and the timely reuse are **not** established by the static path; the likeliest result is a panic (stage 8). [I]
5. Read the overlapped `ConnectRequest` fields `+0x68`/`+0x70` for kernel heap pointers, then walk to a text-bearing object to derive kbase (stage 9, undesigned). [I]
6. Build 4-byte kernel read/write - either via the sysctl OID kind-flip (which the cited doc actually drives with AIO waiter nodes, not H5) or via the IPv6-RTHDR / pipe-buffer bridge (an R/W construction, not a standalone bug, and not demonstrated) (stage 10, composition gap). [I]
7. Walk `pidhashtbl` to our proc and apply the ucred/filedesc patch for uid=0, jail escape, and filesystem access (stage 11, roadmap). [I]

Steps 3 through 7 are a paper design. The transition from step 2 to step 3 is THE LINE.

---

## Method and tools

- **Userland stages (1 through 6):** probes run against a retail PS5 on an isolated LAN, captured and graded per `POCs/METHODOLOGY.md`; on-device results are [M] only when a raw capture is committed, otherwise [R].
- **Kernel stages (7 through 11):** static reverse engineering only - decompilation of the firmware kernel image (13.60 and 14.22), FreeBSD symbol matching, and struct/offset derivation. No console was contacted for these stages. All conclusions are [I] inferred.
- This is an offline documentation pass. It runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed docs already publish.

---

## Evidence (committed files, each graded)

- `POCs/README.md` - POC index and honest chain-status statement. [M-in-repo]
- `POCs/METHODOLOGY.md` - how results are produced and graded. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` - stage 1, FontFace UAF heap-pointer disclosure. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2, Canvas2D in-process R/W channel. [M]
- `POCs/03-userland-rip-control.md` - stage 3, userland RIP control (walk [M], redirect [R]).
- `POCs/04-native-exec-rop-syscalls.md` - stage 4, native exec + ROP syscalls, ring-3 only. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, per-boot KASLR base oracle (presence, not a read). [M]
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, 14.00 code-exec path; end-to-end externally attributed. [R] / [M]-in-repo
- `POCs/07-ipmi-h5-double-free.md` - stage 8, IPMI H5 double-free POC; "static analysis only, never run on a console." [I]
- `POCs/08-aio-p9-2-submit-cmd-race.md` - the AIO `submit_cmd` fallback candidate, downgraded to static-only/unverified. [I]
- `POCs/09-sysctl-oid-krw-delivery.md` - the sysctl OID kind-flip R/W delivery POC. [I]
- `POCs/10-jailbreak-endgame-ucred.md` - stage 11, ucred/rootvnode patch roadmap; "nothing run." [I]
- `POCs/CHAIN.md` - the full intended chain with THE LINE between demonstrated and analysis. [I kernel half]
- `findings/kernel/ipmi_h5_exploitation_plan.md` - H5 bug sequence, `ConnectRequest` layout and zone, the 1-to-5 percent win-rate estimate, the panic failure mode, and the syscall-622 reachability open question. [I]
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit: three-outcome table, second free not established, cross-zone reclaim and unlink-write retracted, not shown to apply to 14.00/14.10. [I]
- `findings/kernel/h5_readiness.md` - verified 14.22 zone/global addresses and request offsets, and the architectural gaps (KASLR first, batch harness cannot run a two-thread race, `conn_wait` non-interruptible, `thr_new` reachability unconfirmed). [I]
- `findings/kernel/aio_deep_analysis.md` - the ranked bug table placing H5 first (HIGH exploitability, Medium reliability). [I]
- `findings/kernel/thread_creation_alternatives.md` - Approach 2 (`thr_new` + stack-pivot start function) and the ranked concurrency approaches. [I]
- `findings/kernel/concurrency_options_ranked.md` - `thr_new` works on 14.00, returns -1 on 14.10; signal-based race dead (non-PCATCH sleep). [I]
- `findings/kernel/sysctl_oid_krw_technique.md` - the OID kind-flip R/W, driven by AIO `submit_cmd(669)` waiter nodes (not H5). [I]
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - the IPv6/pipe bridge is "not an independent vulnerability"; needs a confirmed pointer leak and controlled corruption first. [I]
- `findings/kernel/kaslr_defeat_strategy.md` - KASLR integrated into the exploit; heap-pointer leak from the confusion, then a walk to a text pointer. [I]
- `findings/kernel/af_route_leak_status.md` (2026-12-01) - tested a DISCARDED-AUTHOR request (no oversized `RTA_DST`) that does not leak; its "no kernel pointer" result holds for THAT request only. SUPERSEDED for the MotoSquid layout by issue #357 (accepted on master, commit `8c533757`) and re-verified in PR #365: the AF_ROUTE `RTA_AUTHOR` over-read DOES fire read-only on both 14.00 and 14.10. [R] 14.00 / [M] 14.10 for the firing; [M] for that doc's own "no kptr" observation on its discarded-AUTHOR request.
- `findings/kernel/jailbreak_endgame.md` - ucred/rootvnode patch offsets and plan; "nothing here has been run on a console." [I]
- `findings/PROGRESS_AUDIT.md` - the weighted rubric: kernel read/write 0/10 verified, complete chain with no end-to-end run, "what is missing is a kernel read, not the base." [M-in-repo]

---

## Scope and limits

- **The honest bottom line:** this is a candidate composition, not a working or near-working exploit. Stages 1 through 6 are demonstrated userland/browser primitives (mostly on 14.10; 14.00 end-to-end code-exec externally reported). Stages 7 through 11 are static-analysis plans that have never run on a console, and the stage 8-to-stage 10 seam is not even designed to a concrete primitive.
- **No POC files exist for stages 7 through 11** beyond the component analysis docs linked above. Do not read the stage numbering as implying demonstrated work past stage 6.
- **The missing piece is a kernel read at a known kernel address.** It is not done on any firmware. The per-boot slide itself is not the blocker: a read-only slide leak is available on both firmwares (AF_ROUTE `RTA_AUTHOR`, [R] 14.00 / [M] 14.10, MotoSquid layout); what is still missing is the per-firmware RVA mapping to turn that slide into usable absolute addresses, on top of the absent kernel read.
- **Reachability, reliability, and recovery are all unmeasured** for the kernel stages, and a kernel-assertion panic is the realistic outcome of attempting them.
- Firmware identity for the on-device stages is as reported by the captured sessions; this is an offline documentation pass, not independent reproduction or firmware attestation. Kernel-stage offsets are from the 14.22 image and are asserted, not confirmed, to transfer to 14.00/14.10.