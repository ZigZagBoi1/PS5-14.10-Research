# FULL CHAIN 06: Loader-entry native threads -> IPMI H5 / AIO (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE. Stages 1 through 6 are demonstrated userland / browser work (mostly on retail 14.10; the 14.00 end-to-end code-execution run is externally reported, not locally measured). The kernel memory-corruption primitive, the kernel read/write delivery, and the jailbreak patch are static analysis of a decompiled firmware kernel dump and have NEVER been run on a console. The one on-console kernel-side exception is the retail-14.00 KASLR input: a read-only AF_ROUTE RTA_AUTHOR stack leak that fires on 14.00 ([R]) and 14.10 ([M]) and yields a per-boot slide only - not an absolute base, and not a kernel read, write, or corruption. No kernel read, no kernel write, no controlled corruption, and no jailbreak has been shown by this chain.**

This document assembles one specific candidate chain from the already-committed component POCs and findings. It introduces no new offsets, no shellcode, and no runnable exploit; it only summarizes and cites work that is already in the repository. The idea it tests is narrow: take the one place where real concurrent threads are actually demonstrated (the loader entry of `POCs/04-native-exec-rop-syscalls.md`) and feed it into the primary kernel-bug candidate (IPMI H5, `POCs/07-ipmi-h5-double-free.md`), with the AIO P9-2 path (`POCs/08-aio-p9-2-submit-cmd-race.md`) as a fallback. The honest result of writing it out is that moving the concurrency problem to "solved" does not move the chain much, because the kernel half is blocked at steps earlier than concurrency.

## Grades

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

Grading is conservative. Where a stage mixes grades, the weakest load-bearing part sets the headline.

```
+-------------------------------------------------------------------+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~3%                 |
|                                                                   |
|  Reasoning: concurrency is the only near-solved piece, and even   |
|  that is [M] only on the 14.10 LOADER, not on the retail-14.00    |
|  target. Every kernel gate past code-exec is open, no kernel R/W  |
|  has ever been demonstrated on any firmware, and BOTH candidate   |
|  bugs for this chain are REPORTED BLOCKED on a live 14.00 console. |
|                                                                   |
|  Odds are conditional: they assume syscall 622 / the AIO path are |
|  reachable from the chosen sandbox (reported reachable on 14.00,  |
|  [R]) AND that the reported race-precondition blockers can be     |
|  overcome, which has not been shown.                              |
|                                                                   |
|  SINGLE BIGGEST BLOCKER: the race never starts. On live 14.00 the |
|  IPMI connect does not enter conn_wait without an initialized     |
|  IPMI server, and server creation (cmd 0) is auth-gated (returns  |
|  0x4E). AIO cancel/delete return -1 for submitted groups. Real    |
|  threads solve a problem this chain is no longer gated on.        |
+-------------------------------------------------------------------+
```

## What this chain is

The chain is: WebKit (or loader) userland execution -> real concurrent threads -> an IPMI or AIO kernel memory-corruption primitive -> a kernel read/write delivery (sysctl OID kind-flip or an IPv6/pipe bridge) -> a retail-14.00 KASLR defeat -> a ucred/rootvnode patch for a jailbreak. The intended end-to-end map and its honest boundary are already written in `POCs/CHAIN.md`; this document is that map re-cut for one concurrency choice.

The distinguishing choice here is the **entry and concurrency substrate**. The standard chain (`POCs/CHAIN.md`, stages 1 through 3) enters through WebKit, where new-thread creation is reported blocked from the sandbox on 14.10 (`findings/kernel/concurrency_options_ranked.md`). This candidate instead uses the loader entry of `POCs/04-native-exec-rop-syscalls.md`, where `thr_create(430)` and `thr_new(455)` are **measured [M]** starting real ring-3 threads whose children issue real BSD syscalls. That is the only place in the repo where multi-thread concurrency is demonstrated, which is why it is the best available race substrate.

## The chain, stage by stage

Each stage lists its grade and the committed file that backs it. "Demonstrated" means on-device at the grade shown; it never means kernel compromise.

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it; engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, readable from script | [M] / 14.00 cross-firmware [R] | Demonstrated userland (`POCs/01-fontface-uaf-heap-leak.md`) |
| 2 | Canvas2D UAF in-process R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720); bidirectional alias over Canvas2D numeric fields; no kernel memory, no pointer leak (DAZ zeroes it) | [M] | Demonstrated userland (`POCs/02-canvas-uaf-rw-primitive.md`) |
| 3 | Userland RIP control | Reclaimed `CSSFontFace` + forged vtable dispatch redirects the instruction pointer inside WebContent | [M] walk / [R] redirect | Demonstrated userland (`POCs/03-userland-rip-control.md`) |
| 4 | Native exec + ROP syscalls (concurrency substrate) | Loader Lua context: `thr_create`/`thr_new` start real ring-3 threads with attacker RIP/regs; children run real BSD syscalls via the trampoline; `fcall_with_rax` | [M] (14.10 loader) | Demonstrated userland, ring-3 only (`POCs/04-native-exec-rop-syscalls.md`) |
| 5 | KASLR base oracle | SIGSEGV handler reads the x86 page-fault error code to classify kernel addresses; recovers image base + size + per-boot slide. Presence, NOT a read | [M] (14.10) | Demonstrated presence-only (`POCs/05-kaslr-base-oracle.md`) |
| 6 | WebKit code-exec path on 14.00 | galberik-derived userland code-exec; 14.00 offset/calibration files; measured 14.00 vtable base/slot geometry matching 14.10 | [R] end-to-end / [M]-in-repo + [M] geometry | Userland path; full 14.00 run externally reported (`POCs/06-webkit-codeexec-14.00.md`) |

```
=====================================================================
   THE LINE
   Everything ABOVE is demonstrated userland / browser work
   (mostly 14.10; the 14.00 end-to-end code-exec run is externally
   reported). Everything BELOW is [ANALYSIS] only: static
   decompilation of a firmware kernel dump, NEVER run on a console -
   with ONE exception, the stage-9 AF_ROUTE RTA_AUTHOR leak, which
   fires on-console ([R] 14.00 / [M] 14.10) but is read-only and
   yields a per-boot slide only. No kernel read, no kernel write, no
   corruption, no jailbreak has been shown by this chain.
=====================================================================
```

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 7 | Kernel corruption (IPMI H5 double-free) | disconnect (cmd `0x520`) frees a `ConnectRequest` while a connecting thread (cmd `0x400`) still holds a raw pointer; a re-connect reclaims the slot; stale pointer -> hoped double-free / type confusion. ~0x1C8-byte UMA zone, no auth gate on the four commands | [I] static-only | ANALYSIS, never run (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md` as cited there) |
| 7b | Kernel corruption (AIO P9-2 fallback) | `aio_submit_cmd(669)` copyout-failure error path re-looks up a group ID and tears down the result without a NULL/identity check; UAF only if a different live group took the slot (3-bit generation must wrap) | [I] static-only, downgraded | ANALYSIS, never run (`POCs/08-aio-p9-2-submit-cmd-race.md`) |
| 8 | Kernel R/W delivery | sysctl OID kind-flip (`oid_kind` 0x80 -> 0x70, repoint `oid_arg1`, 4-byte sysctl kread/kwrite), or an IPv6 RTHDR / pipe-buffer bridge. Consumes a corruption primitive; is not one | [I] static-only | ANALYSIS, depends on stage 7 (`POCs/09-sysctl-oid-krw-delivery.md`) |
| 9 | KASLR defeat on retail 14.00 | a read-only per-boot slide is available: the AF_ROUTE RTA_AUTHOR kernel-stack over-read fires on both firmwares (MotoSquid `payload.probe25.js` layout) and discloses a per-boot slide with cross-check sites. It is a slide, not an absolute base, and still needs per-firmware RVAs to map onto the 14.22 offset table; the stage-5 fault oracle is a separate 14.10 presence measurement, not a content read | [R] 14.00 / [M] 14.10 (slide only) | Leak demonstrated; RVA mapping open (`findings/kernel/af_route_leak_status.md`, superseded for this layout by issue #357 / master `8c533757`, re-verified in PR #365) |
| 10 | Jailbreak endgame | with R/W + base: walk to `ucred`, zero uid/ruid, point `cr_prison` at `prison0`, set Sony caps, repoint filedesc root to `rootvnode` | [I] roadmap | ANALYSIS, never run (`POCs/10-jailbreak-endgame-ucred.md`) |

## Why this entry was chosen (the one near-solved piece)

The cross-chain unknown this candidate is designed to remove is "do we even have two threads running kernel code at once?" `findings/kernel/concurrency_options_ranked.md` ranks the options and records that `thr_new`, `fork`, and `rfork` are reported to return -1 from the WebKit sandbox on 14.10, and that the signal-only single-thread variant is dead because `conn_wait` sleeps with flags `0x3000` (no PCATCH) and cannot be interrupted by a signal. The loader entry sidesteps that: `POCs/04-native-exec-rop-syscalls.md` measures `thr_create`/`thr_new` starting real threads [M], with children issuing real syscalls [M], and up to 25 parked children held concurrently [M]. On 14.00 specifically, the live sessions in `findings/state/STATUS.md` report `thr_create(430)` working (child runs a custom ROP chain), while `thr_new(NULL,0)` crashes the chain - so a thread substrate exists on the target too, if built carefully.

As a backup to new-thread creation, `findings/kernel/worker_hijack_plan.md` documents hijacking a pre-existing WebKit Worker thread (0x80000-byte stacks found via `libk + 0x6C218`, run-loop return address at `stack_base + 0x7FDD8`, woken by `postMessage`). That methodology is bench-proven on 14.00, but the plan's own notes say the step that was never completed is "actually triggering a syscall from the hijacked worker" - so concurrency-via-hijack is also not finished to the point of a kernel syscall.

The honest consequence: even granting the concurrency substrate, the chain is gated earlier, in the kernel bug itself.

## The kernel half (analysis only, and reported blocked on 14.00)

Everything in this section is [I] from static decompilation of a 14.22 image, except the live-console observations explicitly marked [R] from `findings/state/STATUS.md`.

**IPMI H5 (stage 7).** The static reading (`POCs/07-ipmi-h5-double-free.md`) is a disconnect-vs-connect stale-pointer race on a `ConnectRequest` in a dedicated UMA zone, with a connection-state pointer at `+0x68` and a channel pointer at `+0x70`. A corrective in-repo audit (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`) walked the same functions and downgraded the plan to a "conditional stale-pointer race candidate": the second free is not established by the static path, timely same-zone reuse is not guaranteed by UMA behavior, the cross-zone reclaim and the list-unlink-as-arbitrary-write ideas were retracted, and the most likely outcome of the stale pointer is a kernel assertion (panic), not a primitive. `findings/kernel/h5_readiness.md` adds that the live batch harness is a single linear ROP chain that cannot run a two-thread race, that the thread-entry mechanism for a worker running its own chain is not built, and that KASLR is needed first.

The decisive live datapoint is in `findings/state/STATUS.md` (2026-12-05 console session): on 14.00 the IPMI commands are reachable - create (cmd 2) returns 0 and assigns client IDs, connect (cmd 0x400) returns -1 without crashing, disconnect (cmd 0x520) and destroy (cmd 3) behave as expected - but **the H5 race is reported BLOCKED**: connect does not enter `conn_wait` because the connection-block "initialized" state bit is not set, that bit is only set when an IPMI *server* connects, and server creation (cmd 0) is auth-gated (returns 0x4E from a ucred check). In other words, syscall-622 reachability is actually reported satisfied on 14.00, but the race window the whole plan depends on never opens from the sandbox. These are summary notes with no committed raw capture, so they are graded [R].

**AIO P9-2 (stage 7b).** `POCs/08-aio-p9-2-submit-cmd-race.md` is explicit that the exploitable "wrong-object teardown" reading is a hypothesis, downgraded on 2026-12-10 to "static-only, unverified": the conservative decompilation reads the same tail as same-object cleanup (a dangling identifier, not a use-after-free), and the wrong-object case needs a different live group in the freed slot after a 3-bit generation wrap. `findings/state/STATUS.md` reports the live-14.00 result directly: AIO init (670) and submit (669) return 0, but cancel (666) and delete (662) return -1 for groups created by submit, and the P9-2 error path, while reachable, performs its copyout before the queue step so the sequential path produced no dangling reference. The AIO race is reported BLOCKED [R], for a different reason than H5. `findings/kernel/rw_candidates_1422_2026-12-04.md` keeps P9-2 as an independent fallback whose gate ("prove the error path can reselect a different live object") is unmet, and notes NULL reselection may only panic.

**Kernel R/W delivery (stage 8).** `POCs/09-sysctl-oid-krw-delivery.md` describes the sysctl OID kind-flip as a *delivery* mechanism that consumes a corruption primitive it does not have: its own status list marks the kind-flip and the kread/kwrite steps "NOT YET IMPLEMENTED" and the enabling race "BUILT ... but NOT FIRED yet." The IPv6/pipe bridge (`findings/kernel/rw_candidates_1422_2026-12-04.md`) is likewise not an independent vulnerability; it requires an already-confirmed leak and a controlled corruption first, and read and write are separate proof obligations.

**KASLR on retail 14.00 (stage 9).** The earlier note `findings/kernel/af_route_leak_status.md` (2026-12-01) recorded a live 14.00 batch fire in which the AF_ROUTE socket/setsockopt/write/recvfrom sequence worked but the reply came back a clean ~200 bytes with no kernel pointer. That result stands, but only for the request it tested: its oversized AUTHOR sockaddr was discarded by RTM_GET, so there was nothing at the claimed offset to leak. Issue #357 (accepted on master, commit `8c533757`) supersedes that doc's "dead" verdict for a different request layout - MotoSquid's `payload.probe25.js` - and PR #365 independently re-verified it across five 14.00 cold boots (37/37 asserts). On that layout the AF_ROUTE RTA_AUTHOR over-read DOES fire on both 14.00 and 14.10 as a read-only kernel-stack disclosure. The firing request is `rtm_msglen=0x1f0`, `rtm_type=RTM_GET`, `rtm_addrs=0x41`, `RTA_DST sa_len=0x58` (AF_INET, 127.0.0.1), `RTA_AUTHOR sa_len=0xff` (AF_INET6); the oversized DST `sa_len=0x58` is the load-bearing field - it makes the copy run past the end of the request so the AUTHOR region reflects kernel stack data (without it the AUTHOR is discarded, which is exactly the old "dead" request). The ~456-byte reply comes back with `rtm_addrs=0x47` (the kernel sets the AUTHOR bit) and carries kernel pointers at ~4 sites. On 14.00 the firing is externally reported (sanechkin79, 5 cold boots) [R]; on 14.10 it is measured on the project bench (4 boots, raw host beacons) [M]; the "no kptr" result stays valid for the old discarded-AUTHOR request only.

What the leak gives is a per-boot slide with cross-check sites (identical low16 across boots, consistent deltas) - and nothing more. It is read-only: NOT a kernel read primitive, NOT a write, NOT corruption, NOT a jailbreak. It also does NOT yield an absolute kernel base by itself; turning the slide into usable absolute addresses still needs per-firmware RVAs that nobody in the repo holds. CVE-2026-3038 (the PF_ROUTE stack overflow) is a distinct vulnerability that may indeed be patched/assessed-patched on 14.00; it is not this read-only over-read, and its patch says nothing about the leak - do not cite it as evidence the leak is dead. The stage-5 fault oracle recovers a base too, but it is a separate 14.10 result that measures presence, not content (`POCs/05-kaslr-base-oracle.md`). So retail-14.00 KASLR is not unsolved: a working read-only per-boot slide is available on both firmwares; what is still missing is the per-firmware RVA mapping to turn that slide into usable absolute addresses.

**Jailbreak (stage 10).** `POCs/10-jailbreak-endgame-ucred.md` is a roadmap behind a kernel R/W that does not exist.

## What this chain does NOT prove

- **Not run on hardware past code-exec, with one exception.** The kernel corruption, R/W delivery, and jailbreak stages (7, 7b, 8, 10) are static analysis of a decompiled firmware dump and were never executed on a console by this chain. The exception is the stage-9 AF_ROUTE RTA_AUTHOR leak, which does fire on-console ([R] 14.00 / [M] 14.10) but is read-only and yields a per-boot slide only - not an absolute base and not a kernel read. The other on-device observations that exist are reported [R] and are blockers, not advances.
- **No kernel read, no kernel write, no controlled corruption.** None has been shown on any firmware. `findings/PROGRESS_AUDIT.md` scores demonstrated kernel read/write at 0/10 with every on-device verification sub-check at 0 (0/4 verified read, 0/4 verified write, 0/2 kernel-vs-userland distinction).
- **Reachability is only partly answered, and the part that is answered is a blocker.** Syscall 622 and the AIO submit path are reported reachable from the 14.00 sandbox, but the H5 race precondition (connect entering `conn_wait`) requires an IPMI server whose creation is auth-gated, and AIO cancel/delete return -1 - both reported BLOCKED [R].
- **Panic / console crash is a realistic outcome.** The H5 stale pointer most likely trips a linked-bit or list assertion; the AIO error path most likely hits a NULL dereference. Both mean a kernel panic, not a clean retry.
- **Jailbreak not achieved.** No privilege raise, no sandbox escape, no filesystem root. Stage 10 is a paper plan.
- **Cross-firmware mismatch is unresolved.** The concurrency substrate is [M] on the 14.10 loader; the code-exec target is 14.00 (externally reported); every kernel offset is from a 14.22 image and asserted, not shown, to transfer. These are three different builds.
- **Even the demonstrated stages do not compose into kernel corruption** on their own (`POCs/README.md`).

## Method and tools

- **Userland/browser stages (1 through 6):** probes run against a retail PS5 on an isolated LAN, delivered through the host tooling and a beacon/UDP channel, with dated raw captures retained; graded [M] only when the capture is committed, otherwise [R] (`POCs/METHODOLOGY.md`).
- **Kernel stages (7 through 10):** static reverse engineering only - Ghidra/IDA-class decompilation of the 14.22 (and 13.60) firmware kernel images, FreeBSD symbol matching, and struct/offset derivation. No console was contacted to produce these; all conclusions are [I]. The live-console notes cited from `findings/state/STATUS.md` are summary observations with no committed raw capture, graded [R].
- This is an offline documentation pass. It runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed documents already publish.

## Evidence (committed files, each graded)

- `POCs/CHAIN.md` - the full intended chain and its honest boundary. [M-in-repo]
- `POCs/README.md` - POC index; stages do not yet compose into kernel corruption; every on-device kernel-R/W check is 0. [M-in-repo]
- `POCs/METHODOLOGY.md` - how results are produced and graded. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` - stage 1. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2. [M]
- `POCs/03-userland-rip-control.md` - stage 3. [M] walk / [R] redirect
- `POCs/04-native-exec-rop-syscalls.md` - stage 4, the concurrency substrate; ring-3 only, no kernel race landed. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, base/slide presence, not a read. [M] (14.10)
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, 14.00 path; end-to-end externally reported. [R] / [M]-in-repo
- `POCs/07-ipmi-h5-double-free.md` - stage 7 primary; static-only, panic-dominant, reachability flagged. [I]
- `POCs/08-aio-p9-2-submit-cmd-race.md` - stage 7b fallback; downgraded to static-only/unverified. [I]
- `POCs/09-sysctl-oid-krw-delivery.md` - stage 8; delivery mechanism, kind-flip and kread/kwrite "NOT YET IMPLEMENTED." [I]
- `POCs/10-jailbreak-endgame-ucred.md` - stage 10; roadmap behind a nonexistent R/W. [I]
- `findings/kernel/concurrency_options_ranked.md` - thread-creation blocked on 14.10 WebKit; conn_wait non-interruptible; ranked substrates. [I] / [R]
- `findings/kernel/worker_hijack_plan.md` - pre-sandbox Worker-stack hijack; syscall-from-hijacked-worker not completed. [R] methodology
- `findings/kernel/h5_readiness.md` - verified zone/offsets and the architectural gaps (single-thread harness, unbuilt thread entry, KASLR first). [I]
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit: conditional stale-pointer race, no stable double-free, panic-dominant, not shown for 14.00/14.10. [I]
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - three tracks (H5, AIO P9-2, IPv6/pipe), each with an unmet gate. [I]
- `findings/kernel/af_route_leak_status.md` - earlier (2026-12-01) note: the discarded-AUTHOR request it tested carries no kernel pointer; that holds for that request only. Superseded for the MotoSquid `payload.probe25.js` layout by issue #357 (master `8c533757`), re-verified in PR #365 (5x 14.00 boots, 37/37): the AF_ROUTE RTA_AUTHOR over-read fires read-only on both firmwares and yields a per-boot slide. [R] 14.00 (sanechkin79, 5 boots) / [M] 14.10 (4 boots)
- `findings/state/STATUS.md` - live 14.00 sessions: IPMI H5 race BLOCKED (connect does not block, server creation auth-gated 0x4E); AIO cancel/delete return -1; PF_ROUTE patched; thr_create works, thr_new(NULL) crashes. [R]
- `findings/PROGRESS_AUDIT.md` - weighted rubric; kernel read/write 0/10 verified on device, no end-to-end run. [M-in-repo]

## Scope and limits

- The honest bottom line: this is a research chain, not a working or near-working jailbreak. Stages 1 through 6 are demonstrated userland/browser primitives (mostly 14.10; the 14.00 end-to-end code-exec run is externally reported). Stages 7, 7b, 8, and 10 are static-analysis plans never run on a console, and the two candidate kernel bugs are reported blocked on live 14.00; the one on-console kernel-side result is the stage-9 AF_ROUTE RTA_AUTHOR leak, which fires read-only ([R] 14.00 / [M] 14.10) and yields a per-boot slide only.
- No POC files exist for stages 7 through 10 as demonstrated results; they are linked to analysis documents because there is nothing on-device to document.
- The missing piece is a controlled corruption primitive and a kernel read at a known kernel address. Retail-14.00 KASLR is no longer a hard blocker: a read-only per-boot slide is available (AF_ROUTE RTA_AUTHOR leak, [R] on 14.00 / [M] on 14.10, MotoSquid layout). What is still missing on the KASLR axis is the per-firmware RVA mapping to turn that slide into usable absolute addresses - a co-blocker, not the dominant one.
- Reachability, reliability, and recovery are unmeasured for the kernel stages, and panic is a realistic first-attempt outcome.
- Firmware identity for on-device stages is as reported by the captured sessions; kernel-stage offsets are from the 14.22 image and are asserted, not confirmed, to transfer to 14.00/14.10. This chain spans three different builds.
- No runnable exploit, new offsets, or shellcode are introduced here beyond what the cited committed documents already publish.