# FULL CHAIN 10: AIO-entry-refcount-cancel666-sysctlflip (candidate, ends at jailbreak - kernel half is analysis)

**Status: CANDIDATE chain, not a jailbreak. Stages 1 through 6 are demonstrated userland/browser primitives (measured mostly on retail 14.10; the 14.00 end-to-end code-exec run is externally reported). EVERY kernel stage in this document - the AIO entry-refcount double-free, the concurrency to drive it, the retail-14.00 KASLR defeat, the cancel(666) sysctl kind-flip read/write, and the jailbreak patch - is [I] static analysis of a decompiled 14.22 firmware dump and has NEVER been run on a console. No kernel read, no kernel write, no controlled kernel corruption, and no privilege raise has been shown by this chain.**

Grades (see `POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from decompilation/static analysis, not observed.

Where a stage mixes grades, the weakest load-bearing part sets the headline.

---

```
+===================================================================+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~2%                 |
|                                                                   |
|  Reasoning: userland code-exec is real, but no kernel read or     |
|  write has ever been demonstrated on any firmware by this repo    |
|  (PROGRESS_AUDIT: 0/4 verified read, 0/4 verified write). This    |
|  specific chain is worse off than that baseline: the two syscalls |
|  it depends on are reported to FAIL on the 14.00 bench.           |
|                                                                   |
|  SINGLE BIGGEST BLOCKER: on the 14.00 bench, aio_multi_delete      |
|  (662) AND aio_multi_cancel (666) both return -1 for groups        |
|  created by submit (STATUS.md). This chain needs 662-delete for    |
|  the double-free trigger AND cancel(666) for the R/W delivery, so  |
|  BOTH of its load-bearing steps are reported unreachable from the  |
|  sandbox today. The 2% is conditional on those two syscalls        |
|  becoming reachable against submit-created groups, which current   |
|  on-bench evidence says they are not.                              |
+===================================================================+
```

This is a deliberately low number. Do not read it as "almost working." It is below the ideation estimate on purpose, because the gating steps are not merely untested (as with the IPMI H5 candidate) - they are reported to return -1 on the bench.

---

## What this candidate chain is

It stitches the repo's demonstrated userland entry to a *paper* kernel design built entirely from one corruption idea and one delivery idea:

- **Corruption:** an AIO entry-refcount double-free. The 0x58-byte `aio_entry` is freed down two paths that take *different* locks - the 662-delete path takes the aio-info mutex, while the completion worker takes only `lockmgr(entry+0x20)` - so there is no mutual exclusion on the shared entry and a concurrent free is argued possible (`findings/kernel/verified_offsets_14.22.md`, "Lock asymmetry (CONFIRMED - the entry refcount race)"). This is distinct from the P9-2 submit_cmd error-path idea in `POCs/08-aio-p9-2-submit-cmd-race.md`.
- **Concurrency:** a `thr_new` child runs the 663 blocked-read wait while the main thread sprays and deletes; closing the socketpair drives the completion-side free concurrently with the 662-delete (`findings/kernel/concurrency_options_ranked.md`, `POCs/04-native-exec-rop-syscalls.md`).
- **KASLR:** the fault-code oracle of `POCs/05-kaslr-base-oracle.md` for image base and per-boot slide (presence, not a read; a 14.10 result).
- **R/W delivery:** a single attacker-shaped 0x38-byte AIO waiter node whose cancel(666) completion decrements a caller-chosen kernel counter. Aimed at the high byte of a read-only sysctl OID's `oid_kind`, that decrement performs the kind-flip (`0x80...` to `0x70...`), after which `oid_arg1` is repointed and ordinary `sysctl` calls move 4 bytes at a time (`findings/kernel/verified_offsets_14.22.md` waiter-node layout, `findings/kernel/sysctl_oid_krw_technique.md`, `POCs/09-sysctl-oid-krw-delivery.md`).

It is the one candidate in the repo whose R/W delivery is specified end to end (cancel-666 decrement into the sysctl flip), and the 0x58 entry size matches a same-size reclaim. That is the whole reason to write it up - not evidence that it works.

## Stage-by-stage

Each row carries its grade and whether it is demonstrated on device or analysis only. "Demonstrated" never means kernel compromise.

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap-pointer leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it and two live WebProcess-heap pointers appear at +0x58/+0x68, readable from script (`POCs/01-fontface-uaf-heap-leak.md`) | [M] 14.10 / [R] 14.00 | Demonstrated (userland leak, not a kernel read) |
| 2 | Canvas2D UAF in-process R/W | `getContext('2d')` reentrancy UAF (CVE-2026-43720) aliases freed Canvas2D numeric fields; WebProcess-side only, no pointer leak by itself (`POCs/02-canvas-uaf-rw-primitive.md`) | [M] | Demonstrated (browser-side channel) |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by attacker buffer, forged vtable dispatched to redirect RIP in WebContent (`POCs/03-userland-rip-control.md`) | [M] walk / [R] redirect | Demonstrated (userland control) |
| 4 | Native exec + ROP syscalls | `thr_create(430)`/`thr_new(455)` start real ring-3 threads; a child issues BSD syscalls via the loader trampoline. Ring-3 only, CS masked to RPL 3, IOPL 0 (`POCs/04-native-exec-rop-syscalls.md`) | [M] 14.10 loader | Demonstrated (ring-3 syscalls, no kernel race landed) |
| 5 | KASLR base oracle | SIGSEGV handler reads the x86 page-fault error code to classify kernel addresses, recovering image base/size/slide. Presence, NOT a read - the sentinel survived every kernel address (`POCs/05-kaslr-base-oracle.md`) | [M] 14.10 | Demonstrated (base only, not content; 14.10) |
| 6 | WebKit code-exec on 14.00 | galberik-derived 14.00 userland code-exec path; 14.00 offsets/calibration and measured vtable geometry matching 14.10; full end-to-end `VERDICT 88` run is externally attributed (`POCs/06-webkit-codeexec-14.00.md`) | [R] end-to-end / [M]-in-repo + [M] geometry | Demonstrated userland (14.00 end-to-end externally reported) |

```
=====================================================================
   THE LINE
   Everything ABOVE is demonstrated userland / browser work
   (mostly 14.10; the 14.00 end-to-end code-exec run is externally
   reported). Everything BELOW is [ANALYSIS] only: static
   decompilation of a 14.22 firmware dump, NEVER run on a console.
   No kernel read, no kernel write, no corruption, no jailbreak.
=====================================================================
```

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 7 | Concurrency for the race | `thr_new` child parks on a 663 blocked read while the main thread sprays/deletes; socketpair close drives the completion free (`findings/kernel/concurrency_options_ranked.md`, `POCs/04-...`). `thr_create(430)` is the thread syscall reported working on the 14.00 bench; `thr_new(455)` crashes with NULL args on 14.00 (STATUS.md) and returns -1 on the 14.10 sandbox, so thr_new-on-14.00 is only an untested hypothesis (`findings/kernel/concurrency_options_ranked.md`) | [I] (design) / [R] (bench thr_create) | Analysis only |
| 8 | Kernel corruption: AIO entry-refcount double-free | 662-delete (aio-info mutex) vs completion worker (`lockmgr(entry+0x20)` only) on the shared 0x58 `aio_entry`; no mutual exclusion is argued to allow a concurrent double-free (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/aio_deep_analysis.md`) | [I] | Analysis only - never fired on a console |
| 9 | KASLR defeat on retail 14.00 | Image base/slide. The stage-5 fault-code oracle gives a base, but it is a 14.10 result and is presence-only; retail-14.00 base recovery is called out as an open problem in the repo (`POCs/CHAIN.md`, `findings/state/STATUS.md`) | [I] / open | Analysis only - unsolved on retail 14.00 |
| 10 | Kernel R/W delivery: cancel(666) decrement to sysctl kind-flip | A 0x38 waiter node with W+0x08 = `oid_kind`+3 fires an arbitrary decrement via cancel(666), flipping a read-only OID to writable; then repoint `oid_arg1` and read/write 4 bytes via `sysctl` (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/sysctl_oid_krw_technique.md`, `POCs/09-sysctl-oid-krw-delivery.md`) | [I] | Analysis only - "NOT YET IMPLEMENTED" |
| 11 | Jailbreak: ucred / rootvnode patch | With R/W: 4 reads + 9 writes to zero uid/ruid, point `cr_prison` at `prison0`, set Sony caps/authId, repoint filedesc root/cwd to `rootvnode` (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/jailbreak_endgame.md`, `POCs/10-jailbreak-endgame-ucred.md`) | [I] | Analysis only - "Nothing here has been run on a console" |

## What this chain does NOT prove

- **Not run on hardware past code-exec.** Stages 7 through 11 were derived by static decompilation of a 14.22 kernel dump and have never been executed on any console. Their bug mechanics, struct offsets, lock behavior, timing windows, and exploitation sequence are all [I] inferred.
- **No kernel read, no kernel write, no controlled corruption.** The AIO entry-refcount double-free has never been fired; the sysctl kind-flip and the kread/kwrite are listed as "NOT YET IMPLEMENTED" in `findings/kernel/sysctl_oid_krw_technique.md`. Repo-wide, `findings/PROGRESS_AUDIT.md` scores 0/4 verified kernel read, 0/4 verified kernel write, and 0/4 end-to-end, with every on-device verification check at 0.
- **Reachability is untested - and worse, the bench says it fails.** This chain needs 662-delete (trigger) and cancel(666) (delivery) to operate on submit-created AIO groups. `findings/state/STATUS.md` records that on the 14.00 bench `aio_multi_cancel` (666) and `aio_multi_delete` (662) both return -1 for groups created by submit ("Sony hardened AIO post-Relapse ... Cancel and delete can't find groups created by submit - likely credential-based state routing"). If that holds, both load-bearing steps are unreachable from the sandbox.
- **Concurrency is not established on retail 14.00.** `thr_create(430)` is reported working on the 14.00 bench; `thr_new(455)` crashes with NULL args on 14.00 (STATUS.md) and returns -1 on the 14.10 sandbox, and thr_new-on-14.00 is only an untested hypothesis. Neither has been shown to drive this race on a retail 14.00 chain (`findings/kernel/concurrency_options_ranked.md`).
- **KASLR is unsolved on retail 14.00.** The oracle base is a 14.10, presence-only result; the sysctl targets are unslid 14.22 RVAs that must be slid, and the repo flags retail-14.00 base recovery as open (`POCs/CHAIN.md`, `POCs/09-sysctl-oid-krw-delivery.md`).
- **Panic / console crash is the realistic outcome.** A double-free of a kernel zone object, plus flipping a permission byte and repointing a live OID data pointer, can corrupt kernel state. A reboot or crash is at least as likely as a clean primitive on a first attempt.
- **No jailbreak.** No privilege raise, no ucred patch, no sandbox escape has been achieved. Stage 11 is a roadmap, not a result.
- **The demonstrated stages do not compose into kernel corruption on their own** (`POCs/README.md`).

## The mechanism (as analyzed, [I])

**AIO entry (0x58) and the lock asymmetry.** From the submit_cmd allocation analysis the `aio_entry` is a 0x58-byte (128-class) object; related allocations include a 0x38 waiter and a 0x30 node (`findings/kernel/verified_offsets_14.22.md`). The 662-delete path serializes on the aio-info mutex; the completion worker (`aio_worker_entry2`) serializes only on `lockmgr(entry+0x20)`. Because these are different locks on the same entry, a delete and a completion can both reach a free of the 0x58 entry with no mutual exclusion - the argued double-free. The 0x58 size is what makes a same-size reclaim plausible.

**Driving it.** A child thread (via `thr_new`) issues a blocked 663 read so a completion is pending; the main thread deletes the group (662) while the child's socketpair is closed to force the completion free. The two frees are intended to overlap (`findings/kernel/concurrency_options_ranked.md`).

**Turning a decrement into R/W.** The 0x38 waiter-node layout documents a cancel(666) construction (`findings/kernel/verified_offsets_14.22.md`):

```
W+0x00 = kaddr of a known-zero cell   (so the *target < 1 gate passes)
W+0x08 = kaddr of the byte to decrement (e.g. oid_kind+3, flipping 0x80->0x70)
W+0x10 = kaddr of a valid lockable object (mutex at +0x18)
W+0x20 = 0xFFFFFFFF (state)
W+0x30 = 0 (terminate walk)
```

Aiming W+0x08 at a read-only sysctl OID's `oid_kind` high byte flips it writable; `oid_arg1` is then repointed and `sysctl` get/set moves 4 bytes at a time (`findings/kernel/sysctl_oid_krw_technique.md`, `POCs/09-sysctl-oid-krw-delivery.md`). This is the one documented construction in the repo that yields a clean small controlled write - but it depends on cancel(666) operating on the reclaimed entry, the very syscall the bench reports returning -1.

## Exploitation plan (as analyzed - a paper design, [I])

1. Enter via WebKit (stages 1 through 3) or the loader (stage 4); reach userland code-exec on 14.00 (stage 6).
2. Create a `thr_new` child and park it on a 663 blocked read - **untested on the retail 14.00 chain; thr_new is -1 on 14.10.**
3. Submit an AIO group, then race 662-delete against the socketpair-close completion to double-free the 0x58 entry - **662 is reported -1 for submit groups on 14.00; the double-free itself is static-only.**
4. Reclaim the freed slot with a same-size 0x58 object you control.
5. Recover the kernel base - **unsolved on retail 14.00.**
6. Fire cancel(666) with the 0x38 waiter node to decrement `oid_kind`+3, flipping a read-only OID writable - **666 is reported -1 for submit groups on 14.00.**
7. Repoint `oid_arg1`; read/write via `sysctl`.
8. Apply the 13-operation ucred/rootvnode patch (`findings/kernel/jailbreak_endgame.md`).

Steps 2 through 8 are a paper design. Steps 3 and 6 each depend on a syscall the bench reports failing for submit-created groups, which is why the odds are ~2% and conditional on those two syscalls becoming reachable.

## Method and tools

- **Userland stages (1 through 6):** probes run against the researcher's own retail PS5 on an isolated LAN, with dated raw captures; graded [M] only when the capture is committed, otherwise [R] (`POCs/METHODOLOGY.md`).
- **Kernel stages (7 through 11):** static reverse engineering of the 14.22 firmware kernel image only. Offsets, zone sizes, the lock asymmetry, and the waiter-node/OID layouts come from Ghidra decompilation and are asserted - not measured - to carry to 14.00/14.10 (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/sysctl_oid_krw_technique.md`).
- This is an offline documentation pass. It runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed docs already publish.

## Evidence (committed files, each graded)

- `POCs/01-fontface-uaf-heap-leak.md` - stage 1 FontFace UAF leak. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2 Canvas2D in-process R/W. [M]
- `POCs/03-userland-rip-control.md` - stage 3 userland RIP control. [M]/[R]
- `POCs/04-native-exec-rop-syscalls.md` - stage 4 native exec + ROP syscalls, ring-3 only; the two-thread AIO race was built but never landed. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5 KASLR base oracle, presence not a read. [M]
- `POCs/06-webkit-codeexec-14.00.md` - stage 6 14.00 code-exec path; end-to-end externally attributed. [R] / [M]-in-repo
- `POCs/08-aio-p9-2-submit-cmd-race.md` - the distinct P9-2 AIO lead, downgraded to static-only/unverified (context for why AIO leads are not primitives). [I]
- `POCs/09-sysctl-oid-krw-delivery.md` - the sysctl OID kind-flip as a delivery mechanism that consumes a corruption primitive it does not have. [I]
- `POCs/10-jailbreak-endgame-ucred.md` - stage 11 ucred/rootvnode roadmap. [I]
- `POCs/07-ipmi-h5-double-free.md` - the sibling IPMI corruption candidate, also static-only. [I]
- `POCs/CHAIN.md`, `POCs/README.md`, `POCs/METHODOLOGY.md` - the honest chain-status statement, the POC index, and grading rules. [M-in-repo]
- `findings/kernel/verified_offsets_14.22.md` - the 0x58 aio_entry sizes, the "Lock asymmetry (CONFIRMED - the entry refcount race)" note, the 0x38 waiter-node layout, the cancel(666) arbitrary-decrement construction, and the 13-op jailbreak write plan. [I]
- `findings/kernel/aio_deep_analysis.md` - AIO bug audit and the 0x58 group target. [I]
- `findings/kernel/sysctl_oid_krw_technique.md` - the kind-flip mechanism and its implementation-status list marking kind-flip and kread/kwrite "NOT YET IMPLEMENTED" and the race "BUILT ... but NOT FIRED yet." [I]
- `findings/kernel/concurrency_options_ranked.md` - thr_new on 14.00, Web Workers, and worker-hijack options; the post-sandbox thread-creation block. [I] / [R]
- `findings/state/STATUS.md` - the load-bearing bench facts: `aio_multi_cancel` (666) and `aio_multi_delete` (662) both return -1 for submit-created groups; CVE-2026-3038 (PF_ROUTE) patched on 14.00; the AIO-entry-refcount race listed as a fallback. [R]
- `findings/PROGRESS_AUDIT.md` - the weighted rubric: 0/4 verified kernel read, 0/4 verified kernel write, 0/4 end-to-end; what is missing is a kernel read, not the base. [M-in-repo]
- `findings/kernel/jailbreak_endgame.md` - the post-R/W patch roadmap; "Nothing here has been run on a console." [I]

## Scope and limits

- **Bottom line:** this is not a jailbreak and not a demonstrated kernel exploit. Stages 1 through 6 are real userland/browser primitives; stages 7 through 11 are a static-analysis plan whose two gating syscalls are reported to fail on the bench.
- The kernel offsets and zone sizes are from a 14.22 image; their transfer to retail 14.00/14.10 is inferred, not measured.
- No committed on-device capture exists for the double-free, the reclaim, the cancel(666) decrement, the kind-flip, or any sysctl read/write at a chosen kernel address.
- Reliability, win-rate, and recovery are unmeasured because nothing here has been executed. Panic is a realistic first-attempt outcome.
- No runnable exploit, new offsets, or shellcode are introduced beyond what the cited committed documents already publish.