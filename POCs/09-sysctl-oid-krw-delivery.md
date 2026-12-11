# POC 09: sysctl OID kind-flip - a kernel R/W DELIVERY mechanism (needs a corruption primitive it does not have)

**Status: [ANALYSIS] - static analysis only, never run on a console.**

## Summary

This document describes the sysctl OID kind-flip technique: a way to turn a *pre-existing*
memory-corruption primitive into a clean, repeatable 4-byte kernel read/write. The idea is to
flip one permission byte inside a sysctl OID descriptor (changing `oid_kind` from `0x80...`
read-only to `0x70...` writable), then redirect that OID's data pointer (`oid_arg1`) at an
arbitrary kernel address. After that, ordinary `sysctl` read and write calls read and write 4
bytes at the chosen address.

The single most important fact about this technique is what it is **not**. It is a *delivery*
mechanism, not a corruption primitive. It does not itself give you the ability to modify kernel
memory. It assumes you already have one - specifically an arbitrary (or near-arbitrary) kernel
write or a controlled decrement, such as the one that a *won* IPMI H5 race or AIO entry
refcount race would supply. In this repo that corruption primitive does not exist yet: the race
was built in code but has never been fired on hardware, and the technique has never been run on
a console. All of the mechanics, struct layouts, offsets, and the exploitation sequence below
are inferred from static analysis of a decompiled 14.22 kernel dump. [I]

A second honesty note is built in up front, and one part of it has been corrected since the
earlier draft. The KASLR recovery this family of techniques relies on is the AF_ROUTE
`RTA_AUTHOR` kernel-stack over-read. An earlier revision called that leak "sanitized / dead on
14.00"; that is now wrong. The AF_ROUTE `RTA_AUTHOR` over-read DOES fire, as a read-only
kernel-stack disclosure, on both 14.00 ([R], externally reported over 5 cold boots) and 14.10
([M], measured on this project's bench over 4 boots). What it yields is a per-boot KASLR *slide*
with cross-check sites, not an absolute kernel base: turning that slide into usable absolute
target addresses still needs per-firmware RVAs that nobody in this repo holds. So base-address
recovery on retail 14.00 is no longer "unsolved" - a working read-only slide leak exists - but it
is not fully solved either, because the RVA mapping the slide must be applied against is still
missing. This leak is read-only: it is not a kernel read primitive, not a write, and not the
corruption this technique consumes.

## What it (the analysis) establishes

- From decompiled source, the FreeBSD/PS5 `sysctl_oid` descriptor has a known field layout:
  `oid_kind` (the permission word) at `+0x14`, the data pointer `oid_arg1` at `+0x18`, the name
  pointer at `+0x28`, and the handler at `+0x30`. [I]
  (`findings/kernel/sysctl_oid_krw_technique.md`)
- In principle, if you can clear the read-only bit in `oid_kind` and then change `oid_arg1`, the
  stock integer sysctl handler will read and write 4 bytes at whatever `oid_arg1` points to -
  giving a 4-byte-at-a-time kernel read/write built entirely out of legitimate `sysctl` calls.
  [I] (`findings/kernel/sysctl_oid_krw_technique.md`)
- The specific OID descriptors chosen as read/write targets, and their 14.22 unslid addresses,
  were located in the dump and are published in the cited finding (for example the
  `kern.smp.*` OIDs and a `p1003_1b` OID used as a counter site). These addresses come from the
  14.22 static image, not from a console. [I] (`findings/kernel/sysctl_oid_krw_technique.md`,
  `findings/kernel/verified_offsets_14.22.md`)
- The analysis identifies a concrete way to *deliver* the byte flip using the AIO cancel path:
  an AIO waiter node whose completion decrements a counter at a caller-chosen kernel address,
  aimed at the `oid_kind` high byte. This is a plan for *how the corruption would be applied if
  the race produced it*, not a demonstration that it does. [I]
  (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/sysctl_oid_krw_technique.md`)
- The implementation-status list in the cited finding is itself the clearest evidence of how
  unfinished this is: the kind-flip step is "NOT YET IMPLEMENTED," the kread/kwrite step is
  "NOT YET IMPLEMENTED," and the enabling race was "BUILT ... but NOT FIRED yet." [I]
  (`findings/kernel/sysctl_oid_krw_technique.md`)

## What this does NOT prove

- **Not demonstrated on hardware.** Nothing here has been run on a PS5. There is no committed
  raw capture in this repo of a kind-flip, of a redirected `oid_arg1`, or of a sysctl read/write
  landing at an attacker-chosen kernel address. [I]
- **No working kernel read.** No kernel byte has been read at a known address by this technique.
- **No working kernel write.** No kernel byte has been written by this technique.
- **No controlled corruption.** This technique *consumes* a corruption primitive; it does not
  produce one. The required primitive (a won H5 race / AIO entry refcount double-free, or any
  equivalent controlled write) has never fired on a console in this repo. [I]
- **No jailbreak.** Nothing here escalates privilege, patches a ucred, or escapes the sandbox
  filesystem. The ucred/rootvnode write plan referenced below is a separate, equally untested
  design.
- **Reachability from the sandbox is UNTESTED.** It is not established here that the sysctl path,
  the AIO syscalls, or the IPMI syscalls behave as analyzed when called from the WebKit/loader
  sandbox. A syscall may be filtered or diverted before it reaches the handler that was
  decompiled; the static dump cannot show that. [I]
- **No absolute kernel base on 14.00.** The AF_ROUTE `RTA_AUTHOR` leak these plans assume DOES
  fire as a read-only stack disclosure ([R] on 14.00, [M] on 14.10, MotoSquid layout), and it
  yields a per-boot KASLR slide. But a slide is not an absolute base: without the per-firmware RVA
  mapping to turn that slide into absolute addresses, the target addresses this technique must be
  pointed at are still not recoverable on retail 14.00. The slide leak removes KASLR as a hard
  blocker; it does not by itself hand you the addresses.
  (`findings/kernel/af_route_leak_status.md`, `findings/kernel/kaslr_defeat_strategy.md`)
- **Win-rate and reliability are unknown.** There is no measured success rate, because it has not
  been run. Do not read any number in the cited docs as an observed reliability figure.
- **Panic / console crash is a realistic outcome.** Flipping a permission byte and repointing a
  live kernel data pointer, on top of a race that frees kernel objects, can corrupt kernel state
  and panic the console. A reboot or crash is at least as likely as a clean primitive on a first
  attempt. Do not read this as close to working.

## The bug / mechanism

A sysctl OID is a small kernel descriptor that tells the sysctl machinery where a tunable lives
and whether it may be written. The relevant fields, as read out of the decompiled kernel, are: [I]

```
+0x00  oid_parent / list linkage
+0x10  oid_number
+0x14  oid_kind      <- permission word; high byte carries the read-only marker
+0x18  oid_arg1      <- pointer to the backing storage the handler reads/writes
+0x20  oid_arg2
+0x28  oid_name      (char*)
+0x30  oid_handler   (e.g. the stock integer handler)
```
(`findings/kernel/sysctl_oid_krw_technique.md`, `findings/kernel/verified_offsets_14.22.md`)

The mechanism has three conceptual steps, all [I]:

1. **Clear the read-only marker.** A read-only integer OID carries a permission word whose high
   byte marks it read-only (analyzed as `0x80...` to `0x70...`, a one-byte change at the top of
   `oid_kind`). The stock handler then treats the OID as writable.
2. **Repoint the backing store.** With the OID now writable, change `oid_arg1` to an arbitrary
   kernel address.
3. **Use ordinary sysctl calls.** A sysctl read of that OID now returns 4 bytes from the chosen
   address; a sysctl write stores 4 bytes there. Walking `oid_arg1` across addresses gives a
   general, if slow, 4-byte read/write.

The reason this is attractive is that steps 1 and 2 are each a *small, precise* memory write -
exactly the shape of output a race-based corruption primitive can produce (for instance the AIO
cancel path's counter decrement aimed at `oid_kind`'s high byte). It converts a fiddly,
one-shot corruption into a clean, reusable R/W interface built from legitimate syscalls. [I]

The reason it is not a result is that steps 1 and 2 are writes you must already be able to
perform. The technique presupposes the very capability an exploit is trying to achieve.

## Exploitation plan (as analyzed)

This sequence is reproduced in summary from the cited committed docs. It is a plan, not a log of
anything that happened. Every step is [I].

1. **Obtain usable absolute target addresses (prerequisite, partially met).** All target
   addresses below are unslid 14.22 RVAs and must be slid by the per-boot KASLR offset. The
   AF_ROUTE `RTA_AUTHOR` leak DOES recover a per-boot slide on 14.00 ([R]) and 14.10 ([M]) (see
   the KASLR note), so the slide itself is available; what is still missing is a per-firmware RVA
   mapping from the 14.22 RVAs to 14.00 that nobody in this repo holds, so turning the slide into
   the exact absolute addresses this step must produce has no finished method on retail 14.00
   today. (`findings/kernel/af_route_leak_status.md`,
   `findings/kernel/kaslr_defeat_strategy.md`)
2. **Obtain a corruption primitive (prerequisite, currently unmet).** The plan assumes a won
   race (IPMI H5 UAF, or the AIO entry refcount double-free) that yields a controlled write or
   decrement at a chosen kernel address. In this repo that race is built in code but has never
   been fired. (`findings/kernel/sysctl_oid_krw_technique.md`)
3. **Flip the OID permission byte.** Aim the controlled decrement at the high byte of a chosen
   read-only OID's `oid_kind`, flipping it to the writable marker. The cited analysis frames this
   as the AIO waiter/cancel node whose completion decrements a caller-supplied counter address.
   (`findings/kernel/verified_offsets_14.22.md`)
4. **Repoint `oid_arg1`.** Using the same mechanism, overwrite the now-writable OID's `oid_arg1`
   with the first kernel address to read or write.
5. **Read/write via sysctl.** Issue normal sysctl get/set calls against that OID to move 4 bytes
   at a time; re-point `oid_arg1` for each new address.
6. **(Separate, equally untested) jailbreak application.** With a general R/W, the repo's
   endgame plan is a short series of ucred writes (uid, ruid, prison, Sony caps/authId) plus two
   filedesc writes to point the process root/current directory at the real `rootvnode`. This is a
   design on paper, graded [I], and depends on every step above succeeding first.
   (`findings/kernel/verified_offsets_14.22.md`)

The published 14.22 target addresses and struct offsets used by this plan (the `kern.smp.*`
OIDs, the counter OID, the handler address, the oid field offsets, and the AIO waiter-node
layout) are all taken from the static dump and are [I]. They are summarized here from the cited
docs; no new offsets are introduced by this document.

## Method and tools

- **Static reverse engineering of a decompiled firmware kernel dump.** The offsets, OID
  addresses, and struct layouts originate from Ghidra decompilation of the PS5 14.22 kernel
  image, as stated at the top of the offset finding ("Ghidra decompilation of PS5 kernel
  14.22. Every offset below has a decompiled function reference"). Function-level references
  (for example `pfind.c`, `sys_setuid.c`, `set_rootvnode.c`, the IPMI connect/disconnect
  handlers, and the AIO cancel decomp) are cited there against each field. [I]
  (`findings/kernel/verified_offsets_14.22.md`)
- **Cross-version reasoning 14.22 to 14.00.** The plan assumes `.text` RVAs carry from 14.22 to
  14.00 and that struct layouts are stable across these builds. This is an inference from the
  static images and the syscall-table comparison, not a measurement on 14.00. [I]
  (`findings/kernel/sysctl_oid_krw_technique.md`, `findings/kernel/kaslr_defeat_strategy.md`)
- **No dynamic instrumentation.** No console, no debugger on hardware, no live kernel. Nothing in
  this document was observed at runtime.

## Evidence

Each item is a committed file in this repo, with the grade of what it supports.

- `findings/kernel/sysctl_oid_krw_technique.md` - the mechanism, the `sysctl_oid` struct layout,
  the 14.22 OID target addresses, the AIO-waiter delivery idea, and the implementation-status
  list that marks the kind-flip and kread/kwrite steps "NOT YET IMPLEMENTED" and the race "BUILT
  ... but NOT FIRED yet." [I]
- `findings/kernel/verified_offsets_14.22.md` - offset provenance: the oid field offsets, the
  AIO waiter-node layout and the "arbitrary decrement via cancel(666)" construction, the IPMI
  struct layouts the enabling race depends on, and the ucred/rootvnode write plan. All sourced to
  decompiled functions in the 14.22 dump. [I]
- `findings/kernel/af_route_leak_status.md` (2026-12-01) - tested a request whose oversized
  `RTA_AUTHOR` sockaddr is DISCARDED by `RTM_GET`, and correctly found that THAT request does not
  leak a kernel pointer. That result stays valid for that specific discarded-AUTHOR request only.
  Issue #357 (accepted on master, commit 8c533757) supersedes this doc's "dead / sanitized"
  verdict for the firing MotoSquid layout, and PR #365 independently re-verified the firing over
  five 14.00 boots (37/37 asserts). The firing layout (`payload.probe25.js`: rtm_msglen=0x1f0,
  RTM_GET, rtm_addrs=0x41, RTA_DST sa_len=0x58 for 127.0.0.1, RTA_AUTHOR sa_len=0xff) DOES
  over-read kernel stack data read-only; the oversized DST sa_len=0x58 is the field that makes the
  copy run past the request end so the AUTHOR region reflects kernel stack data. The reply is ~456
  bytes with rtm_addrs=0x47 and carries kernel pointers at ~4 sites, giving a per-boot slide with
  cross-check sites. Read-only disclosure only: [R] on 14.00 / [M] on 14.10.
- `findings/kernel/kaslr_defeat_strategy.md` - the broader KASLR situation: the 14.00 kernel is
  still encrypted, only 14.22 static offsets are known, and KASLR defeat is intended to be
  bootstrapped from the exploit itself rather than from a standalone pre-bug leak. [I]

## Scope and limits

- **Firmware:** the offsets and OID addresses are from a 14.22 static image; applicability to
  retail 14.00/14.10 is inferred, not measured. [I]
- **Dependency, restated:** this is a delivery mechanism. It is inert without (a) usable absolute
  target addresses - a per-boot KASLR slide IS recoverable on 14.00/14.10 via the AF_ROUTE
  `RTA_AUTHOR` read-only leak ([R]/[M]), but turning that slide into absolute addresses still lacks
  the per-firmware RVA mapping in this repo - and (b) a controlled corruption primitive, which has
  never fired on a console in this repo. The dominant blocker remains (b): the AF_ROUTE correction
  relaxes the KASLR co-blocker only, not the unproven corruption primitive. Both prerequisites are
  still open. [I]
- **Granularity:** even if everything worked, the primitive as analyzed moves 4 bytes per sysctl
  call - slow, and each re-point is another opportunity to corrupt kernel state. [I]
- **Failure mode:** panic or console crash is a realistic first-attempt outcome. There is no
  measured win-rate because nothing here has been executed. [I]
- **Not a jailbreak, not a read, not a write, not a corruption.** This document advances the
  *plan*, not the *chain*. Treat every claim as static-analysis inference until a committed
  on-device capture says otherwise.