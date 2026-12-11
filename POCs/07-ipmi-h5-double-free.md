# POC 07: IPMI H5 - disconnect-vs-connect double-free of a ConnectRequest (static analysis, 14.22 dump)

**Status: [ANALYSIS] - static analysis only, never run on a console.**

Every claim below carries a grade:

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

This POC describes a kernel bug found by reading a decompiled firmware kernel dump. It has never been run on a console. Accordingly the bug mechanics, struct layouts, zone addresses, race model, and every exploitation step are graded **[I] inferred**. Nothing here is [M] or [R], because no committed capture in this repo exercises syscall 622 or the race on hardware.

## Summary

"H5" is the project's primary kernel-bug candidate, identified purely by static analysis of the PS5 14.22 kernel image. The reading is that the IPMI disconnect command frees a `ConnectRequest` object while the thread that issued the matching connect command still holds a raw pointer to that object on its stack. In the hoped-for ordering, a third thread re-connects and the freed zone slot is reused, so the first thread later operates on - and may free again - an object that now belongs to someone else. The stated goal is a double-free in the `ConnectRequest` UMA zone, turned by some later (undesigned) step into kernel read/write. [I]

The bug mechanics are a decompilation reading, not a demonstrated primitive. A later in-repo audit (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`) walked the same functions and downgraded the plan: the second free is **not** established by the static path, the automatic slot reuse is **not** guaranteed, the cross-zone reclaim the earlier plan assumed is **unsupported**, and the list-unlink is **not** an automatic arbitrary write. [I] The honest current reading is a *conditional stale-pointer race candidate*, nothing more. [I]

## What it (the analysis) establishes

These are the things the static analysis supports. All are [I] - they are statements about what the decompiled 14.22 code appears to do, not about console behavior.

- Two decompiled handlers (connect, cmd `0x400`, and disconnect, cmd `0x520`) touch the same `ConnectRequest` object, and the connect handler keeps the request pointer in its stack frame across the `conn_wait` sleep without an observed pointer refresh before it is passed to the finish routine. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`)
- The disconnect path unlinks the matching request under locks, releases the locks, then frees its channel object and the request. There is an unlocked interval before the free, which is a candidate race window. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)
- In the dispatcher decompilation, the four commands used by this plan (create `2`, destroy `3`, connect `0x400`, disconnect `0x520`) have no auth-ID check; the dispatcher's credential checks fall on other command ranges. This says nothing about whether syscall 622 itself is reachable from a sandboxed process. [I] (`findings/kernel/agent_ipmi_pass2.md`, `findings/kernel/h5_readiness.md`)
- The `ConnectRequest` is allocated from a dedicated UMA zone (image address `0xffffffff8277e228` in the unslid 14.22 dump) with a separate channel object from an adjacent zone (`...e230`); the request is roughly `0x1C8` bytes, which the allocator would round up to a larger bucket. The request stores a connection-state pointer at `+0x68` and a channel pointer at `+0x70`. These addresses and offsets are already published in the committed docs; this POC does not author new ones. [I] (`findings/kernel/h5_readiness.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`)
- Among the AIO and IPMI bugs catalogued from the 14.22 dump, this analysis ranks H5 first by apparent exploitability (wide race window, no auth gate on the four commands, one process), ahead of the AIO `aio_submit_cmd` error-path candidate. That ranking is an [I] judgement from static review, and the ranking table itself labels H5 reliability only "Medium". [I] (`findings/kernel/aio_deep_analysis.md`)

## What this does NOT prove

This is the load-bearing section. Read it before quoting anything above.

- **Not demonstrated on hardware.** Nothing in this POC was run on a PS5 or in an emulator. There is no committed capture. [I]
- **Syscall reachability is UNTESTED.** Whether syscall 622 (IPMI) - and the specific commands `2`, `3`, `0x400`, `0x520` - can even be issued from the WebKit or loader sandbox has never been checked on a console. It may be filtered before it reaches the dispatcher. This is the plan's own open question #1, and it is a potential showstopper, not a detail. [I] (`findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_readiness.md`)
- **No kernel read, no kernel write, no controlled corruption.** The analysis does not demonstrate an arbitrary kernel read, an arbitrary kernel write, or any controlled kernel-memory corruption. The reclaim-to-R/W step is not designed, let alone shown. The in-repo audit explicitly states the dump does not support a claim of stable double-free, arbitrary kernel read, or arbitrary kernel write. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)
- **No jailbreak.** The ucred/sandbox-escape steps sketched in the plan sit behind a kernel R/W primitive that does not exist. There is no jailbreak here and this is not close to one. [I]
- **The double-free itself is not established.** A later audit of the same functions found that the second free is not shown by the static path, and that a successful new allocation into the freed slot before the first waiter wakes is not guaranteed by UMA behavior. The best-supported reading is a *conditional stale-pointer race candidate*, and the most likely outcome of the stale pointer is a kernel assertion (panic), not a usable primitive. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)
- **Win-rate is a guess and the dominant failure mode is a console crash.** The plan estimates a low per-attempt win rate (on the order of 1 to 5 percent) and names the linked-bit assertion panic as the main risk. A panic means the console crashes or reboots. The real win rate, the panic rate, and whether the race is winnable at all are unknown. [I] (`findings/kernel/ipmi_h5_exploitation_plan.md`)
- **Earlier reclaim ideas were retracted.** The plan's IPv6 RTHDR cross-zone reclaim and its linked-list-unlink arbitrary-write do not hold up: the request lives in a dedicated UMA zone that an `M_IP6OPT` socket allocation is not shown to reclaim, and the unlink path checks both neighbor links and can panic on an inconsistent pointer. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/aio_deep_analysis.md`)
- **Concurrency is unbuilt and may be blocked.** The race needs real threads. `conn_wait` sleeps with flags `0x3000` (no PCATCH), so it cannot be interrupted by a signal, which kills the single-thread signal-based variant. Whether `thr_new` is reachable from the sandbox is itself untested, and the project's thread-entry mechanism for a worker running its own ROP chain is not implemented in the live code path. [I] (`findings/kernel/h5_readiness.md`)
- **14.22 dump, not 14.00/14.10.** All addresses and offsets come from the 14.22 image. The audit states the result is not shown to apply to 14.00 or 14.10. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)

## The bug / mechanism

All [I], read from the 14.22 decompilation.

The IPMI client supports a connect command (`0x400`) that, for a server that does not answer, allocates a `ConnectRequest`, links it on a global request list, drops its client reference, and sleeps in `conn_wait`. A disconnect command (`0x520`) issued meanwhile locates that request on the global list, wakes the sleeper, unlinks the request, resets the client state to idle, and frees the request (and its channel object). The connecting thread kept the request pointer on its stack and, on waking, re-acquires the client and - if the state now reads "connecting" again - calls the finish routine with that now-stale pointer. (`findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)

The object, from the committed layout, is roughly `0x1C8` bytes from UMA zone `0xffffffff8277e228` (14.22 unslid), with a channel object at `+0x70` from the adjacent zone and a connection-state pointer at `+0x68`; the first two qwords are the global-list `next`/`prev`, and a flag byte near `+0x14` carries the "linked" bit the finish routine asserts. [I] (`findings/kernel/h5_readiness.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`)

Three outcomes are possible when the first thread resumes, and only one is the desired one (audit table, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`): [I]

- Old request still linked - normal finish or normal error, no corruption.
- Old request freed, slot not reused - stale pointer; the linked-bit or list checks can assert, i.e. panic. Crash risk, not a primitive.
- Old slot reused for a new same-zone request - the stale pointer may name the new request. This is the candidate type confusion. Whether the finish routine accepts it and later frees it depends on flags, owner state, and list links, and it is **not proven** to yield a double-free or R/W.

## Exploitation plan (as analyzed)

This is the sequence the plan proposes. It is a design on paper, graded [I] throughout, and the audit flags several of its assumptions as unproven.

1. Probe reachability: confirm a socket, IPMI create (`cmd 2`), and thread creation are available from the sandbox. Each of these is untested on-console. [I]
2. Create an IPMI client, then run the race with concurrent threads: Thread A connects to a non-existent server with a long timeout and sleeps; Thread B disconnects, freeing the request; Thread C re-connects, hoping to reuse the freed zone slot; Thread A wakes and operates on its stale pointer. [I] (`findings/kernel/ipmi_h5_exploitation_plan.md`)
3. If the slot was reused, aim for a double-free in the `ConnectRequest` zone, then allocate twice from that zone to obtain two pointers to one slot (type confusion within the same type). The audit states the second free and the timely reuse are **not** established by the static path. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)
4. From the overlapping pair, try to influence the connection-block pointer (`+0x68`) or channel pointer (`+0x70`) to point at attacker-known memory, and build a fake object chain from there toward kernel read and then kernel write (ucred fields, rootvnode). No part of step 4 is designed to the point of a concrete primitive, and the cross-zone reclaim and unlink-write ideas were retracted. [I] (`findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)

Concurrency note: the race needs two to three real threads in one process. `conn_wait`'s non-interruptible sleep rules out a signal-only single-thread trick, so the plan depends on `thr_new` (untested from the sandbox) or hijacking a pre-existing WebKit worker thread, neither of which is implemented in the live load chain. [I] (`findings/kernel/h5_readiness.md`)

## Method & tools

- **Static reverse engineering only.** The findings come from Ghidra/IDA-style decompilation of the PS5 14.22 kernel image, cross-referenced across multiple IPMI handler decompilations, with critical control-flow edges to be re-checked against disassembly. No console and no emulator were involved in producing this POC. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/agent_ipmi_pass2.md`)
- **Source image.** The unslid 14.22 kernel image (base `0xffffffff80210000`), as used by the committed IPMI review passes. Ghidra's automatic callee names are known to be wrong in places and are treated as descriptive aids, not verified symbols. [I] (`findings/kernel/agent_ipmi_pass2.md`)
- **Cross-checking.** The initial exploitation plan was audited by a second static pass over the same functions, which corrected several of its claims; both documents are kept so the retraction is visible. [I] (`findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)

## Evidence

Committed files in this repo, each with a grade for what it contributes.

- `findings/kernel/ipmi_h5_exploitation_plan.md` - the primary source: bug sequence, `ConnectRequest` layout and zone, race-window reasoning, the 1-to-5 percent win-rate estimate, the panic failure mode, the (later-retracted) reclaim ideas, and the open questions including syscall-622 reachability. Static analysis, marked "nothing tested on console". [I]
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit: confirmed control-flow facts, the three-outcome table, the explicit corrections to the earlier plan, and the verdict "conditional stale-pointer race candidate ... does not yet support a claim of stable double free, arbitrary kernel read, arbitrary kernel write, or applicability to 14.00/14.10." [I]
- `findings/kernel/h5_readiness.md` - the verified 14.22 zone/global addresses and request offsets, and the architectural gaps: KASLR needed first, the batch ROP model cannot run a two-thread race, `conn_wait` is non-interruptible, the live load chain does not include the H5 implementation, and reachability of `thr_new` is unconfirmed. [I]
- `findings/kernel/aio_deep_analysis.md` - the ranked bug table placing H5 at rank 1 (HIGH exploitability, Medium reliability) above the AIO `aio_submit_cmd` candidate, and the side-by-side factor comparison. A static-analysis judgement; the same doc marks AIO P9-2 as an unverified hypothesis. [I]
- `findings/kernel/agent_ipmi_pass2.md` - the dispatcher credential-check map showing the four relevant commands are ungated in the dispatcher, with the explicit caveat that whether syscall 622 is filtered for sandboxed processes was not examined. Code review only. [I]

## Scope & limits

This document covers one statically-identified kernel bug in the 14.22 dump and the exploitation plan built around it on paper. It establishes nothing on hardware. There is no committed capture, so there is no [M] or [R] claim to make here. The syscall's reachability from the sandbox is untested and could be a hard stop; the double-free the plan targets is not established by the static path; the reclaim-to-R/W step is undesigned; the concurrency mechanism is unbuilt and may be blocked; and the most probable outcome of actually trying the race on a console is a kernel-assertion panic, meaning a crash or reboot, rather than a primitive. The addresses and offsets are from 14.22 and are not shown to transfer to 14.00 or 14.10. Treat this POC as a research lead to be validated, not as a working or near-working exploit.
