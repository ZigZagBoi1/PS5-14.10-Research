# POC: Native code execution and syscall execution via ROP and threading primitives (PS5 14.10)

## Summary

From the loader's Lua context on 14.10, attacker-chosen native code runs in ring 3: `thr_create(430)` and `thr_new(455)` start real threads with attacker-controlled RIP/registers/stack, a child thread issues real kernel syscalls through the loader's own trampoline, and arbitrary userland functions are callable with a controlled RAX. These are userland / BSD-syscall execution primitives only; they are **not** a kernel memory read, write, or controlled corruption.

## What it proves

- [M] `thr_create(430)` starts a second userland thread on 14.10 when the context carries the three validated gate fields (`magic +0x108 = 0x480`, `flags +0x0d0 <= 7`, `type +0x110 = 0x10000`); the child executes attacker RIP with attacker GPRs/RSP in ring 3 and the process survives (156c: `thr_kill(tid,0)=0`; 156d: child ran `mov [rdi],rax; ret` and stored `0xDEADBEEFCAFE` into our page).
- [M] `thr_new(455)` starts a thread from a `{RIP, stack_base, stack_size}` parameter block; the child runs a return-oriented chain from the top of its stack and writes an attacker marker (383a: `ret=0`, marker `0xAAAA...` written).
- [M] A `thr_create` child issues real kernel syscalls by entering the loader's trampoline (`syscall.pipe.fn_addr`) with RAX = syscall number: the child's own `getpid` returned its pid (712c), and a child with `RAX = 432` (`thr_self`) wrote its own TID (159a). A child also ran `clock_gettime` through an SROP thread (146c, `rv=0`, time advanced).
- [M] Two children can be parked in the kernel on `_umtx_op(454)` WAIT and released together by one parent wake (719b gate; 720a puts two–four children into one `aio_multi_delete`).
- [M] Arbitrary userland calls via `native.fcall_with_rax(syscall.pipe.fn_addr, n)`: `getpid` returned `0x22a` (= the probe's pid 554), `socket` returned `0x16` (an fd), `close` returned `0x0` (129b, Section G); the ropchain path independently returned `getpid=0x22a` (129b, Section I).
- [M] C11 threading with join works: `Thrd_create` returns 0, `Thrd_join` returns 0, canary alive; a worker ran a write gadget and an atomic add, and five threads were created in one process (126g, 126h; also 129b Section J).
- [M] Thread budget is finite and per-loader; up to 25 parked `thr_create` children were held concurrently with `ret=0` in one loader (242a). Ceilings of 25 / 11 / 9 across loaders are recorded in `findings/FINDINGS.md` (244a/245a cited there; only the 25-ceiling run was read for this doc).
- [M] The accepted context uses Sony's syscall GPR order, not FreeBSD `mcontext_t` order: `+0x048 RDI, +0x050 RSI, +0x058 RDX, +0x060 R10, +0x068 R8, +0x078 RAX` (91u single-variable R10 scan).
- [I] 13.60 static decode: the `set_mcontext` consumer (rva `0xa0ac60`) copies GPRs/RIP/RSP/SS raw and never reads the context CS field; this is a 13.60 capture whose acquisition authenticity is unresolved.

## What it does NOT prove

- These are **userland (ring-3) BSD-syscall primitives only**. No kernel memory was read or written, and no controlled kernel corruption was demonstrated.
- **No privilege raise.** The CS selector is masked to RPL 3 and IOPL is forced to 0 whatever the context sends (448a/452a/453a/769b/770a); `in`/`out`/`cli`/`sti` and `iretq` do not give the child ring-0 or port I/O. CS attribution remains inferential, not a single-variable measurement.
- **No kernel race has landed.** The two-thread AIO delete-vs-completion race was built but never shared a call (spawn jitter > delete window), and the UMTX barrier variants were still being stabilized (632a/633a/634a).
- A spawned **Lua** thread cannot run a syscall loop — it dies and takes the process with it — so only a **native** child is usable for races (1517a/1518a, 2026-11-09).
- A child fault is contained only for kernel-half faults; a fault on a **user-space** address kills the whole loader process (1556a, grade M). This is an execution primitive with a sharp failure mode, not a safe sandbox.
- Nothing here establishes a jailbreak, kernel R/W, or any post-exploitation capability. Per `findings/PROGRESS_AUDIT.md`, no kernel read, kernel write, or controlled kernel corruption has been demonstrated.

## Method & tools

- Target: PS5 retail firmware 14.10, loader Lua context; probes delivered with `tools/send_probe.py` to the console on port 9026. The loader answered with a stable pid throughout and the console did not restart.
- Technique: build a native execution context (`thr_create` raw context, or `thr_new` `{RIP, stack, size}`) pointed at eboot gadgets or at the loader's `syscall.pipe` trampoline; issue syscalls from the child and recover results through a store gadget into a mapped marker page. Context offsets come from the 13.60 static decode and are confirmed on 14.10 by acceptance and execution.
- This is an offline documentation pass over captured evidence; it runs no console.

## Steps to reproduce

1. `python tools/send_probe.py probes/phase17_new_vectors/156c_thr_create_correct_offsets.lua --ip <console> --port 9026 --save --metadata --timeout 150` — prints `THREAD EXISTS` when `thr_kill(tid,0)=0`.
2. `156d_thr_create_child_executes.lua` — prints `CHILD EXECUTED` when the marker page receives `0xDEADBEEFCAFE`.
3. `383a_thr_new.lua` — `thr_new(455)` child runs its chain and writes the `0xAAAA...` marker (needs the eboot text base; the first capture that missed it printed `no eboot text base`).
4. `129b_native_test.lua` — Section G prints `fcall_with_rax` results for getpid/socket/close; Section J runs `Thrd_create`/`Thrd_join`.
5. For the parked-child release, build a child chain of `454 WAIT` then the target syscall and wake from the parent (719b).

## Evidence

- [M] On-device threading result, context table, GPR-order (91u), CS/IOPL sanitization, child-syscall and UMTX-release sections — `findings/THREADING_ALIVE_14_10.md`
- [M] `fcall_with_rax` getpid=`0x22a`/socket=`0x16`/close=`0x0`, ropchain getpid, `Thrd_create`+join — `details/phase17_new_vectors/129b_native_test_20261020_064157.txt`
- [M] C11 `Thrd_create`/`Thrd_join` with canary, write gadget + atomic add, five threads — `details/phase17_new_vectors/126g_thrd_create_20261020_041700.txt`, `details/phase17_new_vectors/126h_thread_exec_20261020_041814.txt`
- [M] `thr_new(455)` child runs chain, writes marker — `details/phase17_new_vectors/383a_thr_new_20261022_182743.txt`
- [M] Child thread runs a kernel syscall (clock_gettime via SROP thread) — `details/phase21_kernel_leak/146c_gadget_context_test_20261022_053622.txt`
- [M] Up to 25 parked children held concurrently (`ret=0`) — `details/phase17_new_vectors/242a_thread_capacity_parked_20261021_150422.txt`
- [M] Threading-alive summary, thread-budget 25/11/9 citation, thr_new works — `findings/FINDINGS.md`
- [I] 13.60 `set_mcontext` copy map (CS never read; GPR/SS copied raw); acquisition authenticity unresolved — `findings/THR_CREATE_SETMCONTEXT_COPYMAP_13_60.md`

## Scope & limits

- Firmware identity is as reported by the captured session; no independent reproduction or firmware attestation was performed here.
- All of the above is ring-3 userland execution plus BSD syscalls. The path from these primitives to kernel memory R/W is not established; the designed races have not landed, and the only concurrency instrument proven safe for a long loop is a native child, which dies on a user-space fault.
- Per-loader budget ceilings of 11 and 9 are carried from `findings/FINDINGS.md` (probes 244a/245a) and were not re-read for this doc; only the 25-ceiling capture was verified directly.
