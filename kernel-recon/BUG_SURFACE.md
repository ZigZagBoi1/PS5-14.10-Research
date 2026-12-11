# BUG_SURFACE.md - PS5 14.00/14.10 Kernel Bug-Surface Map

Part of the open kernel near-source reconstruction notes (14.22 static analysis). Target: the PS5 kernel (FreeBSD 11 based).

## Scope and honesty rules

This document maps each known kernel lead to its mechanism, the functions / RVAs / names involved, its current status and grade, and what is confirmed versus unproven. It does not overclaim: every lead is labelled plainly as a demonstrated primitive, a grooming primitive, or an unproven hypothesis.

CRITICAL 14.00 CONSTRAINT: the 14.00 kernel is STILL ENCRYPTED on the console we target (entropy 8.0, no ELF). There is NO native 14.00 decompilation. Every static offset, struct layout and function RVA below is measured on the 14.22 ELF and is a CARRYOVER to 14.00, never a measured 14.00 binary diff. A carryover is only promoted above assumption-grade where a live 14.00 console anchor validates it. This is marked per fact.

### Grade legend

- [M] Measured on a retail console (committed live result).
- [R] Reported / external (collaborator, public scene, other repo).
- [I] Inferred from static analysis / decompilation. All 14.22-to-14.00 offset carryover is [I] (assumption) unless a live 14.00 anchor is cited alongside it.

### 14.22 ELF anchors (for RVA math)

- Text segment: first PT_LOAD vaddr `0xffffffff80210000`, size `0xce0000` (14.22 ELF program headers, stated in task brief). [I]
- Data segment: `0xffffffff80ef0000` (14.22 ELF program headers, stated in task brief). [I]
- RVA = absolute address - `0xffffffff80210000`. Absolute function addresses below are quoted from `symbols_named_14.22.csv` (the committed named-function map); RVAs are computed from the text base above.

### 14.00 live anchors (the only measured 14.00 base data we have)

- `kern.version` from sandbox returns `r229834/releases/14.00 Sep 9 2026 02:16:38` (findings/state/DISCOVERIES.md L94). [M]
- Reported kbase `0xffffffffdb000000` and `retStatic = 0x868650` (findings/kernel/sysctl_oid_krw_technique.md L44-45; findings/state/DISCOVERIES.md L211). kbase is [R]/[M-bench] carryover, retStatic is [I] carryover with a claimed live return-match.
- No measured 14.00 .data global address exists. All globals below are 14.22 [I] carryover.

### Threading reality (gates every race-based lead)

The whole concurrency picture is disputed in the source notes and must be stated honestly:

- `thr_create(430)` reported WORKING from the WebKit ROP chain, child thread runs a custom ROP chain, returns -1 in rax as the PS5 success convention; thread IDs `0x18E90`, `0x18CAE` seen (findings/state/DISCOVERIES.md L76; findings/state/STATUS.md 2026-12-05 marathon). [M]
- `thr_new(455)` BLOCKED even with valid params; crashes the ROP chain (findings/state/DISCOVERIES.md L49). [M]
- A standing DEAD-END note claims the WebKit process is single-threaded and therefore "ALL race-based kernel exploits (IPMI H5, AIO 662, worker-hijack)" are inapplicable to 14.00/14.10 (findings/state/DISCOVERIES.md "Dead ends" table). [M/disputed]
- Verdict: the `thr_create` result contradicts the threadless claim. Treat multi-thread races as NOT established on 14.00 until a single boot demonstrates two kernel-syscall threads running concurrently. Do not grade any race lead above "unproven hypothesis" on that basis alone.

---

## Lead 1 - IPMI H5 double-free (syscall 622)

STATUS: UNPROVEN HYPOTHESIS, and currently BLOCKED on 14.00. Not a demonstrated primitive.

### Mechanism

Disconnect (cmd `0x520`) frees a `ConnectRequest` while the connecting thread (cmd `0x400`) still holds a raw pointer to it. If the freed zone slot is reused by a second connect before the first thread resumes, the resumed thread operates on a reused slot, giving double-free or type-confusion within the `ConnectRequest` zone (findings/kernel/ipmi_h5_exploitation_plan.md sections 1 and 6; findings/kernel/aio_deep_analysis.md section 5).

### Functions / RVAs / names (14.22, [I] carryover)

- `sys_ipmimgr_call` = `0xffffffff809ed160`, size 3683 (RVA `0x7DD160`) - syscall 622 entry (symbols_named_14.22.csv). [I]
- `ipmi_copyin_params` = `0xffffffff809edfd0` (RVA `0x7DDFD0`) (symbols_named_14.22.csv). [I]
- `conn_wait_f760` = `0xffffffff8059f760`, size 778 (RVA `0x38F760`) - where the connector thread sleeps (symbols_named_14.22.csv). [I]
- `conn_remove_request_74b640` = `0xffffffff8074b640`, size 1848 (RVA `0x53B640`) - unlink + free path (symbols_named_14.22.csv). [I]
- `conn_alloc_request` = `0xffffffff8059f0b0` (findings/kernel/aio_deep_analysis.md L203; findings/kernel/ipmi_h5_exploitation_plan.md section 2). [I]
- `ipmi_acquire_kid` = `0xffffffff80817270`, `ipmi_release_kid` = `0xffffffff80817330`, `ipmi_create_kid` = `0xffffffff80816c00`, `ipmi_destroy_kid` = `0xffffffff80816fa0`, `ipmi_free_kid` = `0xffffffff80816b80` (symbols_named_14.22.csv). [I]
- IPMI global state `0xffffffff8277e218` (list head +0x38/+0x40, count +0x34, sx lock); `ConnectRequest` UMA zone `0xffffffff8277e228`; `ChannelBufCtrl` zone `0xffffffff8277e230` (findings/kernel/verified_offsets_14.22.md "IPMI global state" / "Confirmed Global Addresses"; findings/state/DISCOVERIES.md L136-138). [I]
- `ConnectRequest` size approx `0x1C8` bytes, from zone_e228 (findings/kernel/ipmi_h5_exploitation_plan.md section 2; findings/kernel/verified_offsets_14.22.md). [I]
- Ungated commands: create = 2, destroy = 3, connect = `0x400`, disconnect = `0x520` (no dispatcher auth gate) (findings/state/DISCOVERIES.md L140; findings/kernel/ipmi_h5_exploitation_plan.md section 1). [I]

### Confirmed (live 14.00)

- IPMI create (cmd 2) returns 0; kernel assigns client IDs (`0x29A5`, `0xE9A5`, `0x49A5`, `0x69BE`, `0xC9A5`, `0xA9A4` across runs) (findings/state/STATUS.md 2026-12-05 console testing). [M]
- connect (cmd `0x400`) returns -1 without crashing when the command block is `{0,0,timeout_ptr,...}` with block+0x00 = 0 and block+0x08 = 0 (findings/state/STATUS.md 2026-12-05; findings/state/DISCOVERIES.md L74). [M]
- disconnect (`0x520`) and destroy (cmd 3) need a valid client_id; client_id = 0 crashes (NULL client deref). disconnect returns -1 on an idle client, destroy returns 0 (findings/state/DISCOVERIES.md L75). [M]

### Unproven / blocking facts

- connect does NOT block: connection-block state bit 24 ("initialized") is only set when an IPMI SERVER connects to the client. With no server, `conn_wait` is never entered, so there is no sleep window to race (findings/state/STATUS.md 2026-12-05 "IPMI H5 RACE: BLOCKED"; findings/state/DISCOVERIES.md L74). [M]
- Creating a server (cmd 0) is auth-gated and returns `0x4E` from the ucred check (findings/state/STATUS.md 2026-12-05). [M]
- The race requires a running IPMI server that cannot be created from the WebKit sandbox. This is the primary blocker (findings/state/STATUS.md 2026-12-05: "H5 race requires a running IPMI server. Cannot create one from WebKit sandbox"). [M]
- `conn_wait` sleeps with flags `0x3000` (not PCATCH), so signals cannot interrupt it; signal-based substitutes for the second thread are dead (findings/state/DISCOVERIES.md "IPMI H5 race" / "Dead ends"). [I]
- `ConnectRequest+0x68` is NOT a separately allocated connection block: it is `*(client+0x28)`, the client object's own internal sx_lock / state pointer. The exploitation plan's "free and reclaim the connection block at +0x68" assumption is therefore WRONG as written (findings/kernel/verified_offsets_14.22.md "CRITICAL: +0x68 is NOT a separate allocation"). [I]
- No user-visible H5 disclosure, no kernel read, and no type confusion have ever been observed. H5 is a 14.22 static stale-pointer candidate only (findings/state/DISCOVERIES.md L104; findings/state/STATUS.md 2026-12-05 "Kernel R/W gap audit"). [I]

### Verdict

Unproven hypothesis. Mechanically interesting and UNPATCHED through 14.22 (no IPMI changes in the 13.60-to-14.22 diff, findings/state/DISCOVERIES.md kernel-diff table), but on 14.00 it is blocked at the first step: the connect path never blocks without a server, and the server cannot be created from the sandbox. Do not build a 2-thread race until a live boot both confirms concurrent kernel-syscall threads and a way to arm connect's sleep.

---

## Lead 2 - AIO P9-2 (syscall 669 error-path race)

STATUS: UNPROVEN HYPOTHESIS, downgraded to static-only. Not a demonstrated primitive.

### Mechanism

After `aio_submit_cmd` publishes the group (`id_set` + `id_unlock`) and copies the group ID to userspace, a failed `copyout` (unmapped user pointer) enters an error path that re-looks up the ID and tears down whatever object it finds, without a NULL check and without comparing to the group this call created. If a different LIVE group has taken the freed ID slot (3-bit generation wrap) before cleanup, the call tears down the wrong, still-live group (findings/kernel/aio_deep_analysis.md section 1).

### Functions / RVAs / names (14.22, [I] carryover)

- `sys_aio_submit_cmd` (stub) = `0xffffffff805bae10`, size 29 (RVA `0x3AAE10`) (symbols_named_14.22.csv). [I]
- `_aio_multi_delete` = `0xffffffff805b86a0`, size 2253; `_aio_multi_cancel` = `0xffffffff805ba440`, size 2473; `_aio_multi_poll` = `0xffffffff805b9db0`, size 1610 (symbols_named_14.22.csv). [I]
- `aio_queue` = `0xffffffff805bc880` - cannot fail part-way, so the post-queue `0xe25` error branch is dead code; only the `0xe1e` copyout-failure branch is reachable (findings/kernel/aio_deep_analysis.md section 1 "Key Limitation"). [I]
- AIO entry 0x58 bytes (128-byte malloc class); per-request state 0x60; group base 0x58 (findings/kernel/aio_deep_analysis.md section 1; findings/state/DISCOVERIES.md AIO table). [I]
- `aio_get_data(665)` is a DEAD STUB (returns `0x4e`, sends SIGTRAP) - cannot be used for arb R/W (findings/state/DISCOVERIES.md AIO table). [I]

### Confirmed (live 14.00)

- `aio_init(670)` with config `{4,4,0...}` returns 0; `aio_submit_cmd(669)` READ on a socketpair fd returns 0, group created with ID `0x9F` / `0xA0` (findings/state/DISCOVERIES.md L78; findings/state/STATUS.md 2026-12-05). [M]
- The P9-2 error path IS reachable: submit with ids pointing at a PROT_NONE page triggers the copyout failure and the group is torn down with no kernel crash (findings/state/STATUS.md 2026-12-05; findings/state/DISCOVERIES.md L80, "P9-2 OK" notification). [M]
- `aio_multi_cancel(666)` and `aio_multi_delete(662)` always return -1 for groups created by submit; Sony hardened AIO post-Relapse (findings/state/DISCOVERIES.md L79; findings/state/STATUS.md). [M]

### Unproven / blocking facts

- The copyout happens BEFORE `aio_queue` finishes, so the sequential error path produces NO dangling I/O-worker reference and NO UAF. What is left is at most a dangling identifier that no longer names a live object, not a confirmed wrong-object teardown (findings/kernel/aio_deep_analysis.md section 1 clarification; findings/state/STATUS.md "P9-2 (submit error path)"). [M for reachability, I for the teardown reading]
- The "teardown of the WRONG group" reading is a hypothesis contingent on another LIVE group occupying the freed ID slot before cleanup, across a 3-bit generation (8-cycle) wrap in a tiny window. Slot reuse by a live group has never been demonstrated (findings/kernel/aio_deep_analysis.md section 1; findings/kernel/rw_candidates_1422_2026-12-04.md). [I]
- The Lapse-style `aio_multi_delete(662)` double-free is LIKELY PATCHED on 14.00 (new 8-byte generation field, kernel diff finding #10) and the `aio_multi_wait(663)` Relapse race is LOCK-CLOSED on 14.00 (findings/state/DISCOVERIES.md kernel-diff table and "Dead ends"). [I/confirmed-absence]

### Verdict

Unproven hypothesis, static-only. The error path is live-reachable but yields a clean teardown, not a UAF, in the sequential case. The exploitable version needs a concurrent live-group slot reuse that has not been shown and that also depends on the unresolved threading question. The AIO subsystem is otherwise well-locked (no bug in delete / wait / poll / cancel per passes 7-8). Fallback only, below H5.

---

## Lead 3 - namedobj 557/558 heap spray

STATUS: CONFIRMED GROOMING PRIMITIVE on 14.00. This is a real primitive, but it is a heap-grooming primitive only, not a kernel R/W primitive on its own.

### Mechanism

`namedobj_create(557)` allocates a small object in the 32-byte UMA/malloc zone, with 8 user-controlled bytes at obj+0x08, and returns a kernel-assigned sequential ID. `namedobj_delete(558)` frees by ID, releasing both the name buffer (0x20) and the object (0x18), two 32-byte-zone frees per delete. The full create -> delete -> reclaim cycle works and the reclaimed ID shows a bumped generation (findings/state/DISCOVERIES.md L72-73; findings/state/STATUS.md 2026-12-05 "NEW PRIMITIVE").

### Functions / RVAs / names (14.22, [I] carryover)

- `sys_namedobj_create` = `0xffffffff80ceee40`, size 381 (RVA `0xADEE40`) (symbols_named_14.22.csv). [I]
- `sys_namedobj_delete` = `0xffffffff80ceefc0`, size 168 (RVA `0xADEFC0`) (symbols_named_14.22.csv). [I]
- Allocation: 0x18-byte object in the 32-byte malloc zone; user controls 8 bytes at obj+0x08 (arg2 / rsi) (findings/state/DISCOVERIES.md L72). [I]

### Confirmed (live 14.00)

- `namedobj_create(557)` works from the sandbox; 8 objects created in one chain, all success; sequential kernel IDs `0x9F`, `0xA0`, ...; NO credential gate (findings/state/DISCOVERIES.md L72). [M]
- `namedobj_delete(558)` works with a pipe-patched ID, returns 0, frees both the name buffer and the object; full create -> delete -> reclaim confirmed with generation bump `0x9F` -> `0x209F` (findings/state/DISCOVERIES.md L73, cited as DISCOVERIES L73). [M]
- Scales: 130 sequential creates + 130 sequential deletes all succeed in one chain, IDs `0x9F` through `0x120` (findings/state/DISCOVERIES.md L101). [M]

### Unproven / limiting facts

- Reclaim is PROBABILISTIC, not LIFO: per-CPU UMA magazines are randomized per boot with a SHA-1-keyed CSPRNG and pop at a random index. A given freed slot is not deterministically returned on the next alloc (findings/state/DISCOVERIES.md "14.00 mitigations" collab row; findings/state/STATUS.md collab intel). [R/confirmed-on-console-by-collab]
- `namedobj_delete` frees `*(long*)obj`, so IF obj+0x00 can be aliased with controlled data it is a candidate arbitrary-free, but no 32-byte-zone victim object with a dereferenceable pointer has been identified, and no type confusion has been achieved (findings/state/STATUS.md 2026-12-05 "NEXT STEPS", items 1-2). [I/open]
- No kernel read, write, or leak has come out of this primitive. It is grooming only.

### Verdict

Grooming primitive (real, live-confirmed on 14.00). It is the strongest confirmed building block we have: two ungated, reliable 32-byte-zone allocator controls with a confirmed free/reclaim cycle. It needs (a) a same-zone victim object with a usable pointer field, and (b) a corruption or confusion step, to become anything more. By itself it is not a bug and not kernel R/W.

---

## Lead 4 - dce lifetime bug (/dev/dce)

STATUS: UNPROVEN HYPOTHESIS. A real lifetime anomaly is confirmed by static analysis, but no exploitable use of it has been found; the obvious ioctl targets are either locked or capability-gated.

### Mechanism

`dce_open` allocates a device context and stores it in thread-local storage and a global list keyed by PID. `dce_close` is 8 bytes (`xor eax,eax; ret`) and frees NOTHING, so the context and any ioctl-created objects are orphaned on close with no reference counting. Four ungated ioctls operate on that orphaned context. The hypothesis is that an orphaned-context lifetime mismatch becomes a UAF (findings/kernel/dce_hid_analysis_2026-12-07.md; findings/state/DISCOVERIES.md L92).

### Functions / RVAs / names (14.22, [I] carryover)

- `dce_open` = `0xffffffff808a1a40`, size 667 (RVA `0x691A40`); allocates 0x98 (152) bytes, ctx+0x80 = PID, ctx+0x68 = list head for ioctl-created objects, ctx+0x70 = next (symbols_named_14.22.csv; findings/kernel/dce_hid_analysis_2026-12-07.md). [I]
- `dce_close` = `0xffffffff808a1ce0`, size 8 (RVA `0x691CE0`) - `xor eax,eax; ret` (symbols_named_14.22.csv). NOTE: findings/state/STATUS.md / findings/state/DISCOVERIES.md cite this as `0xffffffff808a1c90`; the committed named map gives `0xffffffff808a1ce0`. Both agree on size 8 and the body. Treat the 8-byte stub as confirmed, the exact RVA as [I] carryover with a documented discrepancy. [I]
- `dce_ioctl` = `0xffffffff808a1cf0`, size 461 (RVA `0x691CF0`) (symbols_named_14.22.csv). [I]
- Ungated ioctls (no `ucred_caps0_bit62` check at dispatch): `0x80088209` -> FUN_80e755c0 (25B); `0x80288208` -> FUN_80e752f0 (325B); `0xc0588212` -> FUN_808a0ee0 (1157B, ring buffer manager); `0x80208218+` -> FUN_80a751e0 (3184B, GPU/display dispatch) (findings/kernel/dce_hid_analysis_2026-12-07.md). [I]

### Confirmed (static 14.22)

- `dce_close` frees nothing; context persists in TLS and the global list; no refcounting (findings/kernel/dce_hid_analysis_2026-12-07.md; findings/state/DISCOVERIES.md L92). [I]
- `/dev/dce` descriptor numbers vary by allocation order (historical fd 9, 17, 20, 21); the old POC hardcoded fd 5, so those calls were removed from the active batch (findings/state/DISCOVERIES.md L29). [M for the fd variance]

### Unproven / blocking facts

- The ring buffer manager FUN_808a0ee0 (`0xc0588212`) is FULLY decompiled and properly locked: objects are unlinked before free in cmd=1, the lock serializes concurrent access, and the context is never freed. NO UAF found there (findings/kernel/dce_hid_analysis_2026-12-07.md "NO obvious UAF"). [I]
- The 110-command GPU/display dispatch FUN_80a751e0 (`0x80308217` / `0xc0208219`) is GATED by `pn_fileno` (`0xffffffff80811680`), which checks bit 62 of sceCaps[0] (ucred+0x60) - the same system-capability gate the sandbox fails. It is NOT a weaker check (findings/kernel/dce_hid_analysis_2026-12-07.md "pn_fileno"; findings/state/DISCOVERIES.md L114). [I]
- Live 14.00 DCE case-10 ioctls (`0x80308217` and `0xC0308217`) both returned -1 - wrong ioctl number for 14.00 or a different sub-dispatch (findings/state/STATUS.md 2026-12-04 night). [M]
- No orphaned-context operation has been shown to touch freed memory. The lifetime anomaly is real but the exploit path from it is not.

### Related (for completeness, same analysis doc)

- HID ioctl `0x80084803` is UNGATED (`hid_ioctl` = `0xffffffff808a5080`, size 5536, RVA `0x695080`; handler FUN_80c75230, 209B) but FULLY decompiled and bounds-checked (arg1 <= 7, secondary index <= 0x17). NOT an OOB (findings/kernel/dce_hid_analysis_2026-12-07.md "/dev/hid"; findings/state/DISCOVERIES.md L93). [I]
- `workspace_ctrl(722)` is ungated (global-state check only) but mutex/condvar synchronized with validated copyout and internal-only vnode pointer. NO exploitable bug (findings/kernel/dce_hid_analysis_2026-12-07.md "workspace_ctrl"). [I]

### Verdict

Unproven hypothesis. The `dce_close` lifetime anomaly is confirmed and striking, but every concrete ioctl reached from the sandbox is either properly locked (ring buffer) or capability-gated (GPU dispatch), and the live case-10 probe returned -1. There is no demonstrated UAF. Needs a specific orphaned-object-vs-ioctl sequence that touches freed memory; none identified.

---

## Lead 5 - sysctl OID kind-flip

STATUS: DELIVERY TECHNIQUE, not a bug. It converts an existing write primitive into arbitrary 4-byte kernel R/W. It needs a corruption primitive that we do not have, and its only proposed bootstrap (cancel-666 byte-decrement) is a confirmed dead end.

### Mechanism

A read-only sysctl OID has `oid_kind` permission bits at +0x14 and a storage pointer `oid_arg1` at +0x18. Flip one byte of `oid_kind` (0x80 -> 0x70, high byte of kind) to make the node writable, then overwrite `oid_arg1` to point at any kernel address; `sysctl` read/write on that OID then reads/writes 4 bytes at the target. Result is arbitrary kernel R/W, 4 bytes at a time (findings/kernel/sysctl_oid_krw_technique.md).

### Functions / RVAs / names (14.22, [I] carryover)

- `sysctl_handle_int` = `0xffffffff80478758`, size 5 (RVA `0x268758`) - the OID handler the technique relies on (symbols_named_14.22.csv). findings/kernel/sysctl_oid_krw_technique.md cites `0x478758` for the same handler. [I]
- sysctl_oid struct: oid_kind +0x14, oid_arg1 +0x18, oid_arg2 +0x20, oid_name +0x28, oid_handler +0x30 (findings/kernel/sysctl_oid_krw_technique.md struct layout). [I]
- Candidate OID storage (14.22 RVAs): `kern.smp.cpus` base RVA `0x290f9e8`; `kern.smp.maxcpus` base RVA `0x290f8c0`; `walkCounter` (p1003_1b.prioritized_io, MIB [9,7]) RVA `0x3dc4438`; `nodeMutex` RVA `0x350f2f0`; `allprocLock` RVA `0x35c9e80` (findings/kernel/sysctl_oid_krw_technique.md tables). [I]

### Confirmed (live 14.00)

- sysctl reads are broadly usable: `kern.version` (MIB {1,4}), `hw.machine` (MIB {6,1}), `kern.usrstack` (MIB {1,33}) all work from the sandbox (findings/state/DISCOVERIES.md L94-95, L45). [M]
- sysctl WRITES to machdep OIDs `{7, 0x7FFFFBE0..0x7FFFFBFF}` all return -1 (rejected) (findings/state/DISCOVERIES.md L69; findings/state/STATUS.md 2026-12-05 marathon). [M]

### Unproven / blocking facts

- The kind-flip is NOT a bug: it presupposes an existing kernel write primitive to change the oid_kind byte and the oid_arg1 pointer. We have no such primitive on 14.00 (findings/kernel/sysctl_oid_krw_technique.md "Implementation Status": kind-flip and kread/kwrite both NOT YET IMPLEMENTED, gated on a race that has not fired). [I]
- The only proposed bootstrap, firing the `cancel(666)` arbitrary-decrement at `oid_kind+3`, is a CONFIRMED DEAD END: the decrement is 32-bit, not a byte, so flipping 0x80 -> 0x70 would need about 268 million calls (findings/state/DISCOVERIES.md AIO table and "Dead ends": "Sysctl kind-flip via cancel(666) byte-decrement ... 268M calls needed. IMPRACTICAL"). [I]
- The waiter-node decrement mechanism itself also depends on the AIO/race path, which is blocked (see Leads 1-2). [M/I]
- All OID storage RVAs are 14.22 .data carryover with no 14.00 anchor; a pre-write `oid_kind` readback via MIB is the stated safety net, not a validation (findings/kernel/sysctl_oid_krw_technique.md "14.22->14.00 Offset Carryover"). [I]

### Verdict

Delivery technique, dependent on an unachieved write primitive. If any lead above (or a future bug) ever yields even a one-byte or 4-byte-decrement kernel write, this is the clean, documented way to escalate it to full arbitrary R/W and then to the jailbreak write plan (ucred + filedesc, findings/kernel/verified_offsets_14.22.md "Jailbreak write plan"). As of now it has no live bootstrap and cannot stand alone.

---

## Summary table

| Lead | Mechanism | Primary RVA (14.22) | Grade of best live result | Classification |
|------|-----------|---------------------|---------------------------|----------------|
| 1. IPMI H5 | disconnect/connect double-free of ConnectRequest | sys_ipmimgr_call `0x7DD160` | [M] create=0, connect=-1 no-block; race BLOCKED (no server) | Unproven hypothesis (blocked on 14.00) |
| 2. AIO P9-2 | 669 copyout-failure error-path teardown | sys_aio_submit_cmd stub `0x3AAE10` | [M] error path reachable, clean teardown (no UAF) | Unproven hypothesis (static-only) |
| 3. namedobj 557/558 | 32-byte-zone create/delete/reclaim, gen bump 0x9F->0x209F | create `0xADEE40`, delete `0xADEFC0` | [M] full cycle confirmed, 130+130 in one chain | Grooming primitive (real), probabilistic reclaim |
| 4. dce lifetime | dce_close frees nothing, orphaned ctx + 4 ungated ioctls | dce_close `0x691CE0` | [I] 8-byte stub; [M] case-10 ioctl = -1 | Unproven hypothesis (no UAF found, ioctls locked/gated) |
| 5. sysctl OID kind-flip | flip oid_kind byte + redirect oid_arg1 for 4-byte R/W | sysctl_handle_int `0x268758` | [M] sysctl read OK, machdep writes rejected | Delivery technique (needs a write primitive; cancel-666 bootstrap dead) |

### Bottom line

Only one lead on this surface is a confirmed primitive today: namedobj 557/558, and it is grooming only. Everything that would turn grooming into kernel R/W (H5 double-free, AIO P9-2 UAF, a dce UAF, or the sysctl kind-flip bootstrap) is either blocked, static-only, or dependent on the unresolved 14.00 concurrency question. No 14.00 kernel read, write, or leak has been demonstrated from any lead here. All static offsets are 14.22 carryover [I] and must be readback-checked against the live 14.00 kernel before any write, since the 14.00 binary itself remains encrypted and undiffable.