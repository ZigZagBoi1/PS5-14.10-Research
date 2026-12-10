# IPMI subsystem, second review pass (kernel 14.22)

Date: 2026-11-27. LOCAL ONLY (contains kernel addresses). Code review only: nothing here
was run on a console or in an emulator. No trigger code was written.

Addresses are virtual addresses in the unslid 14.22 image (base `0xffffffff80210000`).
Names in quotes come from the kernel's own log strings; other names are descriptive.

Every claim is marked:

- **read** = seen in the decompiled C and/or the disassembly named next to it.
- **inferred** = concluded from other code or from FreeBSD conventions, not read directly.

Sources: existing `decomp_ipmi/`, `decomp_sony/sys622_ipmimgr_call.c`, and 75 newly
decompiled functions in `decomp_ipmi_new/` (symbol lists `symbols_ipmi_new.txt`,
`symbols_ipmi_new2.txt` in the same folder). In the new decompiles some callee names are
automatic guesses by the tool (`maybe_panic` is the assertion routine
`0xffffffff80ec8050`; `maybe___rw_wunlock_hard`, `maybe_mac_vnode_create_extattr`,
`maybe__rm_wunlock`, `maybe_softdep_flushworklist`, `acl_free` are log/trace helpers and
the names are wrong). Ignore those names.

## 1. Summary of findings

| ID | Where | Defect | Class | Gate on the path | Status |
|---|---|---|---|---|---|
| P2-1 | `0xffffffff80e2ee70`, command 0x12b (coredump info) | Space check counts only record payloads; the write cursor also advances by a 0x10-byte header per record. Two of the four record counts have no fixed upper limit. | Heap buffer overflow (CWE-131 / CWE-787) | Auth ID check (`…07` or `…06`) in the dispatcher | Check and cursor step **read in the disassembly** |
| P2-2 | "syscallSendReceiveDisconnect" helpers `0xffffffff8049fc60`, `0xffffffff804a0310`; sync receive `0xffffffff80cb0a20`; send async result `0xffffffff804c9910` | Client/session object (and in one place another thread's on-stack record) dereferenced after the lock and the reference were dropped. Seven sites. | Use after release (CWE-416 / CWE-362) | None in the dispatcher (commands 0x310, 0x320, 0x242) | All seven **read in the disassembly** |
| P2-3 | `0xffffffff809f1240`, command 0x46b (get client name) | One branch unlocks but never releases the reference it acquired | Reference leak (CWE-772) | None in the dispatcher | **Read in the disassembly**. No path found that reaches the branch (see text) |
| P2-4 | "syscallConnectWithWaitServer" `0xffffffff8059de50` → "setupConnectRequest" `0xffffffff8059f0b0` | 0x30-byte message header copied from a stack struct of which only 0x10 bytes are set | Uninitialised stack bytes placed in a message (CWE-908) | None | **Read** (decompile). Not copied to userland by the one consumer read |
| P2-5 | `0xffffffff805a7a60` (channel buffer alloc), `0xffffffff80d917c0` and `0xffffffff80d92560` (event alloc) | Allocations without the zero flag; correctness depends on every writer filling every byte a reader later uses | Hardening | n/a | **Read** for the flag value; meaning of the flag **inferred** |
| P2-6 | `0xffffffff80d92560`, command 0x202 | Each call queues one event object on the caller's own server; no limit on queue length | Unbounded allocation (CWE-770) | None | **Read** |
| P2-7 | "ipmimgr_proc_exit" `0xffffffff809f22d0` | Exit-time cleanup enumerates at most 0x1000 IDs per object type; the ID table index is 13 bits | Incomplete cleanup | n/a (kernel-internal) | Buffer size **read**; table capacity **inferred** |
| P2-8 | `0xffffffff80e2e6f0` (used by 0x129 and 0x12b) | Reads connection-block fields without taking the connection lock | Missing lock (data race on read) | Auth ID check | **Read** |

Nothing was found in the event-flag commands (0x490 to 0x493), the message-queue commands
(0x251 to 0x254, 0x456, 0x457), the single-value getters (0x302, 0x303, 0x463 to 0x46a),
`syscallSendDisconnectRes` (0x222), the 0x444 handler, or the list-style getters other than
0x12b. Details in section 4.

## 2. Credential / capability checks seen

All **read** in `decomp_sony/sys622_ipmimgr_call.c` and the handlers.

**Dispatcher (`0xffffffff809ed160`):**

- Parameter block length must be ≤ 0x40; it is copied into a zeroed 0x40-byte stack buffer
  by `0xffffffff809edfd0`.
- Commands 0x100, 0x102, 0x104, 0x106, 0x107, 0x120 to 0x12b, 0x12f to 0x133 (bit mask
  `0xf8fff000000d5` over `cmd − 0x100`): caller's credential must pass
  `ucred_authid_is_07` or `ucred_authid_is_06`, else `0x8002004e`.
- Commands 0x12d, 0x12e (mask `0x600000000000`): must pass `ucred_authid_is_07` or
  `0xffffffff808117c0`. That function compares the 64-bit value at `ucred+0x58` with
  `0x4800000000000022`, `0x480000000000002e`, `0x480000000000101f` (**read** in
  disassembly).
- Commands 0x271, 0x372, 0x473: must pass `ucred_authid_is_07`, or `0xffffffff808117c0`,
  or `0xffffffff80475510` (a jump to `0xffffffff80811840`, not read).
- Every other command has no check in the dispatcher. I saw no sandbox or capability test
  anywhere on the dispatcher path. Whether syscall 622 itself is filtered for sandboxed
  processes before reaching the dispatcher was not examined (same open question as BR-004).

**Per object (`ipmi_acquire_kid`, `0xffffffff80817270`):** the fourth argument selects an
owner test. `0x3ffffff` means "owner PID must equal the calling process's PID";
`0x7ffffff` means "any owner". Observed:

| Command | Handler | Owner test | Other test in handler |
|---|---|---|---|
| 0x10 "syscallPutTraceData" | `0xffffffff80e2e310` | none (uses `id_rlock` on a server ID only to read its name) | param length must be exactly 0x40 |
| 0x202 | `0xffffffff80d92560` | own server | type must be 1, two params must be 0 |
| 0x222 "syscallSendDisconnectRes" | `0xffffffff804a1f10` | any owner | caller PID must equal the connection's server PID (`cb+0x3c`), state byte must have 0x08, and `cb+0x4c` must equal the calling thread ID |
| 0x251 to 0x254, 0x456, 0x457 | `0xffffffff80d6d1f0`, `…d6dc90`, `…d6e3d0` | own client / own session | state must be connected |
| 0x302, 0x303, 0x310, 0x444 | `…9ef5f0`, `…59fe80`, `…49f910`, `…4c9370` | own object | |
| 0x463 to 0x46b | `…9ef910` … `…9f1240` | own object | |
| 0x490 to 0x493 (event flags) | `…9cea20`, `…9cf9d0`, `…9cfeb0`, `…9d0760` | own client (0x493: own session) | state must be `0x0402xxxx` with bit 4 |
| 0x124, 0x125, 0x126, 0x128, 0x12f to 0x133 | info getters | any owner | dispatcher auth-ID gate |
| 0x12b | `0xffffffff80e2ee70` | any owner | dispatcher auth-ID gate |
| 0x473 | `0xffffffff80e2e210` | n/a | param must be `0xa002431b`, 0; dispatcher gate |

"connectWithWaitServer" additionally tests the caller in "checkServerConfig"
(`0xffffffff8059f4a0`) with `0xffffffff808119c0` and `0xffffffff80811680` against server
flag bits at `server+0x7e` when client and server are different processes (**read**; the
two credential helpers were not read).

## 3. Findings

### P2-1. Coredump info packer under-counts the space each record needs

**Function:** `0xffffffff80e2ee70`, command 0x12b. Source:
`decomp_ipmi/ipmicmd_80e2ee70.c`. Helpers: `0xffffffff80e2bd90` (trace records),
`0xffffffff80e2cc60` (blocked-time records), `0xffffffff80e2e540` (object list),
`0xffffffff8094a610` "sceIpmiMgrGetServerDispatchInfo".

**Untrusted input:** the caller's output buffer size (`param_2+0x10`, accepted range
0x33438 to 0x100000), and, indirectly, the number of IPMI objects and busy server
threads that exist system-wide at the time of the call.

**What the code does (read).** It allocates a work buffer of `size − 0x28` bytes and
appends tagged records: an 8-byte tag, an 8-byte length, then the payload. Before each
group it checks the remaining space, then writes the group. The check multiplies the
record count by the **payload** size; the cursor moves by **payload + 0x10**:

| Group | Count source | Check requires | Loop consumes |
|---|---|---|---|
| trace records | ≤ 800 (0x9600 / 0x30) | `n*0x30 + 0x10` | `n*0x40` |
| blocked-time records | ≤ 256 (0x7000 / 0x70) | `0x10`, then `n*0x70 + 0x10` | `0x18 + n*0x80` |
| object list (servers + clients + sessions) | count returned by `…e2e540`; buffer is re-sized and the call repeated until everything fits; no fixed maximum | `(n << 6) \| 0x10` | `n*0x50` |
| dispatch info | count returned by `…94a610`; no fixed maximum | `n*0x30 + 0x10` | `n*0x40` |

Decompiled lines, object-list group:

```c
          if ((ulong)((iVar12 - (int)plVar13) + uVar11) < ((ulong)local_5c[0] << 6 | 0x10)) {
LAB_ffffffff80e2f4ef:
            local_80 = -0x7ffdffc9;
            goto LAB_ffffffff80e2f6fc;
          }
          uVar8 = 0;
          pvVar9 = __ptr_00;
          do {
            *plVar13 = 7;
            plVar13[1] = 0x40;
            FUN_ffffffff80460ce0(plVar13 + 2,pvVar9,0x40);
            plVar13 = plVar13 + 10;          /* long * : +0x50 bytes */
            uVar8 = uVar8 + 1;
            pvVar9 = (void *)((long)pvVar9 + 0x40);
            *__ptr = *__ptr + 1;
          } while (uVar8 < local_5c[0]);
```

Dispatch-info group:

```c
              if ((ulong)local_60 * 0x30 + 0x10 <= (ulong)(uVar11 + (iVar12 - (int)plVar13))) {
                uVar8 = 0;
                pvVar9 = __ptr_00;
                do {
                  *plVar13 = 8;
                  plVar13[1] = 0x30;
                  FUN_ffffffff80460ce0(plVar13 + 2,pvVar9,0x30);
                  *__ptr = *__ptr + 1;
                  plVar13 = plVar13 + 8;     /* +0x40 bytes */
```

Disassembly of the same two places:

```
80e2f3a8: shl  rcx, 6                      80e2f4ca: lea  rsi, [rcx + rcx*2]
80e2f3b3: or   rcx, 0x10                   80e2f4e0: shl  rsi, 4
80e2f3b7: cmp  rcx, rax                    80e2f4e4: add  rsi, 0x10
80e2f3ba: ja   0x80e2f4ef   ; error        80e2f4ea: cmp  rsi, rdx
...                                        80e2f4ed: jbe  0x80e2f4ff  ; proceed
80e2f3d3: mov  qword [r12], 7              80e2f516: mov  qword [r12], 8
80e2f3db: mov  qword [r12+8], 0x40         80e2f51e: mov  qword [r12+8], 0x30
80e2f3e4: call 0x80460ce0   ; copy 0x40    80e2f527: call 0x80460ce0  ; copy 0x30
80e2f3ed: add  r12, 0x50                   80e2f533: add  r12, 0x40
```

**Missing check.** The check passes whenever `n*0x40 + 0x10 ≤ remaining`, but the loop
writes `n*0x50` bytes. For any `n` with `n*0x40 + 0x10 ≤ remaining < n*0x50` the loop
writes past the end of the work buffer. The same holds for the dispatch-info group with
0x30 / 0x40.

The first two groups have fixed maximum counts, and the minimum accepted buffer size
(0x33438) is larger than their worst case even with the 0x10-per-record error
(8 + 0x12c10 + 800·0x40 + 0x18 + 256·0x80 = 0x27430; **inferred** from the buffer sizes
passed to the fillers). I found no fixed maximum for the last two groups.

A second consequence (**read**): "remaining" is computed in 32 bits as
`(base − cursor) + size`. Once the cursor is past the end this wraps to a large value, so
every later check passes. The cursor distance is then used as the input length for the
compression call `0xffffffff80babcf0`, which reads the same range.

**Bug class.** Incorrect size calculation leading to an out-of-bounds heap write, then an
out-of-bounds read of the same region.

**Suggested fix.** In each check use the full per-record size (payload + 0x10): `n*0x40`
for trace and dispatch records, `n*0x80` for blocked-time records, `n*0x50` for object
records. Compute "remaining" in 64 bits as `end − cursor` and fail if `cursor > end`.
Better, replace the four open-coded loops with one bounded "append record" helper.

**Path gate.** Dispatcher requires auth ID `…07` or `…06` for 0x12b (**read**).

### P2-2. Object fields read after the lock and the reference are released

**Functions and sites (all read in the disassembly):**

| # | Function | Call to release | Read after it |
|---|---|---|---|
| 1 | "sendDisconnectCmd" part of SendReceiveDisconnect, `0xffffffff8049fc60` | `8049fe0f` | `8049fe14`–`8049fe2a`: `[obj+0x28]`, then `[cb+0x20]` |
| 2 | same | `8049fed3` | `8049fedf`: `[r15+0x24]`, where `r15` is an entry of the list at `cb+0x438` |
| 3 | same | `804a0012` | `804a0017`–`804a0026`: `[cb + i*4 + 0x3b8]` |
| 4 | same | `804a0053` | `804a0058`–`804a0067`: `[cb + i*4 + 0x3f8]` |
| 5 | receive half, `0xffffffff804a0310` | `804a04b1` | `804a04b6`–`804a04c2`: `[cb+0x20]` |
| 6 | sync receive, `0xffffffff80cb0a20` | `80cb0d61` | `80cb0d66`–`80cb0d77`: `[cb+0x20]` |
| 7 | "syscallSendInvokeAsyncMethodRes…", `0xffffffff804c9910` | `804c9dfb` | `804c9e00`–`804c9e13`: `[cb+0x20]` |

Reached from commands 0x310 (sites 1 to 5), 0x320 (site 6), 0x242 (site 7). None is in an
auth-ID-gated range.

**Untrusted input:** timing only. A second thread of the same process can call
`destroyClient` / `destroySession` (commands 3 and 5) on the same ID. Sites 1, 5, 6 and 7
are on the branch taken when the connection is **not** in the connected state; for a
client, the idle and disconnected states are the ones in which `destroyClient` from
userland is permitted (`(state byte & 0x11) != 0`, **read** in
`decomp_ipmi/ipmi_c7eae0.c`).

**Decompiled lines.** Site 1 (`decomp_ipmi_new/sendrecv_disc_send_49fc60.c`):

```c
    if ((*(uint *)(lVar9 + 0x20) & 0x4000000) == 0) {
      sx_xunlock(lVar9,0,0);
      ipmi_release_kid(param_2,0x8004,0);
      uVar5 = *(uint *)(*(long *)(local_78 + 0x28) + 0x20);
      *(byte *)param_6 = (byte)*param_6 | 0xb;
      *(ulong *)(param_6 + 2) = (ulong)uVar5;
      uVar7 = 3;
    }
```

Site 2, same file. `plVar12` walks the list of "BlockTimeInfo" records at `cb+0x438`;
each record lives on the kernel stack of whichever thread linked it:

```c
      } while ((*(uint *)((long)plVar12 + 0x24) != 0x120) &&
              ((*(uint *)((long)plVar12 + 0x24) & 0xffffffe0) != 0x200));
      sx_xunlock(lVar9,0,0);
      ipmi_release_kid(param_2,0x8004,0);
      uVar7 = (ulong)*(int *)((long)plVar12 + 0x24);
```

Sites 3 and 4, same file:

```c
      sx_xunlock(lVar9,0,0);
      ipmi_release_kid(param_2,0x8004,0);
      uVar7 = (ulong)*(uint *)(*(long *)(local_78 + 0x28) + 0x3b8 + uVar7 * 4);
```

Site 5 (`sendrecv_disc_recv_4a0310.c`):

```c
  if ((*(byte *)(lVar7 + 0x23) & 8) == 0) {
    sx_xunlock(lVar7,0,0);
    ipmi_release_kid(param_2,0x8004,0);
    uVar1 = *(uint *)(*(long *)(local_40 + 0x28) + 0x20);
```

Site 6 (`decomp_ipmi/ipmi_sync_recv_cb0a20.c`, line 401):

```c
      FUN_ffffffff80e798b0(lVar17,0,0);
      ipmi_release_kid(param_2,0x8004,0);
      uVar6 = 3;
      uVar9 = *(uint *)(*(long *)(local_40 + 0x28) + 0x20);
```

Site 7 (`decomp_ipmi/ipmicmd_804c9910.c`, line 101):

```c
            FUN_ffffffff80e798b0(lVar9,0,0);
            FUN_ffffffff80817330(param_2,0x8002,0);
            local_160 = 3;
            uVar10 = 0x2420004;
            local_150 = (ulong)*(uint *)(*(long *)(local_100 + 0x28) + 0x20);
```

**Missing check.** `ipmi_release_kid(id, type, 0)` frees the object itself when the count
reaches zero and the object is marked for destruction (**read**,
`decomp_ipmi/ipmi_release_kid.c`); for a client it first zeroes `obj+0x28` and may free the
connection block (`ipmi_client_cleanup`, `0xffffffff80c7de80`, **read**). After the call
the thread owns neither the object nor the connection block nor, at site 2, the other
thread's stack record, yet it reads all three.

**Where the value goes (read).** Into the 8-byte "opt64" slot of the per-call error record,
which the callers pass to the trace writer `0xffffffff80e2b5f0` and to the
"_ipmimgrRaiseException" log line. I did not see it copied directly to the caller.

**Bug class.** Use after release / missing lock; same family as BR-004 A, but a read
instead of a write.

**Suggested fix.** Read the state word (and at site 2 the record's type field) into a
local while the connection lock is still held, then unlock and release. At every site the
value is already in a register a few instructions earlier.

### P2-3. "Get client name" leaks a reference on one branch

**Function:** `0xffffffff809f1240`, command 0x46b. Source:
`decomp_ipmi/ipmicmd_809f1240.c`.

**Untrusted input:** client ID.

**Decompiled lines:**

```c
  iVar4 = ipmi_acquire_kid(param_1,0x8004,&local_60,0x3ffffff);
  if (iVar4 == 0) {
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    if ((*(byte *)(*(long *)(local_60 + 0x28) + 0x23) & 0x20) == 0) {
      FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
      iVar5 = 0;
      FUN_ffffffff80e798b0(*(undefined8 *)(local_60 + 0x28),0,0);
      FUN_ffffffff80817330(param_1 & 0xffffffff,0x8004,0);
      ...
    }
    else {
      bVar3 = true;
      uVar7 = 0;
      FUN_ffffffff80e798b0(*(long *)(local_60 + 0x28),0,0);
      iVar4 = 2;
      lVar6 = 0x46b0001;
    }
  }
```

Disassembly: `809f12d8: test byte [rdi+0x23], 0x20` / `809f12dc: jne 0x809f1364`; the
target block calls only the unlock (`809f1371: call 0x80e798b0`) and falls into the trace
code at `809f1381`. There is no call to `0x80817330` on that path (**read**).

**Missing step.** `ipmi_release_kid` in the else branch. A leaked reference keeps the
object and its ID-table slot alive permanently.

**Reachability as read.** State byte 0x20 ("destroyed") is written in `destroyClient`
only after `ipmi_destroy_kid` has marked the object, and a marked object cannot be
acquired (**read**, `ipmi_c7eae0.c`, `ipmi_destroy_kid.c`, `ipmi_acquire_kid.c`). So I
found no way to enter this branch. The sibling getters (0x467, 0x469) release before
testing the flag and do not have the problem.

**Bug class.** Reference leak on an error path (latent).

**Suggested fix.** Add the release, or restructure like 0x467 (`0xffffffff809f0730`):
unlock, release, then branch on the saved flag.

### P2-4. Connect request header copied from a partly initialised stack struct

**Functions:** "syscallConnectWithWaitServer" `0xffffffff8059de50` (caller),
"setupConnectRequest" `0xffffffff8059f0b0` (callee).

**Untrusted input:** none needed; the bytes are whatever the connecting thread's kernel
stack holds.

**Decompiled lines.** Caller (`decomp_ipmi/ipmicmd_8059de50.c`, line 229):

```c
        local_80 = 1;
        local_88 = param_3[1] + 0x154;
        iStack_7c = param_2;
        local_e4 = FUN_ffffffff8059f0b0
                             (local_108,&local_88,*param_3,param_3[1],&local_110,&local_b0);
```

Callee (`decomp_ipmi/conn_alloc_request_f0b0.c`):

```c
  lVar5 = FUN_ffffffff805a7a60(*(undefined8 *)(lVar4 + 0x70),*param_2 + -0x120);
  ...
  chan_write_k(lVar5,0,param_2,0x30);
  chan_write_k(lVar5,0x30,&local_40,4);
```

**Missing initialisation.** `&local_88` is used as a 0x30-byte header. Only offsets 0x00
(8 bytes), 0x08 (4 bytes) and 0x0c (4 bytes) are assigned. Offsets 0x10 to 0x2f are the
neighbouring stack slots; `local_88`/`local_80` were also used earlier in the function as
a time value (**read**). All 0x30 bytes go into the request buffer.

**Where the bytes go (read).** The server side, "syscallReceivePacket"
`0xffffffff809ee020`, reads the 0x30 header back into its own stack struct, overwrites
offset 0x10, and copies out only the first 0x18 bytes; the client's data is copied from
offset 0x30. So in the consumer I read, the unset bytes at 0x18 to 0x2f stay in the
kernel. I did not look for other readers of that buffer.

**Bug class.** Use of uninitialised memory (hardening as found).

**Suggested fix.** Zero the 0x30-byte header before filling it.

### P2-5. Channel buffers and event objects are allocated without zeroing

**Functions:** "allocChannelBuf" `0xffffffff805a7a60`; event alloc `0xffffffff80d917c0`
and the inline copy in `0xffffffff80d92560`.

**Decompiled lines:**

```c
    puVar2 = (undefined8 *)uma_zalloc(DAT_ffffffff836dfb60,0,2);   /* buffer header */
    ...
          puVar3 = (undefined8 *)uma_zalloc(DAT_ffffffff836dfb58,0,2);   /* 0x200-byte block */
```

```c
  lVar2 = uma_zalloc(DAT_ffffffff83f66188,0,2);      /* event */
```

Every other IPMI zone allocation I saw passes `0x102` (**read**). Flag 2 without 0x100 is
"wait, do not zero" by FreeBSD convention (**inferred**).

**Why it matters.** A message's readable length is the size it was allocated with, so any
sender that reserves more bytes than it writes hands stale zone contents to the receiver.
The senders I read (message queue send, disconnect request and response, async invoke)
write exactly what they reserve, and cancel the send when a user copy fails. Event
objects are read at +0x10, +0x18 and, for type 0x40, +0x1c; each producer I read sets the
fields its type's consumer reads. So no disclosure was found; the property rests on every
present and future sender being exact (P2-4 is an example of a header that is not fully
set).

**Suggested fix.** Pass the zero flag for the buffer blocks and the event zone, or zero the
unwritten tail in "endSendChannel".

### P2-6. Command 0x202 queues events without a limit

**Function:** `0xffffffff80d92560` → "notifyEvent" `0xffffffff80d922b0` →
"notifyEventToNext" `0xffffffff80d91fe0`.

**Untrusted input:** the number of calls.

**Decompiled lines:**

```c
    if ((*(long *)(param_3 + 2) == 0) && (*(long *)(param_3 + 4) == 0)) {
      lVar4 = uma_zalloc(DAT_ffffffff83f66188,0,2,param_4,param_5,1);
      ...
      *(int *)(lVar4 + 0x10) = *param_3;
      iVar3 = FUN_ffffffff80d922b0(uVar5,lVar4,0x3ffffff);
```

```c
  plVar1 = *(long **)(param_1 + 0x20);
  if (plVar1 == (long *)0x0) {
    ...
      *(long **)(param_1 + 0x38) = param_2;
    ...
    *(int *)(param_1 + 0x44) = *(int *)(param_1 + 0x44) + 1;
    return;
  }
```

**Missing check.** When no thread is waiting, the event is appended and a 32-bit counter
incremented; nothing compares the counter with a maximum. The allocation waits for
memory. The target must be a server owned by the caller.

**Bug class.** Allocation without limit.

**Suggested fix.** Cap the queue length per server (or coalesce type-1 wake-up events: one
pending wake-up is enough).

### P2-7. Exit-time cleanup handles at most 0x1000 IDs per type

**Function:** "ipmimgr_proc_exit" `0xffffffff809f22d0`
(`decomp_ipmi_new/ipmimgr_proc_exit.c`).

**Decompiled lines:**

```c
  __ptr = malloc(0x4000);
  ...
    id_enumerate(DAT_ffffffff8277e210,0x8002,__ptr,0x4000,&local_34);
    if (local_34 != 0) {
      uVar2 = 0;
      do {
        destroy_session_4a08b0(*(undefined4 *)((long)__ptr + (long)(int)uVar2 * 4),param_2,0);
```

`id_enumerate` (`0xffffffff805a23e0`) lists every live ID of the given type in the global
table, for all processes, and stops storing when the buffer is full (**read**). The
destroy routines then skip objects owned by other processes. IDs are
`(generation << 13 | index) & 0xffff`, so the index is 13 bits and the table can hold more
than 0x1000 entries (**inferred** from that expression; the table's configured maximum
was not read).

**Missing handling.** If more than 0x1000 objects of one type exist system-wide, objects
of the exiting process in higher slots are never destroyed. They keep the dead process's
PID as owner. The function also returns without any cleanup if the allocation fails.

**Bug class.** Incomplete cleanup / object lifetime.

**Suggested fix.** Loop until an enumeration returns fewer IDs than the buffer holds, or
keep a per-process list of IPMI objects.

### P2-8. Object-list filler reads connection-block fields without the lock

**Function:** `0xffffffff80e2e6f0` (`decomp_ipmi_new/kidinfo_fill_e2e6f0.c`), used by
commands 0x129 and 0x12b.

```c
          local_70 = *(undefined8 *)(*(long *)(local_88 + 0x28) + 0x1a0);
          local_64 = *(undefined4 *)(*(long *)(local_88 + 0x28) + 0x20);
          local_40 = *(undefined2 *)(*(long *)(local_88 + 0x28) + 0x38);
          lVar5 = *(long *)(*(long *)(local_88 + 0x28) + 0x460);
          if (lVar5 != 0) goto LAB_ffffffff80e2e890;
          ...
          local_3e = *(undefined2 *)(lVar5 + 8);
```

A reference is held, so the object and block stay allocated, but `cb+0x460` (pointer to
the peer session object) is read and then dereferenced with no connection lock. Every
other reader of that pointer I saw holds the lock. Whether the peer object can be freed
while the pointer is still set was not established.

**Suggested fix.** Take the connection lock around the block, as
`0xffffffff80948480` does.

## 4. Reviewed with no finding

Each line: what was checked. All **read** unless marked.

- **Single-value getters** 0x302 `…9ef5f0`, 0x463 `…9ef910`, 0x464 `…9efd10`, 0x465
  `…9f0110`, 0x466 `…9f04b0`, 0x467 `…9f0730`, 0x468 `…9f0a10`, 0x469 `…9f0d00`, 0x46a
  `…9f0fe0`: own-object test, value read under the lock, fixed-size copy-out (4, 8 or
  0x19 bytes) from a stack variable or from the 0x20-byte name buffer (allocated zeroed,
  filled with a 0x20 limit). Values copied out are IDs, PIDs, or 8-byte values that
  userland supplied at creation (`server+0x48`, `server+0x90`, `cb+0x1b0`, `cb+0x8f8`).
- **0x303** `…59fe80`: takes global lock then connection lock, flags a matching connect
  request or the connection, wakes the sleeper. Balanced unlock and release.
- **0x444** `…4c9370`: slot loop bounded by `cb+0x70` (≤ 16 at creation) over 0x28-byte
  slots at `cb+0x5f8`; balanced.
- **0x222 "syscallSendDisconnectRes"** `…4a1f10`: tests listed in section 2; sends a fixed
  0xc-byte message on the client's 0x2000-byte channel (`cb+0x1a8`), looked up by ID after
  the locks are dropped. The assertion on "beginSendChannel = ENOMEM" cannot fire for a
  0xc-byte message on a 0x2000 channel.
- **Event flags** 0x490 wait `…9cea20`, 0x491 poll `…9cf9d0`, 0x492 cancel `…9cfeb0`,
  0x493 set `…9d0760` + `…9d04a0`: index checked against `cb+0x190` (≤ 16 at creation;
  16 slots of 0x20 bytes at `cb+0x1b8`, each initialised with attribute 0x21). The waiter
  links two on-stack records, drops its reference with the "do not free" option, sleeps,
  re-acquires by ID and compares the object's generation. Destroy paths
  (`0xffffffff8074bda0`, `…74be60`, "cancelEventFlagAll" `…9ce860`) unlink every waiter
  and every BlockTimeInfo record under the connection lock before the block can be freed,
  and clear the "linked" flags the waiter tests. The branch where the waiter's own release
  is the last one frees the object with the on-stack BlockTimeInfo still linked and then
  hits the "still linked" assertion; I found no ordering that reaches it, because a
  destroyer needs the connection lock that the waiter holds until it sleeps.
- **Message queue** 0x251/0x252 "getMessage" `…d6d1f0`, 0x253/0x254 "sendMessage"
  `…d6dc90`, 0x456/0x457 "getMessageBySessionKid" `…d6e3d0`: queue index checked against
  `cb+0x88` (≤ 32; 32 channel IDs at `cb+0x878`). Send size must be < 0x7fff9; buffer is
  size + 8 and exactly that is written. Receive rejects a buffer size ≥ 2^64 − 8, reads
  the 8-byte header, and compares `header.len − 8` with the caller's size before copying;
  an under-sized `header.len` makes the subtraction wrap to a large value and takes the
  "too small" branch. Copies go through the bounded channel read.
- **0x310 "syscallSendReceiveDisconnect"** `…49f910`, apart from P2-2: the scan loops are
  bounded by `cb+0x58` and `cb+0x70`; the request is a fixed 0x38-byte message; the reply
  must be type 4; every exit unlinks the BlockTimeInfo record or it was unlinked by
  destroy.
- **0x202, event queue** `…d922b0`, `…d92440`, `…d91fe0`, `…d92140`: list operations under
  the server's event lock (`server+0xa0`); apart from P2-6.
- **Channel lifetime** "deleteChannel" `…5a8500`, "cancelChannel" `…5a9ed0`,
  "cancelWaitChannelByReqKid" `…5aa200`, channel cleanup `…5a8120`, flush `…5a9fc0`,
  "tryBeginReceiveChannel" `…5a9ca0`: a thread that has begun a send or receive holds a
  reference and the channel's owner-thread token (`chan+0x70`), buffers are freed only at
  the last release. Buffer list changes made outside the channel lock are made by the
  token holder.
- **destroySession** `…4a08b0`: only the channel-ID snapshots and close loops were read.
  Three fixed arrays (16, 16, 32 IDs) are copied whole; the loops that walk them use
  counts limited to 16, 16, 32 at client creation.
- **destroyServer** `…c7dee0`: only the three 64-entry stack arrays were checked. Linked
  connections per server are capped at 0x40 in "checkServerConfig" and in createServer
  (**read**). That the claimed-connect-request array cannot exceed 64 is **inferred** from
  "a request names a server only after its client is linked to it".
- **Privileged getters** 0x124/0x125 `…9482d0`/`…948c60` + filler `…948480` (takes the
  connection lock; 0x7e8-byte zeroed struct), 0x126 `…948e10` (0x68-byte zeroed struct),
  0x128 `…949220`, 0x12f `…949570`, 0x130/0x131 `…949790`/`…949da0` + `…949940`, 0x132
  `…949f50`, 0x12a `…94acb0` + `…94a610`, 0x129 `…e2ea70` + `…e2e540` + `…e2e6f0`, 0x121
  `…e2d010` + `…e2cc60`, 0x100-range list `…947dc0`: caller's size ≤ 0x100000 (0x7000 for
  0x121); a record is written only when `running_count * record_size ≤ size`; copy-out
  length is `records_written * record_size`. `…94a610` uses a 0x630-byte scratch area and
  stops at 33 records per server. In `…e2e540` the three chained calls subtract only
  the written count from the remaining size, so it cannot go negative.
- **0x10 "syscallPutTraceData"** `…e2e310`: fixed fields from the 0x40-byte parameter
  block into a trace record; the name copy is 0x19 bytes into a 0x20-byte zeroed buffer.
- **0x12d / 0x12e** `…e2b850`, `…e2ba40`: trace-ring control under a mutex; ring index
  wraps at 800.
- **0x271 / 0x372** `…e2d520`, `…e2e0c0`: PID lookups under the process-list lock, then
  `…e2d610` (only outlined, see section 5).

## 5. Not reviewed

- `_getIpcBlockerPid` `0xffffffff80e2d610` (0x271, 0x372): only the list of copies and
  allocations was looked at, not the logic. It copies into two global tables
  (`0xffffffff84007148`, `0xffffffff84007190`); their index bounds were not checked.
- 0x473 `0xffffffff80e2e210`: calls `pfind` and then `0xffffffff80ecc9a0`; whether the
  process lock that `pfind` normally returns holding is released was not checked. Callees
  `…ecc9a0`, `…ecaf80` not read.
- `destroyServer` `…c7dee0` and `destroySession` `…4a08b0` bodies beyond what section 4
  states (lock ordering, the wait loops, request freeing). `destroySession` sleeps on the
  connection block; that path was not followed.
- Channel wait `…5a87f0` (only outlined), `…5a90e0`, `…5a9800` "cancelReceiveChannel",
  `…5a8fb0` "cancelSendChannel", `…5a9900` end-receive.
- Server receive helpers `…9f14f0` (event 0x10), `…9f1910` (events 0x20/0x50/0x60),
  "pollEvent with wait" `…d917f0`.
- Sync-invoke helpers `…cb2330`, `…cb29a0`, `…caf680`; `…74bf50`; `…e2d400`; `…e2ebc0`;
  trace writers `…e2b5f0`, `…e2b650`; callout handler `0xffffffff8046ced0` armed by 0x12e.
- Credential helpers `…811680`, `…8119c0`, `…811840`, and the two `ucred_authid_is_*`
  functions.
- Whether P2-1's last two record counts have a limit somewhere outside the functions read
  (for example a system-wide cap on IPMI objects below the ID table size).
- For P2-4 and P2-5: other readers of connect-request buffers and other senders (sync
  result `…cb1740`, async result `…4c9910`, async invoke beyond its header) were not
  re-checked byte for byte.
- No search of kernel strings containing "ipmi"/"Ipmi" for functions outside the syscall
  622 call tree was done; coverage here is the dispatcher's handlers and their callees.
- No comparison with other firmware versions. Nothing was executed.
