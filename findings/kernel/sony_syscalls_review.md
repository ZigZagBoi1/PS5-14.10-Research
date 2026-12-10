# PS5 kernel 14.22 — Sony syscall review

Source: `V14.22/PS5_kernel_1422.elf`. LOCAL ONLY. Static analysis only; nothing was run on a console. Addresses are at the link base.

Decompiled C for all 184 implemented Sony syscalls (numbers 532–734) is in `decomp_sony/`, one file per handler, named `sys<number>_<name>.c`. Names come from the kernel's own `syscallnames[]` table. Callees are mostly unnamed (`func_0x…`) because these were decompiled from a project without full auto-analysis.

## Result

No memory-safety defect was found in the handlers read. 33 handlers have been read across four passes, the fourth going into IPMI's message paths (five of them only for how they bound their counts, and the two largest only in part), plus the object ID table they share. The other 151 were decompiled but not read. One finding from the third pass changes the standing of an existing report: `mdbg_service` has no privilege check at entry (see below). The fifth pass found one lifetime defect in IPMI connect (H4 below): a write to the client object after its reference and locks are dropped; narrow, untested. The sixth pass found that disconnect can free a connect request and reset the client state under a thread still sleeping in connect (H5), which widens H4 and can lead to a panic or a use of a freed request; also untested.

## Syscall numbers in the earlier reports are off by 3

The files in `M:\PS5\bug-reports` use syscall numbers that are 3 higher than the real ones. The handler addresses in those reports are correct; only the numbers are wrong.

| Number in bug reports | Handler | Real number | Real name |
|---|---|---|---|
| 535 | `0xffffffff80d181d0` | 532 | `regmgr_call` |
| 604 | `0xffffffff80ecdbf0` | 601 | `mdbg_service` |
| 654 | `0xffffffff804c5b30` | 651 | `prepare_to_resume_process` |
| 707 | `0xffffffff8084efd0` | 704 | `apr_ctrl` |
| 709 | `0xffffffff80c084a0` | 706 | `begin_app_mount` |
| 725 | `0xffffffff8085cc40` | 722 | `workspace_ctrl` |
| 732 | `0xffffffff80c0eb60` | 729 | `fgcinfo_add` |

How I know which is right: slot 20 of the table at `0xffffffff810aa950` is `getpid` by its code (it returns `p_pid`), slots 1–7 have the argument counts of `exit`/`fork`/`read`/`write`/`open`/`close`/`wait4`, and the name table has the same 735 entries with `regmgr_call` at 532, `jitshm_create` at 533 and `mdbg_service` at 601.

Consequences:

- **BR-001** calls the mDBG syscall "604". It is 601. Fix this before submitting.
- **R7** ("syscalls 744/745 point into the ACPI interpreter"): the table has 735 entries (0–734). Slots 744/745 do not exist; with the +3 shift they would be 741/742, which are also past the end. Whatever was read there is not a syscall entry.
- Any console test that invoked one of these by the shifted number called a different syscall. For example, real 604 is `dl_get_metadata`. The "refused with EPERM on retail 14.10" observation for mDBG in R6 should be re-checked against which number was actually called.

## Who can call what

Checks inside the handler body only; Sony may also filter syscalls per process before dispatch, which I did not look at.

- 62 of the 184 handlers contain a credential check (capability bit, auth ID or `priv_check`) in their own body.
- 122 do not. Many of those are thin wrappers that check in a callee, so this is an upper bound on "ungated", not a count.

## Handlers read

| # | Name | Gate in handler | Finding |
|---|---|---|---|
| 533 | `jitshm_create` | two credential checks (`0xffffffff80811cb0`, `0xffffffff80811d10`) | Size must be a multiple of 0x4000 and flags within 0x37. Total executable-alias size is capped (0x4100000) under a mutex. Allocations are zero-initialised. Error paths free what was allocated. No defect found. |
| 534 | `jitshm_alias` | same two checks | Requested protection must be a subset of the original object's flags, else EACCES. File type is checked (0xe) before the object is used. References are taken and dropped in balance on the paths read. No defect found. |
| 548 | `batch_map` | none | Each 0x20-byte entry is copied to the stack one at a time; addresses and lengths must be 0x4000-aligned and `addr + len` must not wrap. The entry count has no upper limit but nothing is sized by it. No defect found. |
| 568 | `budget_create` | caps bit 62 | Entry count must be below 15, type below 5. Every error path frees all four allocations. No defect found. |
| 570 | `budget_get` | caps bit 62 | Copies entries into a stack buffer that holds exactly 14. The default-budget branch clamps the user count to 14. The object branch is bounded by the object's own count, which `budget_create` limits to 14. `budget_set` (571) does not change that count (see second pass), so the bound holds. |
| 592 | `dynlib_get_list` | none | Buffer is sized from the kernel's module count; the user capacity is checked before and during the fill. No defect found. |
| 616 | `thr_get_name` | bit 62 only for other processes | 0x20-byte stack buffer, zeroed, bounded copy, copy-out of string length + 1. No defect found. |
| 674 | `virtual_query_all` | callee check | Copies out at most 0x48 bytes per entry; the 0x48-byte record is zeroed before it is filled in both loops (confirmed in the helper `0xffffffff80ce21f0`). No uninitialised stack disclosure. |
| 701 | `apr_resolve` | SDK-version check | Path count must be 1–0x400. The 1024-bit stack bitmap matches that limit. Each path is copied with a 0x400 limit into a 0x400 buffer, and prefix + path is checked against 0x401 before the join. The cleanup half copies out only constants and counters and frees both buffers on every exit. No defect found. |
| 709 | `streamwrite` | SDK-version check | Length must be 1–0x40 and is copied into a 0x48-byte stack buffer; each command then requires an exact length. No defect found. |
| 662, 663, 664, 666 | `aio_multi_delete` / `wait` / `poll` / `cancel` | none | (662 body now read, see seventh pass.) Only the count handling was read: all four reject counts outside 1–128 before any allocation or copy. Bodies not read. |
| 669 | `aio_submit_cmd` | none | Count must be 1–128 and priority 1–3. Allocations and the on-stack array (at most 512 bytes) are sized from the clamped count. Read to line 233 of 398. |

## Second pass

Decompiled sources for this pass: `decomp_sony/`, `decomp_idtable/`, `decomp_idusers/`.

### Object ID table (shared by evf, osem, aio, budget, named objects, IPMI)

Functions (my names): `id_alloc` `0xffffffff805a24d0`, `id_set` `…5a29d0`, `id_delete` `…5a2a20`, `id_unlock` `…5a2aa0`, `id_rlock` `…5a2ad0`, `id_wlock` `…5a2e90`. Each entry is 0x30 bytes: `+0x00` per-entry sx lock, `+0x08` name, `+0x10` object, `+0x18` owner tag, `+0x20` type, `+0x26` state (1 free, 2 allocating, 3 live), `+0x28` generation. An ID is the slot index plus the low 3 bits of the generation.

I checked this for the stale-lookup race it invites: thread A validates an ID, then sleeps on the entry lock while B deletes the object and C reuses the slot for a different type. The generation is only 3 bits, so it cannot be the protection.

It is safe. Before sleeping, A writes its own thread pointer into the owner tag. `id_alloc` overwrites the tag when it claims a slot, and so does every other lookup. After waking, A accepts the entry only if the tag is still its own; otherwise it starts over and re-checks generation, state and type. A plain delete with no reuse leaves state at 1, which A also rejects. So a waiter cannot be handed an object of another type, and two concurrent deletes cannot both succeed.

Type values in use: 0x110 (evf), 0x120 (osem), 0x160 (aio), 0x2000 (budget and others), 0x8001–0x8008 and 0x8010 (IPMI, in a separate global table), and 0x1000 | user value for named objects.

Named objects let userland choose the low 16 bits of the type, always with bit 0x1000 forced on. The only kernel lookup with that bit set is type 0x1107 at `0xffffffff80e18d80`, and it reads the entry as a named object (it compares the stored user value), so there is no cross-type confusion through that route. The IPMI types are validated against a fixed set at creation and live in a different table from the per-process one.

### Handlers

| # | Name | Gate in handler | Finding |
|---|---|---|---|
| 538–540, 542 | `evf_create` / `delete` / `open` / `wait` | none | Flag combinations are validated. Names are copied with a 0x20 limit into a 0x20 buffer. Named event flags are reference-counted and freed only when the count reaches zero. Error paths free both allocations. `evf_wait` copies fixed 4- and 8-byte values. No defect found. |
| 557, 558 | `namedobj_create` / `delete` | none | Name copied with a 0x20 limit. Delete takes the entry's exclusive lock, removes it, then frees, which the ID-table logic above makes safe against a concurrent delete. The 0x18-byte object is allocated without zeroing and its last 8 bytes are never written; I found no reader of them. |
| 571 | `budget_set` | caps bit 62 | Attaches the calling process to a budget. Does not touch the budget's entry count. One-shot per process. |
| 587 | `get_authinfo` | `priv_check(0x2ae)` for full data | 0x88-byte buffer zeroed first. Without the privilege only a short list of auth IDs and three capability bits are returned. Visibility of another process is checked before reading it. No defect found. |
| 593, 660 | `dynlib_get_info` / `dynlib_get_info2` | none | Caller's size field must equal 0x160. The 0x160-byte heap buffer is zeroed at the start of the filler (`0xffffffff80554550`) before copy-out. No heap disclosure. |
| 598 | `dynlib_get_proc_param` | none | Two fixed 8-byte copy-outs. |
| 607 | `get_self_auth_info` | none | Path copied with a 0x400 limit into a zone buffer that is freed on every exit. Fixed 0x88-byte copy-out. The file-parsing callees were not read. |
| 629 | `physhm_open` | credential check on path prefix | Path limit 0x400, buffer freed on every exit. |
| 649 | `dynlib_get_obj_member` | none | Selector must be 1–4, 7 or 8; each returns one fixed 8-byte field of the caller's own module record. |
| 654, 673 | `blockpool_map` / `blockpool_move` | none | Addresses and lengths must be 64 KiB aligned, inside the address-space bounds, and inside the single map entry found for the address, which must be a blockpool object. Checked under the map lock. No defect found at this level. |
| 657 | `blockpool_batch` | none | Entries copied in one at a time (0x20 bytes each). The five per-operation helpers (`0xffffffff80bb9ad0` and following) were not read. |
| 724 | `dynlib_get_lid_mid_info` | three auth-ID checks | Target process is held across the call. Callee not read. |

### Minor observations (not vulnerabilities)

- `budget_set`: if the budget lookup fails after the per-process "already set" flag was raised, the flag stays raised, so that process can never set a budget. Privileged callers only.
- IPMI destroy (`0xffffffff80816fa0`): if the object still has references, it is marked as being destroyed and left in the table. Where it is finally freed was not traced.

## Third pass: mdbg and IPMI

Decompiled sources: `decomp_sony/sys601_mdbg_service.c`, `sys573_mdbg_call.c`, `sys622_ipmimgr_call.c`, and the 68 IPMI command handlers in `decomp_ipmi/`.

### `mdbg_service` (601) has no privilege check at entry

The handler at `0xffffffff80ecdbf0` does exactly this before dispatching: load the canary, read the command number, reject numbers above 0x27 with ENOSYS, and jump through the table at `0xffffffff81c89010`. There is no credential test before the jump.

Checks exist only inside some commands:

| Command | Check on its own path |
|---|---|
| 0x0a, 0x18, 0x1f | capability bit 62 |
| 0x20 | auth ID `…0007` |
| 0x0a, 0x15, 0x1b | test of the per-thread flag at `td+0x529` |
| 0x00, 0x01, 0x07, 0x08, 0x0b–0x0e, 0x10–0x14, 0x1a, 0x1c–0x1e, 0x23–0x27 | none seen on the straight-line path from the jump target |
| 0x02, 0x05, 0x06, 0x16, 0x22 | not implemented |

The right-hand column for the "none seen" row comes from following each jump target until its first unconditional branch, so a check deeper in a command would not show. For command 0x11 I also read the decompiled code: it copies in 0x18 bytes, allocates 0x480, copies in 0x480 and stores the pointer in `td+0x578` with no credential test anywhere before that.

**What this means for BR-001.** That report rates the cmd 0x11 / 0x1e leak as "privileged-only" and the checklist says the syscall is refused on retail. Neither statement is supported by the handler's code. The only evidence for them was the console observation "refused with EPERM on retail 14.10", which was made with the old, wrong syscall number. Two things remain possible and I cannot tell which from this binary alone:

- a per-process syscall filter outside the handler blocks 601 for sandboxed processes, in which case the rating stands for a different reason than the one written; or
- there is no such filter, and any process can make the kernel allocate 0x480 bytes per call and drop the previous buffer, which is an unprivileged kernel memory exhaustion.

A single console test of real syscall 601, command 0, from an unprivileged process settles it: command 0 only copies out 8 bytes and has no check of its own.

### Rest of `mdbg_service`

| Command | Finding |
|---|---|
| 0x08 | Result struct is zeroed (0x28 bytes); copy-out length is min(user length, 0x28). |
| 0x1a | Fixed 4-byte copy-out. |
| 0x1f | Needs bit 62. Length clamped to 0x4000 before allocation and copy-in; buffer freed on every path. |
| 0x23 | Argument count must be 1–15; `count * 8` bytes are copied into a 0x78-byte region that is zeroed first. String copied with a 0x1000 limit, then reallocated to its exact length. |
| 0x11, 0x12, 0x1e | Fixed-size copies (0x18, 0x40, 0x480). The leak is BR-001. |

Not read: commands 0x09, 0x0c–0x10, 0x17, 0x19, 0x1b, 0x21, 0x24–0x27 beyond their first calls, and the second switch at lines 1689–1850 of the decompiled file (variable-size allocations at lines 1585–1806).

### `mdbg_call` (573)

Needs bit 62. Three fixed-size copy-ins (0x40, 0x20, 0x20), two sub-commands (1 and 7). The two callees were not read.

### `ipmimgr_call` (622)

Dispatcher: parameter block length must be 0x40 or less and is copied into a zeroed 0x40-byte stack buffer. Some command ranges need auth ID `…0006` or `…0007`; the rest are open, which is expected since this is the general IPC mechanism. 68 command handlers.

Checked across all 68:

- **Every `malloc` in them (24 call sites) passes `M_ZERO`.** The list-style commands copy out fixed-size records they only partly fill, so this matters; there is no heap disclosure.
- **Reference counting is consistent.** Acquire (`0xffffffff80817270`) and release (`0xffffffff80817330`) both change the count while holding the ID-table entry's exclusive lock. Destroy marks the object and removes it only when the count is zero; otherwise the last release removes and frees it. This answers the open point from the second pass.

Read individually:

| Handler | What it does | Finding |
|---|---|---|
| `0xffffffff80948f90` | list server's waiting threads | Buffer size capped at 0x100000; a record is written only if it fits; copy-out length is records written × 0x50. |
| `0xffffffff8094a1a0` | list client waiters | Same pattern with 0x40-byte records. |
| `0xffffffff80948070` | get server info | Caller's size must be at least 0x70; 0x70-byte struct zeroed, filled under the object's lock, copied out. |
| `0xffffffff80947af0` | list object IDs by type | Re-enumerates until the count is stable; copy-out bounded by the caller's size. |
| `0xffffffff80e2cd70` + filler `0xffffffff80e2bd90` | dump the IPMI trace log | Record buffer capped at 0x9600 (800 records of 0x30). The string buffer must be at least 0x60 bytes per record, and the filler appends at most 0x5b bytes per record (three names of 0x18, 0x20, 0x20 plus terminators), so it fits without the filler being told the size. String offsets are stored as 16-bit values while the string area can reach about 72 KiB, so offsets can wrap in the output; that corrupts the dump, not memory. |

The message paths are covered in the fourth pass below. About 50 smaller command handlers (event flags, connect/disconnect, the remaining info getters) were decompiled but not read.

## Fourth pass: IPMI messaging

No defect found. The design puts the bounds check in one place, and that place is correct.

### Channel primitives

Messages are stored as a chain of 0x200-byte blocks (8-byte next pointer + 0x1f8 bytes of data). All reads and writes go through two functions:

- write: `0xffffffff805a7d30` (wrappers `…5a7d20` for kernel data, `…5a8060` for user data)
- read: `0xffffffff805a7ed0` (wrappers `…5a7ec0` to kernel, `…5a8070` to user)

Both begin with `if (length + offset > message.size) return ENOMEM`, where `message.size` is the size the message was allocated with. So no caller can read or write past a message, whatever sizes it computed. `chan_begin_send` (`0xffffffff805a85d0`) refuses a message larger than the channel's capacity and accounts the reservation under the channel lock.

The check adds a 64-bit length to a 32-bit offset, so a length near 2^64 would wrap it. That is not reachable: every length passed in is first limited by the session's own maximums, which are fixed at client creation.

### Limits set at creation

`syscallCreateClient` (`0xffffffff808fdaf0`) copies in a 0x150-byte config and rejects it unless: sync slots ≤ 16, maximum input size ≤ 0x100000, maximum output size ≤ 0xfc00 (0x18000 for `SceNpEntAccess`, 0x100000 for `SceSaveData`), async counts ≤ 16, each of up to 32 queue sizes between 1 and 0x80000. `syscallCreateServer` (`0xffffffff808fd010`) has matching limits. Names are copied with a 0x19 limit.

### Synchronous invoke, client side (`0xffffffff80caf7e0`)

- Input and output vector counts must each be 10 or fewer. The vectors are copied onto the stack (10 × 0x10 and 10 × 0x18 bytes) into buffers of exactly those sizes, so the kernel works from its own copy and the caller cannot change sizes after they are checked.
- Send (`0xffffffff80cafd80`): each input size and each output size is checked against the session maximum, then the sums are. The message is allocated with exactly the number of bytes the writer then emits (0x48 header + 4 bytes and the data per input + 4 bytes per output, plus the output areas when they are pre-filled). I checked the arithmetic both with and without outputs.
- Receive (`0xffffffff80cb0a20`): the reply's output count must equal the request's. Each reply size comes from the server and is rejected if it exceeds the caller's buffer for that slot. The copy to userland goes through the bounded read, so a server that claims more data than it sent gets an error, not neighbouring memory.
- The sync slot index is chosen by the kernel on send; on the retry path it is found by matching the calling thread's ID.

### Other messaging handlers

For these I checked the vector handling and stack buffers, not every branch:

| Handler | Function | Finding |
|---|---|---|
| `0xffffffff804c85d0` | send async invoke | count ≤ 10, 0xa0-byte copy into a 0xa0-byte buffer |
| `0xffffffff804c9910` | send async result | same |
| `0xffffffff804ca510` | receive async result | count ≤ 10, 0xf0-byte copy into a zeroed 0xf0-byte buffer; reply sizes checked against the caller's |
| `0xffffffff80cb1740` | send sync result (server) | count ≤ 10, 0xf0-byte copy into a 0xf0-byte buffer |
| `0xffffffff809ee020` | receive packet (server) | fixed-size copy-outs (0x18, 0x150, 4) from zeroed structs |
| `0xffffffff805a01f0` | create session | 0x10-byte header, count ≤ 16, three sizes each limited to 0x1f00 |
| `0xffffffff8059de50` | try-get message | size limited to 0x2000 |

The connect and packet-freeing paths are covered in the fifth pass below.

## Fifth pass: IPMI connect and object lifetime

Decompiled sources: `decomp_ipmi/ipmicmd_8059de50.c` (this is `syscallConnectWithWaitServer`, command 0x400, not "try-get message" as labelled earlier), `conn_*.c`, `ipmicmd_805a13a0.c` (`syscallSendConnectRes`), `ipmi_c7eae0.c` (`destroyClient`), `ipmi_client_cleanup_c7de80.c`, `ipmi_free_kid.c`.

### How the pieces fit

- A connect allocates a ConnectRequest (zone `0xffffffff8277e228`, with a buffer from zone `…8277e230`) and links it on a global list protected by the global IPMI lock (`0xffffffff8277e218`).
- Three places unlink and free a request: the connecting thread itself on success, `conn_remove_request` (`0xffffffff8074b640`) on reject / timeout / cancel, and the server's `SendConnectRes`. Each unlinks under the global lock and frees after dropping it. The server only takes requests that have not been answered (flags `& 0x500 == 0`); the client side only takes ones that have. I found no path where two of them can take the same request.
- The client object (type 0x8004) is reference-counted through the ID table. `destroyClient` from userland (command 3) refuses with EBUSY unless the connection state is idle (state byte `& 0x11`), so a client cannot be destroyed by its own process while a connect is in progress. The forced path (used at process teardown) skips that check.
- While sleeping in the connect wait, the connecting thread does **not** hold a reference: `conn_wait` (`0xffffffff8059f760`) releases it before sleeping and re-acquires after.

### H4. Connect path writes to the client object after dropping its reference and locks

In `syscallConnectWithWaitServer`, immediately after both `conn_wait` and `conn_finish` return, the code clears the "connect in progress" bit through the saved object pointer:

```
8059e47b: call conn_wait_f760            8059e6bd: call conn_finish_fa70
8059e48c: mov rcx, [rbp-0x100]           8059e6c6: mov rcx, [rbp-0x100]   ; saved client object
8059e493: mov rcx, [rcx+0x28]            8059e6cd: mov rcx, [rcx+0x28]    ; its control block
8059e497: and dword [rcx+0x20], ~0x400   8059e6d1: and dword [rcx+0x20], ~0x400
```

This runs on every non-zero return of `conn_wait` and on every return of `conn_finish`, including the ones where the callee has already released the session lock, the global lock and the object reference:

- `conn_finish` on reject, timeout or cancel: unlocks both locks, calls `conn_remove_request` (which moves the state back to idle), calls `ipmi_release_kid`, then returns. From that release until the `and`, the thread holds nothing, and the state is one in which `destroyClient` is allowed.
- `conn_wait` returning −1 or −2 because re-acquiring the object after the sleep failed or found a different object under the same ID. Those return values mean the original object is gone, and the caller dereferences the saved pointer anyway.

So the write is unlocked, and on those paths it is to an object the thread no longer owns. If another thread of the same process completes `destroyClient` in that gap, the object and its control block are freed first. `ipmi_client_cleanup` zeroes the control-block pointer before freeing, so the likely result is a kernel write to address 0x20 (a panic); if the slot has been reused for a new client, the result is one bit cleared in that client's state word.

How reachable it is, honestly:

- Commands 2 (create client), 3 (destroy client) and 0x400 (connect) are not in the dispatcher's auth-ID-gated ranges, so no privilege is needed on the face of the dispatcher.
- The gap on the `conn_finish` paths is a few instructions. Winning it needs the connecting thread to be descheduled exactly there while a second thread runs a whole `destroyClient`. That is possible on a preemptible SMP kernel but I would expect it to be very hard to hit.
- The `conn_wait` −1 / −2 paths have a wide window (the whole sleep) but I found no way for userland to destroy the client during it, because of the EBUSY check. They become reachable only if the state word is wrong, which the same unlocked `and` could cause by overwriting a concurrent locked update. That is a second, single-instruction race on top of the first.
- Not tested. This is a code-reading finding. I am confident of the unlocked post-release write; I am not claiming it is practically exploitable.

Fix: clear the bit while the session lock is still held inside the callees (or before calling them), and do not touch the saved pointer after a failed re-acquire.

### Other observations

- `conn_wait` releases the object with the "do not free" option. If that release was the last one on an object already marked for destruction, the entry is removed from the table and nothing frees the object afterwards on that path: a small leak, reachable only together with the forced destroy.
- `conn_finish` on the reject path reads the result code from the request (`request+0x64`) after dropping both locks and before `conn_remove_request` frees it. Nothing else can free an answered request except another `conn_remove_request` for the same client, so this needs two threads tearing down the same connect; the effect would be a stale 4-byte value returned as the result code.
- `destroyClient` frees the client's control block while a sleeping connector's on-stack timing record is still linked into it. The record is never followed after the free.

## Sixth pass: IPMI disconnect against a sleeping connector

Source: `decomp_ipmi/ipmicmd_804a24e0.c` (disconnect, command 0x520, no auth-ID gate in the dispatcher).

### H5. Disconnect frees the connect request and resets the state while the connecting thread is still inside the syscall

This widens H4 and adds a second problem. Sequence, with thread A connecting and thread B in the same process:

1. **A** calls connect (0x400) on a client for a server name that does not exist, with a timeout. The handler sets the state to "connecting", links a ConnectRequest on the global list (`0xffffffff8059f710`), and sleeps in `conn_wait`. Before sleeping it releases its reference on the client object. It keeps two raw pointers on its stack: the client object and the request.
2. **B** calls disconnect on the same client. In the "connecting, no server" case (state `0x0201xxxx`) the handler:
   - finds A's request on the global list, calls `wakeup` on it, unlinks it, and after dropping the locks frees it and its buffer (`uma_zfree`, end of the function);
   - sets the state byte to 1 (idle).
   It does not test the "connect in progress" bit (0x400) and does not wait for A.
3. A is now runnable but has not run yet. What it does when it runs depends on what B does first.

**If A runs next**, it re-acquires the client, sees the state is no longer "connecting", and returns an error without touching the request. That is the intended path and it is fine.

**If B destroys the client first** (command 3, now allowed because the state is idle): the client object and its control block are freed. A's re-acquire fails, `conn_wait` returns −1, and the caller performs the H4 write through the freed object. The window is no longer a few instructions; it is however long A stays off the CPU after being woken.

**If B (or a third thread) starts a new connect first**: the state is "connecting" again and a new request is linked, quite possibly in the slot B just freed. A re-acquires the client (same object, same generation), sees "connecting", and `conn_wait` returns success. A then calls `conn_finish` with its **old request pointer**:
   - if the slot was not reused, the first thing `conn_finish` does is assert that the request's "linked" bit is set; B cleared it before freeing, so the kernel panics (`0xffffffff80ec8050` formats a message and calls panic);
   - if the slot was reused, A treats the other thread's request as its own. Depending on timing it can unlink and free it while its real owner is still asleep on it, and the owner (or the server, or `conn_remove_request`) later unlinks or frees it again. The list code checks its links and panics on a mismatch; a second `uma_zfree` of the same item is a double free in the ConnectRequest zone.

What is solid and what is not:

- Solid from the code: disconnect frees the request and resets the state without regard to a thread sleeping in connect; the sleeping thread holds no reference and revalidates only "same object, state says connecting", which a second connect satisfies.
- Not established: that A can reliably be kept off the CPU between B's syscalls. `wakeup` makes A runnable immediately, so on an idle multi-core system A will usually win and take the clean path. Delaying A by pinning it to a busy core or lowering its priority looks plausible, but I have not checked which scheduling controls a sandboxed process has.
- Not tested. Nothing here was run on a console.
- Impact I am confident of if the race is won: kernel panic. Use-after-free or double free of a ConnectRequest is the worse case; I have not worked out whether that is controllable, and both zones are type-specific.

Fix: have disconnect (and destroy) wait for an in-progress connect on the same client, for example by honouring the 0x400 bit or by having the connecting thread keep its reference across the sleep, and make the connecting thread look its request up again after waking instead of reusing the saved pointer.

### Rest of the disconnect handler

In the connected states it snapshots up to 16 channel IDs of each kind into stack arrays sized for 16 (the counts come from creation limits of 16), marks the session, queues an event to the server, and closes the channels after dropping the locks. I did not follow the channel-close helpers (`0xffffffff805a9ed0`, `0xffffffff805aa200`).

Not read: `syscallSendDisconnectRes` (`0xffffffff804a1f10`), the event queue (`ipmi_event_alloc`, `0xffffffff80d922b0`, `0xffffffff80d923c0`), `destroyServer` (`0xffffffff80c7dee0`) and `destroySession`.

## Seventh pass: `aio_multi_delete` body (2026-11-23)

Read in full (`0xffffffff805b8680`). For each request ID it looks the group up under the
ID table's shared lock, checks the request index against the group's count, locks the
request's state, then drops the shared lock and takes the exclusive lock before freeing.
After re-taking the lock it compares the group object's first field with the value saved
before the drop and re-reads the request slot, treating a null slot as already deleted.
That re-validation covers the delete-versus-delete window I looked for. No defect found at
this depth.

One thing to carry into `aio_multi_cancel` and `aio_multi_wait` (bodies still unread): a
pointer to the request's state lock is saved before the lock drop and used after it. In
`delete` it is only used when the slot is still non-null, so it refers to the same request.
The other two handlers should be checked for the same pattern without that condition.

## Eighth pass: `aio_multi_cancel`, `aio_multi_wait`, `aio_multi_poll` bodies (2026-11-23)

Question carried over from the seventh pass: does any of these use a request or state
pointer after the ID-table lock that protects it has been dropped?

| Handler | Lock held while request pointers are used | Result |
|---|---|---|
| `aio_multi_cancel` (`666`) | Shared lock on the group for the whole per-ID loop; request state mutex taken around the state change | No use after the lock is dropped. |
| `aio_multi_wait` (`663`) | Each wait entry stores its group's lock handle; the handler sleeps and unregisters its waiters **before** releasing any of them (final loop of `0xffffffff805a2aa0` calls) | `aio_multi_delete` needs the exclusive lock, so it cannot free a request a waiter is linked to. No lifetime defect found. |
| `aio_multi_poll` (`664`) | Shared lock, same shape as cancel | No use after the lock is dropped. |

So the stale-pointer pattern from `delete` does not turn into a defect in the siblings. No
memory-corruption or lifetime bug found in the `aio_multi_*` family at this depth.

Two null-handling inconsistencies, hardening only:

- **`aio_multi_cancel` skips the empty-slot check for single-request groups.** The test is
  `if (count < 2 || slot != NULL)`, so with a one-slot group a null slot is used
  (`*(slot + 0x20)`). `wait`, `poll` and `delete` all test `slot != NULL` unconditionally.
  I found no path that leaves a published one-slot group with a null slot: `delete` frees the
  whole group and removes its ID under the exclusive lock in that case. It depends on
  `aio_submit_cmd` filling the slot before the ID becomes visible, which I have not confirmed
  (that handler is read only to line 233).
- **`aio_multi_wait` logs a null state pointer and then uses it.** After
  `state = request->state; if (state == NULL) printf(...)` the code goes on to lock
  `state + 0x20`. `delete` clears that field only under the exclusive lock just before
  freeing the request, so I do not see it reachable either.

If either invariant can be broken the result is a null-pointer dereference in the kernel
(a crash), not memory corruption.

Still unread in this family: `aio_submit_cmd` from line 233, the request-completion side
(`0xffffffff805bcc90`, `0xffffffff805bcf90`, `0xffffffff805bd240`), and whether the group ID
is published before its slots are filled.

## Not read

- The other 151 Sony handlers, including `regmgr_call` back ends, the rest of the `dynlib_*` family, `osem_*`, `app_restore` (711), `workspace_ctrl` commands 7–14.
- Callees of the handlers above, except where stated.
- Any per-process syscall filter applied before dispatch.
- Races. Everything above is single-threaded reasoning about one call.

## Triage table

To pick the next handlers, this lists every Sony handler with a variable-length copy, a variable-size allocation, three or more copies, or more than 250 lines (columns: lines, copyin, copyout, malloc, free, variable-length copies, variable-size mallocs, distinct callees, gate seen).

```
sys532_regmgr_call                 629  0  1  6  1  0  6  56 gate
sys533_jitshm_create               153  0  0  3  3  0  1  17 -
sys568_budget_create               109  0  0  4 14  0  2  11 gate
sys570_budget_get                  119  1  2  0  0  1  0   4 gate
sys572_virtual_query               235  0  1  0  0  1  0  16 -
sys592_dynlib_get_list              94  0  2  0  0  1  0   7 -
sys601_mdbg_service               1857 16  7 14 20  5  6  44 gate
sys602_randomized_path              90  0  2  0  0  2  0   5 gate
sys604_dl_get_metadata             101  0  3  0  0  1  0   6 gate
sys611_get_paging_stats_of_all_threads 106 0 0 1 2 0 1  6 gate
sys618_get_paging_stats_of_all_objects 139 0 0 1 2 0 1  6 gate
sys621_suspend_system              557  0  0  0  0  0  0  31 -
sys622_ipmimgr_call                953  0  1  0  0  0  0  76 gate
sys625_opmc_set_hw                 426  0  0  0  0  0  0  11 -
sys627_get_cpu_usage_all           164  0  0  1  2  0  1  11 gate
sys642_get_map_statistics          255  0  2  0  0  0  0  12 gate
sys659_dynlib_get_list2             91  0  2  0  0  1  0   7 -
sys662_aio_multi_delete            435  1  1  1  6  2  1  16 -
sys663_aio_multi_wait              687  2  1  2  2  1  2  19 -
sys664_aio_multi_poll              308  1  1  1  1  2  1  12 -
sys666_aio_multi_cancel            475  1  2  1  1  2  1  18 -
sys667_get_bio_usage_all           161  0  0  1  2  0  1   8 gate
sys669_aio_submit_cmd              398  1  0  8  7  1  3  21 -
sys672_dynlib_get_list_for_libdbg  111  0  2  0  0  1  0   9 -
sys674_virtual_query_all           159  0  2  0  0  2  0  13 -
sys683_bindat / sys684_connectat    30  1  0  1  1  1  1   2 -
sys686_accept4                     454  1  0  0  2  0  0  23 -
sys689_procctl                      98  1  2  0  0  2  0   2 -
sys701_apr_resolve                 519  1 11  2  6  1  1  22 -
sys704_apr_ctrl                    301 11  0  2  3  0  2  15 gate
sys706_begin_app_mount             363  1  1  0  0  0  0  37 gate
sys711_app_restore                 719  0  0  4  4  0  4  59 gate
sys721_ampr_ctrl_debug             151  5  1  0  0  0  0   7 gate
sys722_workspace_ctrl             1114 15  6  2  2  1  1  20 -
sys726_get_aio_debug_submit_info   136  0  1  1  1  0  1   7 -
sys727_get_aio_debug_request_info  156  0  0  1  1  0  1   6 -
```

The counts are from pattern matching on the decompiled text and only see direct calls in the handler body.
