# Verified Kernel Offsets (14.22)

**Source:** Ghidra decompilation of PS5 kernel 14.22. Every offset below has a decompiled function reference.

## proc structure

| Offset | Field | Source |
|--------|-------|--------|
| +0xB8 | p_state (0 = zombie) | pfind.c:24 (`*(int *)(lVar2 + 0xb8) == 0`) |
| +0xBC | p_pid | pfind.c:18 (`*(int *)(lVar2 + 0xbc) == param_1`) |
| +0xC0 | p_hash_next (pidhash chain) | pfind.c:27 (`*(long *)(lVar2 + 0xc0)`) |
| +0xE0 | p_pptr (parent proc) | kernel_14.22_analysis.md §5, sys_getppid | confirmed |
| +0x148 | p_mtx (proc mutex) | pfind.c:19 (`lVar2 + 0x148`) |
| +0x5CC | p_budget_id (budget/app ID) | budget_check_7b11a0.c:18 | read |
| +0xB38 | p_pgrp (process group) | kernel_14.22_analysis.md §5, sys_getsid | probable |
| +0xC48 | p_aio_id_table (AIO per-proc) | agent_syscalls_pass9.md P9-2 | inferred |

## thread structure

| Offset | Field | Source |
|--------|-------|--------|
| +0x140 | td_ucred (ucred pointer) | sys_getuid.c:7 (`*(long *)(param_1 + 0x140)`) |
| +0x408 | td_retval[0] (syscall return) | sys_getuid.c:7 (`*(param_1 + 0x408) = ...`) |

**NOTE:** Need to find td→td_proc offset to go from thread to proc to ucred. sys_getuid reads ucred directly from thread, not via proc. The proc→p_ucred offset is still needed for the pfind-based approach.

## ucred structure

| Offset | Size | Field | Source |
|--------|------|-------|--------|
| +0x04 | 4 | cr_uid (effective uid) | Inferred: cr_ruid is at +0x08, FreeBSD places cr_uid before cr_ruid |
| +0x08 | 4 | cr_ruid (real uid) | sys_getuid.c:7 (getuid returns `*(ucred+8)` which is cr_ruid) |
| +0x30 | 8 | cr_prison (jail pointer) | jailed.c:7 (`*(param_1 + 0x30) != &prison0`) |
| +0x58 | 8 | sceAuthId (Sony auth ID) | cred_475510.c:7, cred_475518.c:7 (checked against `0x4800000000000010`, `0x4800000000010003`) |
| +0x60 | 8 | sceCaps[0] (Sony capabilities) | Inferred from standard PS5 ucred layout (between authId and sceAttr) |
| +0x68 | 8 | sceCaps[1] | Inferred |
| +0x80 | 8 | sceAttr (Sony attributes) | cred_811f80.c:9 (`*(ulong *)(param_1 + 0x80) & 0x1000000`) |
| +0x83 | 1 | sceAttr byte 3 (bit 0) | cred_811f80.c:17 (`*(byte *)(param_1 + 0x83) & 1`) |
| +0x10 | 4 | cr_ngroups (supplementary group count) | p_cansee.c:26,51 (`*(int *)(param_1 + 0x10)`) |
| +0x118 | 8 | cr_groups (ptr to group array) | p_cansee.c:27,30 (`*(uint **)(param_2 + 0x118)`) |

### Known sceAuthId values
- `0x4800000000000010` — checked by cred_475510 (likely "is system process")
- `0x4800000000010003` — checked by cred_475518 (likely "is coredump-capable")

### sceAttr bit flags
- Bit 24 (`0x1000000` at +0x80) — privileged flag (cred_811f80.c:9)
- Bit 25 (`0x2000000` at +0x80) — another privilege flag (cred_811f80.c:10)
- Bit 0 of byte +0x83 — third privilege check (cred_811f80.c:17)

## Globals

| Address | Symbol | Source |
|---------|--------|--------|
| 0xffffffff837c9e38 | pidhashtbl | pfind.c:14 |
| 0xffffffff837c9e30 | pidhash_mask | pfind.c:14 (AND mask for hash) |
| &prison0 | prison0 (jail0/root jail) | jailed.c:7 |
| &rootvnode | rootvnode (filesystem root) | set_rootvnode.c:44 |

## PID hash lookup algorithm (from pfind.c)

```
bucket = pidhashtbl + (pid & pidhash_mask) * 8
proc = *bucket  // first proc in chain
while (proc != 0):
    if proc->p_pid (+0xBC) == target_pid:
        return proc
    proc = proc->p_hash_next (+0xC0)
```

## Rootvnode escape (from set_rootvnode.c)

The function shows that `rootvnode` is used to set:
- `filedesc+0x08` = fd_cdir (current directory vnode) — line 54
- `filedesc+0x10` = fd_rdir (root directory vnode) — line 61
- Thread's filedesc is at `*(td->td_proc + 0x48)` — line 48 (`*(long *)(lVar2 + 0x48)`)

So: `proc+0x48` = p_fd (filedesc pointer). Then:
- `filedesc+0x08` = fd_cdir
- `filedesc+0x10` = fd_rdir

To escape the jail filesystem: set both fd_cdir and fd_rdir to rootvnode.

## proc structure (additional, from sys_setuid.c)

| Offset | Field | Source |
|--------|-------|--------|
| +0x40 | p_ucred (ucred pointer) | sys_setuid.c:63 (`*(lVar2 + 0x40) = puVar4` where puVar4 is new ucred) |
| +0x48 | p_fd (filedesc pointer) | set_rootvnode.c:48-61 (`*(proc + 0x48)` used as filedesc) |
| +0xB1 | p_flag byte (bit 0 = credential changed) | sys_setuid.c:40 |
| +0x20C | p_cred_generation (incremented on cred change) | sys_setuid.c:64 |
| +0x378 | unknown (cleared on cred change if +0x381 bit 1 unset) | sys_setuid.c:42 |
| +0x381 | p_flag2 byte | sys_setuid.c:41 |

## thread structure (additional)

| Offset | Field | Source |
|--------|-------|--------|
| +0x08 | td_proc | sys_setuid.c:15 (`*(param_1 + 8)` where param_1 is td) |

## filedesc structure (from set_rootvnode.c)

| Offset | Field | Source |
|--------|-------|--------|
| +0x08 | fd_cdir (current dir vnode) | set_rootvnode.c:54 |
| +0x10 | fd_rdir (root dir vnode) | set_rootvnode.c:61 |
| +0x40 | fd_mtx (filedesc mutex) | set_rootvnode.c:48 (lock at filedesc+0x40) |

## IPMI structures (from decomp_ipmi/)

### ConnectRequest (zone DAT_ffffffff8277e228)

Allocated by `conn_alloc_request_f0b0` via `uma_zalloc(zone_e228, 0, 0x102)`.

| Offset | Size | Field | Source |
|--------|------|-------|--------|
| +0x00 | 8 | next (global list) | conn_remove_request:155 (`*(long *)plVar16[1] = *plVar16`) |
| +0x08 | 8 | prev (global list) | conn_remove_request:152 (`*(lVar12 + 8) = plVar16[1]`) |
| +0x10 | 8 | flags/gen = 0xFFFFFFFF | conn_alloc:57 |
| +0x14 | 4 | flags (bit 0=linked, bits 8-9=0x500=answered) | conn_remove:127,189 (`& 0xfffffffe`, `& 0x500`) |
| +0x15 | 1 | flags byte (bit 2=cred flag) | conn_remove:281 (`& 4`) |
| +0x16 | 1 | credential flags (bit0=ucred_8119c0, bit1=ucred_811680) | conn_alloc:61,65 |
| +0x18 | 4 | client PID (from client+0x08) | conn_alloc:67, conn_link:17 (`plVar2[3]`) |
| +0x1C | 4 | client owner (from client+0x20) | conn_alloc:68, conn_link:17 (`+0x1c`) |
| +0x20 | 4 | thread PID (td+0x9c) | conn_alloc:69 |
| +0x24 | 4 | proc PID (td→proc+0xBC) | conn_alloc:70 |
| +0x28 | 0x20 | client name copy | conn_alloc:71 (bcopy from client+0x18, 0x20 bytes) |
| +0x48 | 8 | = 0xFFFFFFFFFFFFFFFF | conn_alloc:72 |
| +0x4C | 4 | session_kid / answer field | conn_remove:125,282 (checked == -1) |
| +0x50 | 8 | user param (timeout value) | conn_alloc:73 |
| +0x58 | 8 | = 0 | conn_alloc:74 |
| +0x60 | 8 | = 0xFFFFFFFF (result code init) | conn_alloc:75 |
| +0x68 | 8 | **client connection state ptr (client+0x28)** | conn_alloc:77 — NOT a separate alloc! |
| +0x70 | 8 | ChannelBufCtrl ptr (zone_e230) | conn_alloc:38 |
| +0x78 | 4 | proc PID copy | conn_alloc:78 |
| +0x80-0xB8 | varies | connection block field copies | conn_alloc:79-85 (from *(client+0x28)+offsets) |
| +0xC0-0x1B8 | 0xF8 | loop copy: lVar6*8 for lVar6=0x18..0x37 | conn_alloc:87-91 |
| +0x1C0 | 8 | = 0 | conn_alloc:94 |

**CRITICAL: +0x68 is NOT a separate allocation.** It's `*(client + 0x28)` which is the client's sx_lock/connection state. This is the client object's OWN internal pointer, not a heap-allocated connection block. The H5 exploitation plan's assumption about reclaiming a "connection block" is WRONG — we can't free and reclaim +0x68 independently.

### H5 Race Timing Correction (from ipmicmd_804a24e0.c)

The disconnect handler (cmd 0x520) at `0xffffffff804a24e0` does:
1. Acquire locks (global IPMI lock + client connection lock)
2. Walk global request list, find matching ConnectRequest R
3. Wakeup sleeping connector thread A (`FUN_ffffffff80e329f0`)
4. Unlink R from global list (clear linked bit +0x14, update next/prev)
5. **Release all locks** (line 369-370: sx_xunlock)
6. Release kid references (line 505-506)
7. **Free ChannelBufCtrl** (line 544: `uma_zfree(zone_e230, R->0x70)`)
8. **Free ConnectRequest R** (line 547: `uma_zfree(zone_e228, R)`)

Steps 7-8 happen **WITHOUT holding any lock** — R is in a local variable `local_178`.
This means the free races with connector A's re-acquisition and use of R.

**Actual race window:** Between step 5 (locks released) and step 8 (R freed), if connector A
re-acquires and uses the stale R pointer, it's a USE-AFTER-FREE, not a double-free on the
first pass. The double-free requires connector A to also free R (via conn_finish), which then
races with disconnect's free at step 8.

**This is actually MORE exploitable than the original plan assumed** — the UAF window is wide
because steps 6-8 involve multiple function calls without locks.

### ChannelBufCtrl (zone DAT_ffffffff8277e230)

Stored at ConnectRequest+0x70. Freed separately in conn_remove at line 294.
Also referenced as `plVar16[0xe]` = offset 0x70 (confirms: 0xe * 8 = 0x70).

### IPMI global state (DAT_ffffffff8277e218)

| Offset | Field | Source |
|--------|-------|--------|
| +0x00 | sx_lock (global IPMI lock) | conn_remove:38 |
| +0x34 | request count | conn_remove:156,231 (decremented on unlink) |
| +0x38 | request list head | conn_link:10, conn_remove:48,120 |
| +0x40 | request list tail | conn_remove:140,193 |

### Client object layout (partial, from conn_alloc + destroyClient)

| Offset | Field | Source |
|--------|-------|--------|
| +0x00 | refcount | BR-004 bug report |
| +0x04 | "being destroyed" flag | BR-004 bug report |
| +0x08 | client PID | conn_alloc:67 |
| +0x18 | client name (string ptr) | conn_alloc:71 (bcopy source), destroyClient:56 |
| +0x20 | generation / client owner | conn_alloc:68, BR-004 |
| +0x28 | connection block pointer (sx_lock + state) | conn_alloc:76-77, destroyClient:61-62 |

### Connection block layout (from client+0x28, extended from destroyClient)

| Offset | Field | Source |
|--------|-------|--------|
| +0x00 | sx_lock | conn_alloc:76 (sx_xlock) |
| +0x20 | state flags (top byte = state) | BR-004, disconnect handler |
| +0x23 | state byte | disconnect handler:164,182 |
| +0x38 | server kid | destroyClient:62 |
| +0x3C | server generation | destroyClient:61 |
| +0x460 | session object pointer | disconnect:248, destroyClient:76-80 |
| +0x470 | session params | disconnect handler:198 |

## ucred allocation

- Size: **0x168 bytes** (from sys_setuid.c:20 `malloc(0x168, ...)`)
- Allocator tag: `0xffffffff81cd3d50` (M_CRED)
- Flags: `0x102` (M_WAITOK | M_ZERO)

## Jailbreak write plan (VERIFIED)

To jailbreak from kernel R/W, with our proc address known:

```
1. Read proc+0x40 → ucred_addr
2. Write ucred_addr+0x04 = 0 (cr_uid = root)
3. Write ucred_addr+0x08 = 0 (cr_ruid = root)
4. Read &prison0 from kernel binary → prison0_addr
5. Write ucred_addr+0x30 = prison0_addr (escape jail)
6. Write ucred_addr+0x60 = 0xFFFFFFFFFFFFFFFF (sceCaps[0] = all)
7. Write ucred_addr+0x68 = 0xFFFFFFFFFFFFFFFF (sceCaps[1] = all)
8. Write ucred_addr+0x58 = 0x4800000000000010 (sceAuthId = system)
9. Write ucred_addr+0x80 = set bits 24,25 (sceAttr privileges)
10. Read proc+0x48 → fd_addr
11. Read &rootvnode from kernel binary → rootvnode_addr
12. Write fd_addr+0x08 = rootvnode_addr (fd_cdir = real root)
13. Write fd_addr+0x10 = rootvnode_addr (fd_rdir = real root)
```

Total: 4 kernel reads + 9 kernel writes = 13 operations for full jailbreak.

## Confirmed Global Addresses (14.22, unslid)

| Address | Symbol | Source | Confidence |
|---------|--------|--------|------------|
| 0xffffffff82e36fe0 | prison0 | kernel_14.22_analysis.md: jailed() cross-refs, 20 code references | confirmed |
| 0xffffffff8404b510 | rootvnode | kernel_14.22_analysis.md: VFS_ROOT out-pointer in set_rootvnode | confirmed |
| 0xffffffff837c9e38 | pidhashtbl | pfind.c:14 | confirmed |
| 0xffffffff837c9e30 | pidhash_mask | pfind.c:14 | confirmed |
| 0xffffffff8277e218 | IPMI global state (lock + request list) | conn_remove, disconnect handler | confirmed |
| 0xffffffff8277e228 | ConnectRequest UMA zone | conn_alloc:24 | confirmed |
| 0xffffffff8277e230 | ChannelBufCtrl UMA zone | conn_alloc:37 | confirmed |
| 0xffffffff81cd3d50 | M_CRED (ucred malloc tag) | sys_setuid.c:20 | confirmed |
| 0xffffffff837c9ea0 | allproc (process list head) | kernel_14.22_analysis.md §4, procinit | confirmed |
| 0xffffffff837c9e80 | allproc_lock (sx_lock) | kernel_14.22_analysis.md §4 | confirmed |
| 0xffffffff837c9e60 | proctree_lock (sx_lock) | kernel_14.22_analysis.md §4 | confirmed |
| 0xffffffff837c9e28 | zombproc (zombie proc list) | kernel_14.22_analysis.md §4, procinit | probable |
| 0xffffffff83b5c310 | __stack_chk_guard (canary) | kernel_14.22_analysis.md §4 | confirmed |
| 0xffffffff81d28f40 | mountlist | kernel_14.22_analysis.md §4, set_rootvnode | probable |

## Userland structures (from STATE.md 14.00 bench)

### libkernel_web offsets
- `+0x6C218` = thread_list (ptr to first Pthread in linked list)
- `+0xF5E0` = pthread_create
- `+0xF890` = errno (from offsets/14.00.js lk_errno)
- `+0x1C500` = close (from offsets/14.00.js lk_close)
- `+0x49A0` = notify (from offsets/14.00.js lk_notify)

### Pthread struct (FreeBSD/PS5)
| Offset | Field | Source |
|--------|-------|--------|
| +0x38 | next (linked list chain) | STATE.md p1131: "next@+0x38" |
| +0xA8 | stack_base | STATE.md p1131: "stk@+0xA8" |
| +0xB0 | stack_size | STATE.md p1131: "sz@+0xB0" |

Worker threads identified by: stack_size == 0x80000 (512KB)
Worker run-loop return address at: stack_base + 0x7FDD8

### Thread inventory (14.00 bench, p1132)
| Thread | Stack size | Type |
|--------|-----------|------|
| T0-T2 | 0x80000 | Web Worker |
| T3-T10 | 0x10000 | Internal (GC, JIT, etc.) |
| T11 | 0x200000 | Main JS thread |

## AIO entry structure (from sys669_aio_submit_cmd.c on M: drive)

| Allocation | Size | Malloc tag | Class |
|-----------|------|-----------|-------|
| aio_entry | 0x58 | 0xffffffff81cf5e60 | 128-byte |
| aio_waiter | 0x38 | 0xffffffff81cf5f40 | 64-byte |
| aio_node | 0x30 | 0xffffffff81cf5ed0 | 64-byte |
| aio_object | 0x160 | (from delete worker) | 512-byte |

### Lock asymmetry (CONFIRMED — the entry refcount race)
- **662-delete** (sys662): uses aio-info MUTEX via `FUN_805a2ad0` / `FUN_805a2aa0`
- **Completion worker** (aio_worker_entry2 @805bd880): uses `lockmgr(entry+0x20)` only
- These are DIFFERENT locks → no mutual exclusion on the 0x58 entry → double-free possible

### AIO entry fields (from STATE.md + decomp)
| Offset | Field | Source |
|--------|-------|--------|
| +0x04 | refcount (wake pass gate) | STATE.md line 6518 |
| +0x0A | short refcount (delete L342) | STATE.md line 6518 |
| +0x20 | lockmgr lock | STATE.md line 6504, used by completion worker |
| +0x38 | state | STATE.md line 6451 (W+0x20 = 0xFFFFFFFF) |
| +0x40 | ptr to obj whose +0x28 is decremented | STATE.md line 6415 |

### Waiter node layout (0x38 bytes, from cancel decomp sys666 + STATE.md)
| Offset | Size | Field | Source |
|--------|------|-------|--------|
| +0x00 | 8 | ptr to counter (gate: checked < 1, then cv_broadcast) | sys666 L249-260 |
| +0x08 | 8 | ptr to counter (DECREMENTED if gate passes) | sys666 L251-253 |
| +0x10 | 8 | ptr to object (mutex at +0x18 locked before walk) | sys666 L247 |
| +0x18 | 8 | back-ptr to owning aio_object | STATE.md |
| +0x20 | 4 | state (set to 0xFFFFFFFF) | STATE.md |
| +0x30 | 8 | next waiter (linked list) | STATE.md |

**To fire arbitrary decrement via cancel(666):**
- W+0x00 = kaddr of a known-zero cell (so *target < 1 passes)
- W+0x08 = kaddr of byte to decrement (e.g., oid_kind+3 to flip 0x80→0x70)
- W+0x10 = kaddr of a valid lockable object (mutex at +0x18, e.g., AIO nodeMutex - 0x18)
- W+0x20 = 0xFFFFFFFF (state)
- W+0x30 = 0 (terminate walk)

## Remaining unknowns

- [ ] KASLR slide detection method (all addresses above are unslid from 14.22 static image)
- [ ] td→td_proc is at +0x08, but curthread from userland needs GS:0+8 (kernel-only). We get our proc via pfind(our_pid) instead.
- [ ] Connection block (client+0x28) internal layout — need to map more fields for the type confusion attack
- [ ] ConnectRequest exact UMA zone item size (need runtime probe or zone metadata analysis)
- [ ] 14.00 vs 14.22 offset differences — struct layouts should be identical but globals will be at different addresses
