# EVF Wait/Delete Race Analysis — 2026-12-05

## Summary

The evf wait/delete race (542+539) fires without kernel panic, but **the destroy function (`evf_destroy_ddacb0`) synchronizes with all active waiters before returning to the delete path**. The parent's evf_wait exits via the cancel path BEFORE the memory is freed. The basic race does **NOT produce a usable UAF through the wait return path**.

## evf struct layout (0x58 bytes, 128-byte bucket)

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| +0x00 | 8 | bits | Current event flag pattern. User-controlled via create arg2. |
| +0x08 | 24 | (unknown) | Possibly a second lock or Sony-specific fields. cv_wait_sig in destroy passes evf+0x08 as 2nd arg. |
| +0x20 | 8 | mtx | Mutex (mtx_lock_flags/mtx_unlock_flags). Likely a simple lock word on PS5. |
| +0x28 | 8 | cv | Condvar (cv_broadcastpri, cv_wait_sig). |
| +0x30 | 8 | (gap) | |
| +0x38 | 8 | TAILQ tqh_first | Waiter list head. NULL when empty. |
| +0x40 | 8 | TAILQ tqh_last | Back pointer. Init = &self+0x38. |
| +0x48 | 4 | flags | Bit 12 (0x1000) = cancelled. User flags in lower bits. |
| +0x4C | 4 | active_count | Tracks concurrent operations. Destroy waits for this to reach 0. |
| +0x50 | 4 | refcount | Named evf reference count. |
| +0x54 | 4 | creator_pid | PID of creating process. |

## Waiter struct layout (on kernel stack, from evf_set/destroy TAILQ walks)

| Offset | Size | Field |
|--------|------|-------|
| +0x00 | 8 | tqe_next (ptr to next waiter) |
| +0x08 | 8 | tqe_prev (ptr to prev's tqe_next) |
| +0x10 | 8 | (unknown, maybe thread ptr) |
| +0x18 | 8 | pattern (wait pattern) |
| +0x20 | 8 | matched_bits (output, written by set) |
| +0x28/+0x29 | 1 | flags: bit 0 = cancel(546), bit 1 = destroy(539) |
| +0x2C | 4 | cancel_reason (set to 1 on cancel/destroy) |

## Post-wakeup field accesses (from evf_trywait_dda870)

After returning from cv_wait, evf_wait re-acquires the mutex and accesses:

1. **mtx_lock(evf+0x20)** — WRITE (curthread ptr)
2. **READ evf+0x48** — flags: check cancel (& 0x1000)
3. **READ evf+0x4C** — active count (if evf_flags & 0x10)
4. **READ evf+0x00** — bits: check pattern match
5. **WRITE evf+0x00** — if syscall flags & 0x10: clear bits
6. **mtx_unlock(evf+0x20)** — WRITE (MTX_UNOWNED)

## Why the basic race does NOT produce a UAF

### The destroy function (evf_destroy_ddacb0) sequence:

```
1. mtx_lock(evf+0x20)
2. Set cancel: evf+0x48 |= 0x1000
3. Walk TAILQ (evf+0x38): for each waiter:
   a. TAILQ_REMOVE (unlinks waiter from list)
   b. waiter+0x29 |= 2 (mark cancelled)
   c. waiter+0x2C = 1 (set cancel reason)
4. cv_broadcastpri(evf+0x28) → wakes all sleeping threads
5. if (evf+0x4C != 0):
   loop: cv_wait_sig(evf+0x28, evf+0x08) → WAITS for active users
6. mtx_unlock(evf+0x20)
```

### The parent's evf_wait (after waking):

```
1. cv_wait returns → mtx_lock(evf+0x20) [waits for destroy to release]
2. Check cancel flag: evf+0x48 & 0x1000 → YES → prepare to return
3. Decrement evf+0x4C (active count) → cv_signal to wake destroy
4. mtx_unlock(evf+0x20)
5. Return ECANCELED (0x0D)
```

### The race timeline:

```
Child (delete):       mtx_lock → set_cancel → cv_broadcast ──┐
                                                                ↓
                      ┌── cv_wait_sig (waits for counter=0) ←──┤
                      ↓                                         │
Parent (waking):  cv_wake → mtx_lock(waits) ────────────────────┤
                      ↓                                         │
                  check_cancel → ECANCELED → decrement ─────────┘
                      ↓                                         │
                  mtx_unlock → return                           │
                      ↓                                         │
Child (continues): cv_wait_sig wakes → counter=0 → mtx_unlock  │
                      ↓                                         │
                  drop handles → free(name) → free(evf)   ← FREED HERE
                      ↓
                  spray evf_create → reclaim
```

**The parent exits evf_wait BEFORE the free.** The destroy function's cv_wait_sig loop ensures this.

## What evf_wait returns (expected)

With the instrumented payload:
- **Return value**: 0x0D (ECANCELED) — parent sees the cancel flag
- **Matched bits output**: 0x00000000_00000000 — no match, cancel before bits check

If the return is 0 with non-zero matched bits: something unexpected happened (the cancel flag wasn't visible), which would indicate a timing window on 14.00 that the 14.22 decompilation doesn't show.

## Cross-zone spray: still useful for other approaches

Even though the basic race doesn't UAF through evf_wait, the evf_delete DOES free the 0x58-byte slot. The freed slot CAN be reclaimed by other 128-byte bucket allocations (RTHDR, AIO entries, etc.). The question is how to get a code path that accesses the reclaimed data.

### Approaches worth exploring:

1. **evf_set on a type-confused evf**: If we could get an evf whose TAILQ pointers we control, evf_set's TAILQ walk would follow controlled pointers as waiter entries and write to attacker-specified addresses. The challenge is creating the overlapping evf.

2. **IPv6 RTHDR overlap detection**: After evf is freed and RTHDR reclaims the slot, getsockopt(IPV6_RTHDR) reads from the slot. If another kernel object later reclaims the slot, getsockopt would leak that object's contents.

3. **Lookup handle stale reference**: The parent's sys542 wrapper drops a lookup handle after the internal wait returns. If this handle touches freed metadata, it could be a secondary UAF vector.

4. **Different primitive entirely**: workspace_ctrl(722) has 1114 lines of ungated handler code with 15 copyins — a large unexplored attack surface. /dev/dce and /dev/hid bugs from the collab may also offer paths.

## For the RTHDR cross-zone spray (if needed):

Controlled data layout for safe evf_wait return:
- +0x00: pattern bits (non-zero matching pattern=1) → returned as matched bits
- +0x20: 0x0000000000000000 (MTX_UNOWNED) → mtx_lock/unlock succeed
- +0x48: 0x00000000 (no cancel, no special flags)
- +0x4C: 0x00000000 (counter = 0)
- All other bytes: 0x00

## Sources

- `M:\PS5\V14.22\kernel_analysis\decomp_sony\sys538_evf_create.c`
- `M:\PS5\V14.22\kernel_analysis\decomp_sony\sys539_evf_delete.c`
- `M:\PS5\V14.22\kernel_analysis\decomp_sony\sys542_evf_wait.c`
- `M:\PS5\V14.22\kernel_analysis\decomp_syscalls_p10a\evf_destroy_ddacb0.c`
- `M:\PS5\V14.22\kernel_analysis\decomp_syscalls_p10a\evf_trywait_dda870.c`
- `M:\PS5\V14.22\kernel_analysis\decomp_syscalls_p10a\evf_set_dda940.c`
- `M:\PS5\V14.22\kernel_analysis\decomp_syscalls_p10a\evf_cancel_ddab70.c`
