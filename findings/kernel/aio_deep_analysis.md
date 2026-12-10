# AIO Subsystem Deep Analysis — Exploitable Bug Candidates

Source: static analysis of PS5 kernel 14.22 (`PS5_kernel_1422.elf`). Nothing was run on a console.
Builds on passes 1–10b from `sony_syscalls_review.md` and `agent_syscalls_pass9.md` / `agent_syscalls_pass10b.md`.

## Executive Summary

The AIO subsystem itself is **well-locked** — passes 7 and 8 found no memory-corruption bugs
in `aio_multi_delete`, `aio_multi_wait`, `aio_multi_poll`, or `aio_multi_cancel`. The one
candidate AIO bug (P9-2) is a **static hypothesis, unverified on hardware** (see §1 note and issue #355) and, if real, narrow. The **best kernel bug for exploitation is
IPMI H5** (disconnect vs connect race), which is in the same process's IPMI client, not AIO.

Ranked by exploitability:

| Rank | Bug | Primitive | Needs threads | Exploitability | Reliability |
|------|-----|-----------|---------------|----------------|-------------|
| 1 | IPMI H5 (disconnect vs connect) | Double-free / UAF of ConnectRequest | Yes (2 threads) | **HIGH** | Medium |
| 2 | P9-2 (aio_submit_cmd error path) | Teardown of wrong AIO group *(static hypothesis — unverified; see §1 note)* | Yes (2 threads) | **MEDIUM** *(upper bound, only if slot-reuse holds)* | Low |
| 3 | IPMI H4 (connect post-release write) | 1-bit clear in freed/reused object | Yes (2 threads) | LOW | Very low |
| 4 | AIO cancel null-slot (hardening) | NULL deref → panic only | No | NONE (DoS only) | N/A |

---

## 1. P9-2: `aio_submit_cmd` (669) Error Path Race

> **Clarification 2026-12-10 (re: issue #355).** This section is static analysis of the 14.22 ELF. The "teardown of the **wrong** group" reading below is a *hypothesis*, not a measured primitive, and it is contingent on a different **live** group occupying the freed ID slot before cleanup (the open question flagged in `rw_candidates_1422_2026-12-04.md`). The more conservative decomp window in `details/kernel_handlers/analysis/sys_669_deep.md` sec. 9 reads the same post-copyout failure tail (`+0x65e..+0x7e7`) as **same-object** cleanup — it removes the typed handle of the object *this* call created, releases its references, and frees its own arrays/headers — and notes that a successful identifier copyout happens *before* queue setup finishes, so a later error can leave a **dangling identifier** that no longer names a live object. That is a dangling ID, not a confirmed wrong-object teardown. On hardware, only the **error-path reachability** is confirmed (`findings/state/STATUS.md`, "P9-2": the `copyout` happens *before* `aio_queue`, so the sequential path produces **no** dangling I/O-worker reference and **no** UAF). **Net status: static-only, unverified as an exploitable primitive.** The "MEDIUM / real, narrow" grade is an upper bound that holds only if slot reuse by another live group is demonstrated; until then P9-2 should be labelled unverified, not "real, narrow."

### The Bug
After `id_set` publishes the group and `id_unlock` releases it, the handler copies the
group ID to userspace. If that `copyout` fails (e.g. unmapped user pointer), the error
path re-looks the ID up via `id_wlock`, does **not** check for NULL, and tears down
whatever object it finds — without comparing it to the group this call created.

### What Gets Torn Down
The group object pointed to by the re-looked-up ID entry. The teardown:
1. Calls `id_delete` (removes from table)
2. Calls `id_unlock`
3. Destroys each request's state mutex
4. Frees: request array, state array, pointer array, command array, and the group itself
5. **No state checks** — unlike `aio_multi_delete` which checks state words

### Object Sizes (from aio_submit_cmd allocation code)
- Group: `0x58` bytes (base) + variable arrays
- Per-request state: `0x60` bytes each
- Request pointer array: `count * 8` bytes
- Command array: `count * 8` bytes (copied from user)
- With count=1, total allocation ≈ 0x58 + 0x60 + 8 + 8 = **0xC8 bytes across 4 allocations**
- The group base at `0x58` is the most interesting target for reclaim

### Concrete Exploitation Plan

**Trigger:** Thread A calls `aio_submit_cmd` with count=1, priority=1, command=1, and
a user pointer for `arg4` (the result ID output) that is mapped but will be unmapped by
thread B at the right moment.

1. **Thread A** enters `aio_submit_cmd`, allocates group, calls `id_set` + `id_unlock`
2. **Thread B** unmaps the page containing A's result-ID output pointer (`munmap`)
3. **Thread A** hits the `copyout` failure path (`0xe1e` branch)
4. **Thread B** has already called `aio_multi_delete` on the same ID, which:
   - Needs the state to not be 1 (creation state) — `aio_multi_cancel` can change it
   - Actually: thread C calls `aio_multi_cancel` to change the state word first
   - Then `aio_multi_delete` removes the ID from the table
5. **Thread A** does `id_wlock` — returns NULL (ID was deleted)
6. **Thread A** calls `id_delete(NULL)` and `id_unlock(stale_lock)` → crash or corruption

**Alternative (more interesting):** If thread B creates a *new* AIO group that reuses the
same ID slot (3-bit generation wraps), thread A tears down B's group instead of its own.
This gives a **use-after-free** of a live AIO group's requests.

### Rating
- **Exploitability: MEDIUM** — The copyout failure is controllable (mprotect/munmap the target
  page), but the race window between `id_set` and `copyout` is small. The 3-bit generation
  means slot reuse needs 8 cycles.
- **Reliability: LOW** — Winning requires precise timing of munmap + potential ID reuse.
  The generation check makes cross-thread confusion harder than it looks.
- **Needs threads: YES** (at least 2, ideally 3)
- **Primitive: UAF / teardown of wrong object** — if the slot is reused, the new group's
  allocations are freed while still live. If NULL, it's a panic.

### Key Limitation (from pass 10b)
The `aio_queue` function (`0x805bc880`) **cannot fail part-way**. Its only failure is
EINVAL for invalid command (1 or 2 only), but `aio_submit_cmd` already rejects other
commands before calling it. So the `0xe25` error path (queue failure after partial work)
is **dead code**. Only the `0xe1e` path (copyout failure) is reachable.

---

## 2. AIO multi_delete + multi_cancel Interaction

### Analysis (from passes 7–8)
Thoroughly reviewed. **No exploitable bug found.**

- `aio_multi_delete` takes the ID table's exclusive lock before freeing, and re-validates
  the group by comparing the first field (serial) after re-acquiring
- `aio_multi_cancel` holds the shared lock for its entire per-ID loop, with the request
  state mutex taken around each state change
- `aio_multi_wait` stores lock handles and sleeps/unregisters before releasing
- `aio_multi_poll` holds shared lock, same shape as cancel

The ID table's owner-tag mechanism prevents cross-type confusion and stale-lookup races
(passes 2 and 7 confirmed this in detail). Two concurrent deletes cannot both succeed.

### Hardening-only Issues
1. **cancel skips null-slot check for single-request groups**: test is
   `if (count < 2 || slot != NULL)`. With count=1, a null slot dereferences. But no path
   leaves a published one-slot group with a null slot.
2. **wait logs null state pointer then uses it**: `state = req->state; if (!state) printf(...)`
   then locks `state+0x20`. Not reachable because delete clears the field only under exclusive
   lock just before freeing.

**Rating: NOT EXPLOITABLE** — these are theoretical null derefs behind invariants that hold.

---

## 3. AIO Object Lifecycle: init → submit → wait → delete

### Missing Locks Between State Transitions?

Checked systematically:

| Transition | Lock discipline | Gap? |
|-----------|----------------|------|
| init (670) → submit (669) | init validates params, submit allocates; no shared state | No |
| submit → wait (663) | wait takes shared lock on group via ID table | No |
| submit → cancel (666) | cancel takes shared lock + request mutex | No |
| submit → delete (662) | delete takes exclusive lock, re-validates serial | No |
| wait → delete | delete needs exclusive; wait holds shared → blocks until wait releases | No |
| cancel → delete | same pattern | No |
| delete → delete | second delete finds slot null or generation mismatch → returns error | No |

**The one gap is P9-2**: the error path of submit after publication but before the queue
call completes. This is the only window where the group is visible but no lock is held by
its creator.

---

## 4. Comparison with Relapse Exploit Methodology

### Relapse (public, patched in 14.00)
- **Bug**: `aio_multi_wait` race — concurrent wait + delete on the same group
- **Primitive**: UAF of AIO request object
- **Reclaim**: Spray with known-size objects to overlap the freed request
- **Kernel R/W**: Type confusion through the overlapped object

### Our AIO situation (14.00+)
- The `aio_multi_wait` race **was patched**. Pass 8 confirms the lock discipline now prevents
  the wait-vs-delete race (wait holds shared lock, delete needs exclusive)
- P9-2 is the **same general pattern** (use-after-free of an AIO object) but through a
  different entry point (submit error path, not wait)
- The object sizes are similar, so the same reclaim strategy could work
- **However**: P9-2 is harder to trigger because it requires a copyout failure (controlled
  but adds complexity) and ID slot reuse (3-bit generation)

### Why IPMI H5 is better than AIO P9-2

Both give a type-specific zone UAF/double-free, but:

| Factor | P9-2 (AIO) | H5 (IPMI) |
|--------|-----------|-----------|
| Race window | Tiny (between id_set and copyout) | Wide (entire sleep duration) |
| Trigger control | Needs munmap of specific page | Just connect to nonexistent server + disconnect |
| Object involved | AIO group (variable size) | ConnectRequest (fixed zone) |
| Reuse complexity | 3-bit generation must wrap (8 cycles) | Zone allocator, standard reclaim |
| Thread count | 2-3 | 2 |
| Auth gate | None | None (commands 2, 3, 0x400, 0x520 all ungated) |

---

## 5. IPMI H5: The Primary Kernel Bug Candidate

### Detailed Exploitation Plan

This is from pass 6 of `sony_syscalls_review.md`, expanded here with exploitation specifics.

**The Bug**: Thread A calls connect (0x400) on a client for a nonexistent server. While A
sleeps in `conn_wait`, thread B calls disconnect (0x520). Disconnect:
1. Finds A's ConnectRequest on the global list
2. Wakes A
3. Unlinks and **frees** the request
4. Resets client state to idle

A still holds a raw pointer to the freed request on its stack.

**Three exploitation paths when A resumes:**

#### Path 1: Panic (confirmed from code)
If B starts a new connect after disconnect, A re-acquires the client, sees "connecting",
and calls `conn_finish` with its **old freed request pointer**. `conn_finish` asserts the
request's "linked" bit — B cleared it before freeing → **kernel panic**.

#### Path 2: Double-free (best case)
If B's new connect reuses the freed ConnectRequest zone slot, A treats the new request as
its own. A can unlink and free it while B's thread is still sleeping on it. When B wakes,
it frees the same slot again → **double free in ConnectRequest zone**.

#### Path 3: UAF read/write via reclaim
After B frees the request, spray allocations of the same size from the ConnectRequest zone.
When A resumes and operates on its stale pointer, it reads/writes the overlapping object.

### ConnectRequest Object
- Allocated from zone `0xffffffff8277e228`
- Has an associated buffer from zone `0xffffffff8277e230`
- Size: needs to be measured from `conn_alloc_request` (`0xffffffff8059f0b0`)
- Contains: linked-list pointers, flags, result code, and the buffer pointer

### Reclaim Strategy
After disconnect frees the ConnectRequest:
1. Spray `setsockopt(IPV6_RTHDR)` with matching-size buffers
   - IPV6_RTHDR allocates `malloc(len, M_IP6OPT)` — from the **generic** malloc zones, NOT
     from the ConnectRequest zone
   - **Problem**: zone mismatch. ConnectRequest uses a type-specific UMA zone.
2. Alternative: spray with IPMI messages or other IPMI objects from the same zone
   - `chan_begin_send` allocates 0x200-byte message blocks — wrong zone
   - Client creation allocates from the client zone — wrong zone
3. **Best option**: spray with objects from the SAME zone. Need to identify what else
   allocates from zone `0xffffffff8277e228`.
   - If nothing else uses it, the double-free path is better: free the slot twice, then
     allocate twice to get two pointers to the same memory, one of which you control

### Concrete Trigger Sequence
```
Thread A                          Thread B
--------                          --------
ipmi(2, ...)  → create client
ipmi(0x400, timeout=5000)
  → allocates ConnectRequest
  → links on global list
  → sleeps in conn_wait
  (releases reference)
                                  ipmi(0x520, ...)  → disconnect
                                    → wakes A
                                    → unlinks request
                                    → frees request
                                    → state = idle
                                  
                                  [SPRAY MATCHING OBJECTS HERE]
                                  
                                  ipmi(0x400, timeout=5000)
                                    → new connect on same client
                                    → allocates new ConnectRequest
                                    → (may reuse freed slot)
                                    → sleeps

A wakes up:
  → re-acquires client (same object, same gen)
  → sees "connecting" state
  → calls conn_finish with OLD request pointer
  → operates on freed/reused memory
```

### Rating
- **Exploitability: HIGH** — Wide race window (A's entire sleep), no auth gate on any of
  the four commands, all from the same process
- **Reliability: MEDIUM** — Winning the race is straightforward (A sleeps for the full
  timeout). The harder part is reclaiming the freed ConnectRequest from a type-specific zone.
  Double-free path avoids the reclaim problem but needs careful heap manipulation.
- **Needs threads: YES** (2 minimum)
- **Primitive: Double-free or UAF** — leads to type confusion, then arbitrary kernel R/W

---

## 6. Other Kernel Bugs Worth Noting (Non-AIO)

### P9-1: opmc_set_hw (625) — Unmasked MSR Writes
- Writes AMD performance counter MSRs with no auth check and no value masking
- Could be useful for **side channels** or **microarchitectural attacks** but not for
  direct kernel R/W
- Rating: HIGH for side channels, NOT USEFUL for our exploit chain

### P10b-1: numa_setaffinity (694) — NULL Deref
- Unconditional unlock through NULL process pointer for `which` = 3,4,5,6
- Panic only, no memory corruption
- Rating: NOT EXPLOITABLE (DoS only)

### P10b-3: reserve_2mb_page (675) — Global VM Counter Reset
- Three plain stores to system-wide VM globals, no auth check
- Could cause VM accounting corruption but not direct R/W
- Rating: LOW (DoS / confusion only)

---

## 7. Recommended Exploitation Strategy

### Primary: IPMI H5 (disconnect vs connect race)

1. **Probe phase** (already built in kernel.js Phase 3):
   - Create IPMI client (cmd 2) — verify returns 0
   - Test connect to nonexistent server — verify it sleeps/times out
   - Test disconnect — verify it returns while connect is sleeping

2. **Thread creation** (kernel.js Phase 4):
   - Use `thr_new(455)` with longjmp pivot to create thread B
   - Thread B runs: sleep briefly → disconnect → (optional: spray) → new connect

3. **Race trigger**:
   - Thread A: connect with long timeout (5000ms)
   - Thread B: after ~100ms, disconnect
   - Thread A wakes with stale ConnectRequest pointer

4. **Exploitation**:
   - **Option A (double-free)**: B starts new connect immediately after disconnect.
     If the zone allocator reuses the slot, A frees it again via `conn_finish` → 
     `conn_remove_request`. Two `uma_zfree` calls on the same slot = double-free.
     Then: allocate twice from the zone → two overlapping pointers → type confusion → R/W.
   - **Option B (IPV6_RTHDR reclaim)**: If the ConnectRequest zone is shared with
     generic malloc (unlikely but possible), use `setsockopt(IPV6_RTHDR, 0x58)` to
     reclaim the freed slot. Then A's stale pointer reads/writes the RTHDR buffer,
     which we control via `getsockopt`.

5. **Kernel R/W from type confusion**:
   - Overlapping object gives controlled data at known offsets
   - Use to corrupt a ucred structure (uid=0, sandbox=0)
   - Or: use to build a fake kernel object that gives arbitrary read/write

### Fallback: AIO P9-2

Only if IPMI H5 fails (e.g. syscall filtered). Same general approach but harder to trigger:
controlled copyout failure via munmap + ID slot reuse for UAF.

---

## 8. Open Questions for On-Console Testing

1. **Are syscalls 622 (IPMI), 2/3/0x400/0x520 reachable from the WebKit sandbox?**
   - kernel.js Phase 1 probes this. If `ipmi_create` returns 0, we're good.
   - If ENOSYS or EPERM → IPMI is filtered, fall back to AIO.

2. **What is the ConnectRequest zone size?**
   - Read `conn_alloc_request` (`0x8059f0b0`) allocation size
   - Or observe on-console via allocation patterns

3. **Is `thr_new(455)` reachable from the sandbox?**
   - Critical for both H5 and P9-2 — both need concurrent threads
   - kernel.js Phase 1 probes `thr_self` (should return 0 if threads work)
   - If thr_new is blocked: can we use signal handlers or longjmp as a substitute?

4. **Can we win the H5 race reliably?**
   - Connect timeout gives us seconds of sleep time — very favorable
   - But we need thread B to run its disconnect + spray before A is rescheduled
   - `nanosleep(240)` in thread B to delay, then disconnect

5. **Zone identification**: what else allocates from `0xffffffff8277e228`?
   - If nothing → double-free is the path (allocate twice from empty zone)
   - If other IPMI objects → cross-type confusion within IPMI
