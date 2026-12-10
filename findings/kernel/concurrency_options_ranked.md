# Concurrency Options for IPMI H5 Race — Ranked

**Date:** 2026-11-29
**Problem:** The H5 race needs two threads executing kernel code simultaneously.
thr_new, fork, rfork all return -1 on 14.10. Signal-based approach doesn't work
(conn_wait is not PCATCH-interruptible).

## Options (ranked by feasibility)

### 1. thr_new works on 14.00 (BEST — test first)
The 14.10 test may not apply to 14.00. Different firmware = different sandbox policy.
If thr_new(455) succeeds on 14.00, the standard 3-thread H5 race proceeds.

**Test:** Already in kernel.js Phase 1 probes (thr_new with minimal params).
**Effort if works:** Low — standard H5 implementation.

### 2. Web Workers (JS-level thread creation)
If the PS5 browser supports `new Worker('worker.js')`, each Worker runs in its own
OS thread. We could:
- Create a Worker from JS before the exploit chain
- Establish a MessageChannel for communication
- Run the exploit in both the main thread and the Worker
- Main thread: connect. Worker: disconnect.

**Unknown:** Whether PS5 WebKit supports Web Workers. SharedArrayBuffer is absent,
but Workers don't require SAB. Need console test.
**Test:** `typeof Worker !== 'undefined'` in JS, or try `new Worker(...)`.

### 3. Hijack WebKit GC/compiler thread
WebKit/JSC has internal threads:
- GC marking threads (usually 2-4)
- DFG/FTL JIT compiler threads (usually 1-2)
- Network/loading threads

If we can find a sleeping internal thread's stack and redirect its execution:
- Find the thread's kernel stack or jmp_buf
- Use our arbitrary write to modify its saved context
- Wake it (via a condvar signal or by satisfying its wait condition)
- It resumes with our modified context → runs our syscall

**Problem:** Requires precise knowledge of WebKit thread internal state.
**Problem:** Internal threads may be in a tight sleep loop, not waiting on something
we can control.
**Potential:** If the GC thread is waiting on `m_condition.wait()`, we could:
  1. Write a fake condition variable state that makes it think it was signaled
  2. The thread wakes, reads a function pointer we've corrupted
  3. It calls our function (syscall wrapper)

### 4. Kernel timer callback (EVFILT_TIMER in kqueue)
kqueue EVFILT_TIMER fires timer events. The kernel maintains the timer, and the event
is delivered to the kqueue fd. But reading the kqueue fd still requires a user thread.

Could a kqueue event trigger a signal? With EVFILT_SIGNAL... but that's just
SIGALRM with extra steps, and we proved signals don't interrupt conn_wait.

### 5. AIO kernel threads
FreeBSD's aio_read/aio_write use kernel AIO daemon threads. These threads call
fo_read/fo_write on behalf of the user process. If we:
- Set up a pipe
- aio_read on the read end (blocks in kernel waiting for data)
- Meanwhile connect on main thread
- Write to the pipe → AIO completes → kernel signals us (SIGIO)
- But SIGIO also deferred if we're in a non-PCATCH sleep...

Same problem as signals. The kernel timer/AIO threads do work in kernel context,
but the disconnect syscall must be initiated from userspace.

### 6. IPMI server-side trigger
Create an IPMI "server" (if possible without auth) that accepts the connect, then
manipulates the connection state. This would be a kernel-to-kernel race without
needing userland threads.

**Problem:** IPMI server creation likely needs privileges we don't have.
**Unknown:** What commands create/manage IPMI servers?

### 7. Race the timeout precisely
Connect with very short timeout (minimum possible). Time the disconnect to arrive
just as the timeout fires. This is still single-threaded but exploits the fact that
the timeout wakeup and the error path have a window.

**Problem:** This is effectively the original single-thread approach. The disconnect
can't happen until connect returns, so there's no race.

## Decision Matrix

| Option | Needs console test | If it works | If it fails |
|--------|-------------------|-------------|-------------|
| 1. thr_new on 14.00 | Yes (Phase 1 probe) | Standard H5, full speed | Move to option 2 |
| 2. Web Workers | Yes (JS feature test) | Easy threading | Move to option 3 |
| 3. Thread hijack | Yes (need thread info) | Complex but powerful | Move to option 6 |
| 4. kqueue timer | No | Doesn't help (same signal problem) | — |
| 5. AIO threads | No | Doesn't help (completion is deferred) | — |
| 6. IPMI server | Yes (need auth info) | Elegant kernel-only race | Move to accepting stalemate |
| 7. Timeout race | No | Impossible (single-threaded) | — |

### 8. pthread_create via native_call
Call libkernel's pthread_create directly instead of the raw thr_new syscall.
pthread_create may set up TLS/stack differently and might take a different path.

**Unknown:** Whether pthread_create has the same block as thr_new. If the block
is at the thr_new syscall level, both fail. If at the pthread wrapper level
(checking a flag), raw thr_new might work while pthread_create doesn't, or vice versa.

## Key Insight (from WebKit thread research)

The sandbox is likely applied AFTER process initialization. WebKit's GC and JIT
threads are created at startup before sandboxing. This means:
- **Existing internal threads CAN be hijacked** (created pre-sandbox)
- **New thread creation is blocked** (thr_new, pthread_create post-sandbox)
- **Web Workers likely FAIL** (attempt to create threads post-sandbox)

If this model is correct, thread HIJACKING is the most viable path:
1. Find existing WebKit internal threads via proc struct thread list
2. Find a sleeping thread's saved context
3. Redirect it to execute our syscall sequence

## Recommended Console Test Sequence

1. `thr_new(455)` — already probed in Phase 1 (raw syscall)
2. `typeof Worker` in JS — in main.js feature detection
3. `new Worker(blob_url)` — actually try creating a Worker (may crash page)
4. `pthread_create` via native_call — different code path than raw thr_new
5. Thread count: scan proc struct for thread list to count existing threads
6. If threads exist but can't create new ones: thread hijacking via arbitrary R/W
