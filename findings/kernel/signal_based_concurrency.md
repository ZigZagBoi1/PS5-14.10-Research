# Signal-Based Concurrency for IPMI H5 Race

**Date:** 2026-11-29
**Status:** Theory — needs on-console testing

## The Problem
thr_new is blocked from the WebKit sandbox. The IPMI H5 race needs concurrent operations
(connect + disconnect happening overlappingly). We only have one thread.

## The Solution: POSIX Signals as Concurrency

POSIX signals interrupt a blocked syscall and run a handler on the same thread.
This gives us "concurrency" within a single thread:

### Available syscalls (all standard FreeBSD, likely not sandbox-filtered):
- `sigaction(416)` — install signal handler
- `setitimer(83)` — schedule SIGALRM delivery after N microseconds
- `sigaltstack(53)` — set up alternate signal stack
- `sigprocmask(340)` — control signal masking

### Strategy

```
1. Set up: sigaction(SIGALRM, disconnect_handler)
           sigaltstack(alt_stack)  // handler runs on separate stack
           
2. Create IPMI client: ipmimgr_call(CREATE_CLIENT) → client_id

3. Arm timer: setitimer(ITIMER_REAL, {0, 100000})  // 100ms delay

4. CONNECT (blocks): ipmimgr_call(CONNECT, client_id, "bogus", 5000ms)
   → Thread sleeps in conn_wait
   → Releases client reference before sleeping
   
5. ~100ms later: SIGALRM fires
   → Kernel interrupts the sleep
   → Signal handler runs on sigaltstack:
     a. ipmimgr_call(DISCONNECT, client_id) → frees ConnectRequest R
     b. ipmimgr_call(CONNECT, client_id, "bogus", 5000ms) → allocates R'
        But wait — this ALSO blocks! Can't do two blocking ops in a signal handler.

6. Problem: The second connect in the handler also blocks.
```

### Revised Strategy: Timer + Non-blocking Disconnect

The disconnect (cmd 0x520) doesn't block — it's synchronous. Only connect (cmd 0x400) blocks.
So the signal handler can:

```
Signal handler:
  a. DISCONNECT(client_id) — synchronous, frees R, returns immediately
  b. Return from signal handler

After signal handler returns:
  The interrupted connect call resumes.
  But conn_wait was interrupted by the signal — it may return EINTR.
  
  If EINTR: the connect's wait helper returns with an error.
  The error path uses the stale R pointer → UAF!
  
  But: we need R's slot to be reclaimed before the error path uses it.
  Disconnect freed R, but nothing reclaimed it yet.
```

### Better Strategy: Two Signals

```
1. sigaction(SIGALRM, phase1_handler)  // first signal = disconnect
2. sigaction(SIGUSR1, phase2_handler)  // second signal = reconnect (if possible)

Actually... SIGUSR1 can't be self-sent while in a signal handler easily.
```

### Best Strategy: Disconnect-Only in Signal Handler

The key insight from the decompiled code (ipmicmd_804a24e0.c):
- Disconnect frees R **without holding any lock** (after releasing sx_locks)
- The free happens in disconnect's own flow, not the kernel scheduler

So:
1. Connect → blocks in conn_wait
2. SIGALRM fires → handler runs DISCONNECT → unlinks R, wakes connect, frees R
3. Signal handler returns
4. Connect resumes (woken by disconnect's wakeup call)
5. Connect re-acquires client, finds state = idle (set by disconnect)
6. Wait helper returns with error code (state ≠ "connecting")
7. Error path: `and dword [rcx+0x20], 0xfffffbff` — writes through saved client pointer

The write-after-release (BR-004 defect A) triggers! The saved client pointer was valid when
connect started, and disconnect may have freed the client object too (via destroyClient).

**BUT:** The state check at step 6 returns an error code, and the error path clears bit 0x400
through the saved pointer. This is a WRITE to potentially freed memory, not a read.

### Can we control what's at the freed address?

After disconnect frees R and potentially the client object:
- If we can spray controlled data into the freed slot before the error path write...
- The error path writes `& 0xfffffbff` at `client->control_block+0x20`
- This is a single-bit clear at a known offset from a freed allocation

**This is a weaker primitive than the full double-free**, but it's achievable single-threaded.

## Implementation via native_call

The challenge: native_call does one syscall per invocation. We need:
1. sigaction setup (native_call #1)
2. setitimer setup (native_call #2) 
3. connect (native_call #3 — blocks, signal fires during this)

The signal handler needs to call disconnect (another syscall). On FreeBSD, signal handlers
run in userspace with the full register context. We need the handler to:
- Be a function that calls ipmimgr_call(DISCONNECT, ...)
- Or be a ROP gadget sequence that does the same

**Problem:** Setting up a signal handler that runs a ROP chain requires:
- sigaction with sa_handler pointing to a "sigreturn trampoline" or ROP pivot
- The handler's stack frame set up with the disconnect arguments
- This is essentially SROP (Sigreturn-Oriented Programming)

**SROP is confirmed viable on PS5** (from STATE.md: "SROP viable via libkernel trampoline").

## SROP + Signal Timer = Single-Threaded H5 Race

1. Build a fake sigframe on the stage buffer (or mmap'd memory)
2. The sigframe's saved registers set up: rax=SYS_ipmimgr_call, rdi=DISCONNECT args, rsp=...
3. sigaction(SIGALRM, sigreturn_trampoline) — handler = sigreturn from our fake frame
4. setitimer(100ms)
5. connect(blocks)
6. SIGALRM → kernel delivers signal → runs sigreturn from our frame → executes disconnect
7. After disconnect, need to return to the connect's error path...

**This is complex but theoretically sound.** The SROP approach gives full register control
in the signal handler, allowing arbitrary syscall execution.

## Key Questions for Console Testing

1. Is sigaction reachable from the sandbox? (syscall 416, standard FreeBSD)
2. Is setitimer reachable? (syscall 83, standard FreeBSD)
3. Does SIGALRM interrupt the IPMI connect sleep? (the sleep uses `msleep_spin_sbt` or similar)
4. Can a signal handler make syscalls on PS5? (standard FreeBSD: yes)
5. What's the signal delivery mechanism — does it use sigreturn from libkernel?

## CRITICAL UPDATE: conn_wait is NOT signal-interruptible

From reading conn_wait_f760.c line 69:
```
FUN_ffffffff80e322f0(param_4, DAT_ffffffff8277e218, 0x3000, "IpmWSv0", ...)
```

The sleep flags are `0x3000`, NOT `0x100` (PCATCH). On FreeBSD, without PCATCH the sleep
is NOT interruptible by signals. SIGALRM is deferred until the syscall returns.

**This means the basic signal-based approach (SIGALRM interrupts conn_wait) DOES NOT WORK.**

The signal handler can't run while the connect syscall is sleeping in the kernel.

## Revised Approach: Signal with Connect Timeout

The connect has a user-supplied timeout. When the timeout expires, conn_wait returns
with a timeout error. THEN, as the error path runs in userspace-return context, any
pending signal is delivered.

Revised flow:
1. sigaction(SIGALRM, disconnect_handler)
2. setitimer(ITIMER_REAL, {timeout + 100ms})
3. connect(timeout=100ms) → sleeps → times out after 100ms → returns error
4. Error path runs → clears bit 0x400 through saved client pointer (the write-after-release)
5. SIGALRM fires (deferred from during the sleep) → signal handler runs
6. Signal handler: disconnect + reconnect

BUT: by the time the signal handler runs, the error path has already completed.
The window between error-path write and signal handler is in userspace, not kernel.

**This doesn't help for the kernel race.** The race needs concurrent kernel operations.

## Conclusion

**Signal-based concurrency CANNOT solve the H5 race.** The conn_wait sleep is not
signal-interruptible, and by the time signals fire, the kernel error path has completed.

## Remaining Paths Without Threads

1. **P9-2 (aio_submit_cmd)** — the only kernel bug that might be triggerable single-threaded
   (via copyout failure + ID recycle). BUT: ID recycling needs another thread too.

2. **WebKit internal threads** — WebKit has GC threads, network threads. If we can hijack
   one to run a syscall, we have true concurrency. This is the most promising path.

3. **Kernel worker threads** — if any kernel mechanism (AIO completion, signal delivery,
   timer callback) calls back into userspace or modifiable kernel state, we could use that.

4. **Accept that we need thr_new** — test it on 14.00. The 14.10 result (-1) may not apply
   to 14.00. If thr_new works on 14.00, the standard H5 race works.

## Priority

**FIRST TEST on 14.00:** thr_new(455). If it returns 0 (success), the thread creation
block doesn't apply to 14.00 and we use the standard H5 race. The 14.10 test may have
been a different sandbox profile.

Add to kernel.js Phase 1 probes:
- sigaction(SIGALRM, test_handler) → check return value (still useful for other purposes)
- setitimer(ITIMER_REAL, {0, 1000000}) → check return value
- thr_new with a minimal thread → THE critical test
