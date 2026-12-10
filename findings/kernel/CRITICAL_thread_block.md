# CRITICAL: Thread Creation is BLOCKED from PS5 Sandbox

**Date:** 2026-11-29
**Source:** F:\PS5-14.10-Research\CLAUDE.md (prior research sessions)

## The Problem

From prior testing on 14.10 consoles:
- **fork** returns -1 (BLOCKED)
- **rfork** returns -1 (BLOCKED)  
- **thr_new** returns -1 (BLOCKED)

The WebKit process (SceNKWebProcess) runs single-threaded in a sandbox with uid=1.
Thread creation syscalls are filtered by the sandbox policy.

## Impact on IPMI H5

The H5 race (BR-004) requires 3 threads:
- Thread A: connects (sleeps)
- Thread B: disconnects (frees)
- Thread C: re-connects (reclaims)

**Without thread creation, the standard H5 race is NOT exploitable.**

## Alternative Approaches

### 1. Sequential Racing (Option C from H5 plan)
Use connect timeout to create a window without extra threads:
1. Main thread: connect(X, "bogus", timeout=5000ms)
2. Wait for timeout expiry (5 seconds)
3. During the timeout, can we trigger disconnect from the same thread? NO — connect is BLOCKING.

**Problem:** connect blocks the calling thread. We can't disconnect while connect is sleeping.
This makes the sequential approach impossible too — connect is a BLOCKING syscall that holds
the thread until timeout.

### 2. Signal-Based Concurrency
If sigaction is reachable, we could:
- Set up SIGALRM handler
- Start connect (blocks)
- SIGALRM fires during the sleep → handler runs disconnect
- Connect returns, uses stale pointer

**Requires:** sigaction or sigaltstack reachable from sandbox. UNTESTED.

### 3. AIO-Based Concurrency
AIO syscalls (init=670, submit_cmd=669) are reachable from sandbox.
Could AIO be used to trigger a callback that runs disconnect?
The AIO completion mechanism might provide a form of concurrency.

**Requires:** AIO completion callback runs in-process. UNTESTED on PS5.

### 4. Use the WebKit Event Loop
WebKit has an event loop. Could we:
- Start a connect via syscall (which blocks the JS thread)
- Have a timer/promise resolution trigger disconnect?

**Problem:** JS is single-threaded. The event loop is blocked while the syscall runs.

### 5. Existing WebKit Worker Threads
WebKit may have internal worker threads (GC thread, network thread).
If we can hijack one to run a syscall, we have concurrency.

**Requires:** Identifying and hijacking a WebKit internal thread. Advanced.

### 6. P9-2 (aio_submit_cmd) as Alternative
The AIO bug doesn't need concurrent threads — it's an error-path race within a single
syscall execution. If the error path is triggered by a munmap'd buffer, the kernel
itself handles the concurrency (the copyout fails, triggering the teardown race).

**This may be the ONLY viable kernel bug without thread creation.**

### 7. mdbg_service (syscall 601) Re-analysis
Command 0 is a safe probe. Other commands exist — maybe one has a single-threaded
exploitable bug? The leak from command 0x11 raises SIGTRAP, but other commands?

## Verdict

**The thread creation block is the BIGGEST unknown in the exploit chain.** 
Before anything else on the 14.00 console:
1. Probe: `thr_new` → check return value (expect -1 based on 14.10 data)
2. Probe: `sigaction` → can we install signal handlers?
3. Probe: AIO completion mechanism → does it provide concurrency?
4. If all thread paths are blocked → pivot to P9-2 (single-thread exploitable)
