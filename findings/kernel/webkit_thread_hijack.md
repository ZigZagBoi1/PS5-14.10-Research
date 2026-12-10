# WebKit Internal Threads and Thread Creation on PS5

**Date:** 2026-11-29
**Goal:** Find a way to get concurrent syscall execution for the IPMI H5 kernel race,
given that thr_new is blocked from the WebKit sandbox on 14.10.

## 1. What's Blocked

From prior 14.10 testing (PS5-14.10-Research CLAUDE.md):
- `fork` → returns -1
- `rfork` → returns -1
- `thr_new(455)` → returns -1
- `pthread_create` → not explicitly tested, but calls thr_new internally
- WebProcess described as "single-threaded"

## 2. Standard WebKit/JSC Thread Model

A typical WebKit/JSC process has multiple internal threads:

### GC Threads (Heap Helper Pool)
- JSC uses `ParallelHelperPool` for parallel GC marking
- Thread count = `Options::numberOfGCMarkers() - 1` (default: usually CPU count - 1)
- Threads named "Heap Helper Thread" or "HeapHelper"
- Created via `WTF::AutomaticThread` (which uses pthread_create)
- Idle threads auto-destroy after ~10 seconds of inactivity

### JIT Compiler Threads
- `JITWorklistThread` for concurrent JIT compilation
- Named "JIT Worklist Helper Thread" or "JITWorker"
- Also uses `WTF::AutomaticThread`

### Other Threads
- RunLoop thread for timers/networking
- Potential Web Worker threads (from Web Workers API)

**BUT:** PS5's WebKit may have these disabled. The PS5 browser is minimal — it's the
User's Guide viewer, not a full browser. Sony may have:
- Disabled JIT entirely (JIT was confirmed not present in prior research)
- Set GC marker count to 1 (no helper threads)
- Used a single-threaded networking model

## 3. Can We Use Existing Threads?

**The "WebProcess is single-threaded" claim needs verification.** Even without JIT, the
GC helper pool and RunLoop thread are core JSC infrastructure. If ANY thread exists
besides the main thread, we can hijack it.

### Verification approach (on console):
1. Use `sysctl kern.proc.nthreads` or similar to count threads
2. Read libkernel's internal thread list (at a known offset in libkernel's data)
3. If thread count > 1 → find the sleeping thread → hijack it

### Hijacking a sleeping thread:
If a GC or helper thread exists and is sleeping on a condition variable:
1. Find the thread's saved context (stack, registers)
2. Overwrite its return address or condition variable callback
3. Wake the thread (signal the condition variable via libkernel)
4. Thread executes our code (disconnect syscall)

**Problem:** We're in ROP context. We'd need to:
- Find the thread's wait channel (condvar address)
- Write a ROP chain onto the thread's stack
- Call `pthread_cond_signal` to wake it
- The thread runs our ROP chain (calls disconnect)

This is complex but doesn't require creating NEW threads.

## 4. pthread_create vs thr_new

On FreeBSD, `pthread_create` (from libthr) calls `thr_new` internally:
```c
// From FreeBSD libthr/thread/thr_create.c
ret = __sys_thr_new(&param, sizeof(param));
```

If `thr_new(455)` returns -1 (EPERM or similar), `pthread_create` will also fail.

**HOWEVER:** The PS5 may filter these differently:
- thr_new is syscall 455 — directly in the sysent table
- pthread_create goes through libkernel_web's wrapper
- Sony COULD have a libkernel-level check that blocks thr_new for certain callers
  but allows it for internal WebKit use
- If WebKit's existing threads were created at process startup (before sandbox),
  the sandbox policy might only block NEW thread creation after sandboxing

## 5. Prior PS5 Exploit Thread Usage

### ChendoChap PS5-Webkit-Execution (FW 4.03):
- Uses `pthread_create` to create threads
- Traverses libkernel's thread list to find worker stacks
- Used for userland exploitation, NOT kernel races

### itsPLK ps5-kexp:
- Uses `pthread_create` with entry_addr pointing to JIT shared memory
- Called AFTER kernel R/W (jailbreak first, then threads)
- Not relevant for pre-kernel-R/W thread creation

### Relapse/Lapse (FW 7.00-13.60):
- aio_multi_wait/delete race needs 2 concurrent threads
- HOW threads are created is NOT documented in public writeups
- The Gistre blog shows a 2-thread race diagram without explaining the mechanism
- **Hypothesis:** Relapse might use Web Workers (the WebKit API, not OS threads)
  to create a second JS execution context, each making syscalls independently

### Web Workers (key insight):
- Web Workers run JavaScript in separate OS threads
- WebKit creates a real OS thread for each Worker
- The Worker thread has its own event loop and can make syscalls independently
- **If Web Workers are available on PS5, this solves the threading problem entirely**
- The PS5-14.10-Research CLAUDE.md lists "SharedArrayBuffer ABSENT" but doesn't
  mention Web Workers being absent

## 6. Web Workers as the Solution

Web Workers are the most promising path:

```javascript
// In the main exploit:
const worker = new Worker('worker.js');
// Or inline:
const blob = new Blob(['onmessage = function(e) { /* syscall code */ }']);
const worker = new Worker(URL.createObjectURL(blob));
```

Each Web Worker:
- Runs in a real OS thread (created by WebKit internals, not by our code)
- Has access to the same ArrayBuffers (via transfer or SharedArrayBuffer)
- Can execute its own syscalls independently of the main thread

**The thread creation is done by WebKit's C++ code, not by calling thr_new directly.**
If Sony blocked thr_new at the syscall level, WebKit's own thread creation would also
be broken (no GC, no Workers). More likely, they blocked it only for the specific
syscall number from user code, while WebKit's internal pthread_create still works.

**OR:** Web Workers might be disabled on the PS5 User's Guide browser. Need to test.

## 7. Recommended Test Plan for 14.00

Priority order:

### Test 1: Web Worker creation
```javascript
try {
  const blob = new Blob(['postMessage("alive")'], {type: 'text/javascript'});
  const url = URL.createObjectURL(blob);
  const w = new Worker(url);
  w.onmessage = function(e) { beacon('WORKER', e.data); };
  w.onerror = function(e) { beacon('WORKER_ERR', e.message); };
} catch(e) {
  beacon('WORKER_FAIL', e.message);
}
```
If this works → we have threads for free.

### Test 2: Thread count via sysctl
```
sysctl kern.proc.nthreads (or similar)
```
Or read proc+thread_count field.

### Test 3: libkernel thread list walk
Read the thread list from libkernel's data segment. If count > 1, there are
existing threads to potentially hijack.

### Test 4: thr_new direct test
Already in kernel.js Phase 1. If this succeeds on 14.00 (unlike 14.10),
the standard H5 race works directly.

### Test 5: pthread_create via native_call
Call libkernel_web's pthread_create directly:
```
native_call(pthread_create_addr, [thread_ptr, attrs, start_fn, arg])
```
This goes through libkernel's wrapper, not directly through thr_new.
If Sony's filter is at the syscall level, both fail. If it's at the
libkernel wrapper level, this might succeed where raw thr_new doesn't.

## 8. Conclusion

**Most likely solution: Web Workers.** They provide OS-level threads without
calling thr_new directly. WebKit creates the thread internally. If the PS5
User's Guide browser supports Web Workers (even basic ones), this is the path.

**Fallback: existing thread hijack.** If WebKit has ANY sleeping helper thread
(GC, RunLoop), we can hijack it via stack overwrite + condvar signal.

**Last resort: thr_new might work on 14.00.** The 14.10 test showed -1, but
14.00 might have a different sandbox profile. Test it first.
