# IPMI H5 readiness — verified offsets + architectural gaps

**Date:** 2026-12-01 (offline loop). Purpose: make the H5 type-confusion path
(the integrated KASLR + kernel R/W endgame) ready to build the moment the staged
`thr_new` probe confirms thread creation on 14.00.

## Verified against decomp (M:/F: decomp_ipmi, conn_alloc_request_f0b0.c etc.)
Authoritative 14.22 UNSLID addresses (confirmed in multiple decomp functions):
- **IPMI global state: `0xffffffff8277e218`** (sx lock; request list head @ +0x38,
  tail/ptr @ +0x40, in-flight count @ +0x34).
- **ConnectRequest UMA zone: `0xffffffff8277e228`** — `uma_zalloc(...e228, 0, 0x102)`
  in conn_alloc_request; `uma_zfree(...e228, R, 0)` in conn_remove_request / the
  alloc-failure path. Flag 0x102 = M_WAITOK|M_ZERO.
- **ChannelBufCtrl UMA zone: `0xffffffff8277e230`** — allocated at `R+0x70`, freed
  first in teardown (`uma_zfree(...e230, R->buf, 0)`).
- ConnectRequest fields: +0x68 connection-block ptr, +0x70 ChannelBufCtrl ptr,
  total ~0x1C8 bytes (UMA rounds to a 0x200 bucket, likely).
- Cmds (no auth gate in dispatcher): create=2, destroy=3, connect=0x400, disconnect=0x520.

## ⚠ BUG: kernel.js has WRONG IPMI global/zone addresses
`src/native/kernel.js` (lines ~74-76) uses:
  ipmi_global 0x0567E218, zone_e228 0x0567E228, zone_e230 0x0567E230
These do NOT match the decomp. Correct KBASE-RELATIVE offsets (from 14.22 base
`0xffffffff80210000`):
  global  = 0xffffffff8277e218 - 0xffffffff80210000 = **0x256E218**
  zone228 = **0x256E228**
  zone230 = **0x256E230**
=> At runtime: addr = kbase_14.00 + 0x256E2xx (14.00 may shift slightly from 14.22;
   confirm once kbase is known). DO NOT fix kernel.js yet — the whole H5 impl there
   is unusable (see gaps); fix the constants when the path is actually built.

## Architectural gaps blocking H5 (all must be solved)
1. **KASLR first.** The zone/global are image addresses; we need kbase_14.00 to use
   them. (Staged: sysctl NET_RT_DUMP leak probe. If that fails, H5's OWN confusion
   can leak heap ptrs, but corrupting the right field still needs the zone address
   → so some KASLR is needed either way.)
2. **kern_syscall is broken post-pivot.** kernel.js's H5 uses native_call/kern_syscall,
   which captures 0x74 not a return addr after the POC pivot. Must be ported to the
   batch model (build_call_sequence), like AF_ROUTE was.
3. **The batch model is a SINGLE linear ROP chain — it cannot run a 2-thread race.**
   H5 needs Thread A in connect-wait (cmd 0x400, sleeps on conn_wait flags 0x3000 —
   NOT interruptible by signals, confirmed) WHILE Thread B disconnects (0x520) and
   Thread C re-connects to reclaim. That needs REAL concurrency:
   - thr_new a worker with its OWN ROP chain/entry (CLAUDE.md "thr_new + pop_rsp_ret
     pivot"), or hijack a pre-existing WebKit Worker thread (stack RA at wstk+0x7FDD8,
     Workers found via libk+0x6C218, sz==0x80000) — the proven 14.00-bench backup.
   - This thread-entry mechanism is NOT built in the batch harness yet. It is the
     single biggest build item for H5.
4. **conn_wait is non-interruptible** (sleep flags 0x3000, no PCATCH) → the
   signal-based single-thread H5 variant is dead. Real threads are mandatory.

## ⚠⚠ LOAD-CHAIN REALITY — kernel.js is NOT loaded (verified this session)
main.js loads ONLY: core, offsets/<fw>, calibration/<fw>, impl, webkit/arw,
native/boot, native/rop, native/call, native/arena, userland. Then **boot.js**
(line ~283) dynamically `load_script('src/poc/payload.js')` and calls `poc_run()`.
That is the ENTIRE served exploit. Consequences:
- **`src/native/kernel.js` is dead code** — never loaded, never callable. ALL of
  its functions (kernel_discover_workers, kernel_exploit, the IPMI H5 impl, the
  AF_ROUTE kaslr, sysctl helpers, pipe R/W) DO NOT RUN. The 1925 lines there are a
  reference/scratchpad, not a live module. (This is WHY the clean-galberik restore
  fixed the drift: the heavy kernel.js sweep simply isn't in the page anymore.)
- Last tick's `libkernel_base` exposure in boot.js targets is correct & harmless
  but INERT until something that's actually loaded uses it.
- To RUN worker-discovery / H5 code it must live in a LOADED file:
  - JS-level reads (worker walk via read_memory) → put in **boot.js**, AFTER
    verdict() fires (so a drift/throw can't cost the code-exec proof), in try/catch.
  - syscall batches → **payload.js poc_run()** (already the live probe channel).
  - Do NOT just add `load_script('kernel.js')` — it's 1925 lines using the broken
    native_call and would reintroduce the drift the restore removed. Extract only
    the needed function(s) into boot.js/payload.js instead.
- NET effect on plan: every "wire X" step below means "add a small loaded-file
  implementation", not "call the kernel.js function".

## R/W primitives available in the batch context (verified in src this session)
- **Arbitrary userland READ: WORKS.** `boot.js read_memory(addr,len)` = the CSS
  oracle (`pack_read_graph` + `decode_css_string(target.display)`), with
  read64/read32/read8 in arena.js on top. Used throughout the working exploit, so
  it is functional on 14.00 (the old "CSS read blocked" note was fixed by the
  clean-galberik + calib 1509 restore). → Worker thread-list walk is doable.
- **arena write8/16/32/64 are STAGE-BUFFER-ONLY.** They go through
  `stage_offset(addr)` and can only touch the controlled stage allocation — NOT a
  worker's native stack or any arbitrary userland address.
- **Arbitrary WRITE is still achievable via ROP.** `rop.js` emits
  `pop_rdi <addr>; <store_rax>` where `store_rax` = `mov [rdi], rax; ret`. Point rdi
  anywhere → write-what-where. Currently only used to store call results into the
  stage; a small helper can emit raw (addr,value) writes in the batch to lay a ROP
  chain onto a worker stack at stack_base+0x7FDD8. => NO JS arbitrary-write
  primitive is needed for the worker hijack.

## Worker-hijack feasibility (resolves concurrency gap #3's WRITE problem)
All pieces exist; it's an engineering build, not a missing primitive:
1. read_memory walk: `*(libk+0x6C218)` → pthread list; find stack_size(+0xB0)==0x80000;
   read stack_base(+0xA8). (Offsets from STATE.md 14.00 bench; re-verify live.)
2. Lay the disconnect-ROP onto worker stack at stack_base+0x7FDD8 using batch ROP
   store_rax writes (pop rax=qword; pop rdi=slot; store_rax), one qword at a time.
3. From JS: worker.postMessage('go') → worker returns through the planted chain →
   executes IPMI disconnect(0x520) while the main thread is blocked in connect-wait.
GAP: need a worker to exist. galberik's page may have none — create via `new Worker`
from JS at load (works only if thread creation is allowed; same gate as thr_new →
the staged r5 probe informs this). If Workers can't be created, hijack a GC/JIT
thread (T3-T10) instead — wake mechanism is harder (no postMessage).
NOTE: also add a raw-write op to build_call_sequence (or a dedicated ROP-write
helper) — currently it only emits syscall-style calls + result stores.

## Build order once thr_new is confirmed reachable (staged probe → r5)
1. Land a KASLR leak (sysctl probe, else H5-bootstrap).
2. Build the batch-model thread-entry: thr_new a worker that runs a supplied ROP
   chain (disconnect/connect), OR wire the Worker-hijack (postMessage → hijacked RA).
3. Port the H5 sequence (create/connect/disconnect/reconnect) to batch + worker.
4. Trigger double-free in zone 0x256E228; reclaim via the next connect (automatic,
   same zone); corrupt +0x68/+0x70 → arbitrary R/W; derive remaining globals.
