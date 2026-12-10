# Console Test Plan — First Boot on 14.00

> Superseded for current testing by `console_iteration_runbook_2026-12-04.md`. This older plan assumes automatic `kernel.js`/`native_call` and a signal-based H5 route; later console and static evidence invalidated those assumptions. Retained as historical context.

**Date:** 2026-11-29
**Goal:** Maximum data extraction from the first console boot. Every syscall probe result
narrows the kernel exploit path. Plan for the kernel_exploit() output to tell us everything.

## Phase 1 Probes (kernel.js, automatic after code-exec)

These run sequentially via native_call. Each beacons its result.

| Probe | Syscall | Expected | What it tells us |
|-------|---------|----------|------------------|
| socket(AF_INET6) | 97 | fd ≥ 0 | IPv6 spray available |
| IPMI create_client | 622 cmd 2 | 0 or error code | IPMI reachable → H5 race viable |
| thr_self | 432 | 0 (writes TID) | Thread syscalls exist |
| thr_new | 455 | -1 (expected blocked) | **KEY:** if 0, threads work! |
| AIO init | 670 | 0 or errno | AIO reachable → P9-2 viable |
| mmap anonymous | 477 | address > 0x10000 | Memory allocation works |
| sysctl kern.version | 202 | 0 | Kernel info readable |
| **sigaction(SIGALRM, NULL, &old)** | 416 | 0 | **CRITICAL:** signals available → single-thread H5 |
| **setitimer(ITIMER_REAL, NULL, &old)** | 83 | 0 | **CRITICAL:** timer available → SIGALRM scheduling |

## Phase 2: IPV6 RTHDR Round-Trip

Creates IPv6 socket, writes 0x58 bytes via setsockopt(IPV6_RTHDR), reads back via getsockopt.
Proves we can place and read controlled data in kernel heap.

## Phase 3: IPMI Client Probe

Creates IPMI client, attempts connect to non-existent server, then destroy.
Tests the basic IPMI operations needed for H5.

## Decision Tree After Phase 1

```
sigaction=0 AND setitimer=0?
├── YES → Signal-based H5 race (single-threaded)
│   ├── Build SROP frame for disconnect in signal handler
│   ├── sigaction(SIGALRM, srop_handler)
│   ├── setitimer(100ms)  
│   ├── IPMI connect (blocks, SIGALRM interrupts)
│   └── Signal handler runs disconnect → UAF triggered
│
├── NO (signals blocked) → Check thr_new
│   ├── thr_new=0? → Multi-threaded H5 race (original plan)
│   │
│   └── thr_new=-1? → Fall back to P9-2 (AIO)
│       ├── aio_init=0? → AIO submit_cmd error path
│       │   ├── Trigger via munmap'd buffer (copyout fails)
│       │   ├── Single-threaded: main thread only
│       │   └── Needs: AIO group ID recycling timing
│       │
│       └── aio_init≠0? → ALL KERNEL PATHS BLOCKED
│           ├── Try opmc_set_hw (625) for MSR writes
│           ├── Try mdbg_service (601) for memory leak → info leak
│           └── Investigate other syscalls for new bugs
```

## What We Already Know Will Work (from prior testing)

- socket: YES (from KRECON 14.10)
- sysctl: YES (from KRECON 14.10)
- mmap: YES (from KRECON 14.10)
- IPMI: YES reachable (from PS5-14.10-Research CLAUDE.md)
- **thr_create: YES on 14.00** (from STATE.md Stage 2b, confirmed child threads running)
- thr_new: returns -1 on 14.10 (but 14.00 is DIFFERENT — threads work!)
- AF_ROUTE socket: YES on 14.00 (KASLR leak 100% reliable, 4/4 landings)
- pipe/socketpair: YES on 14.00 (from STATE.md)
- **kbase: 0xffffffffdb000000** on 14.00 (from STATE.md KASLR leak)
- **retStatic: 0x868650** (KASLR derivation offset)

## Priority Order for 14.00

1. **Get code-exec firing** — the CSS type fix (byte 7 = 0x44) may or may not be needed on 14.00
2. **Read Phase 1 beacon results** — especially sigaction and setitimer
3. **If signals work** → implement signal-based H5 race immediately
4. **If signals don't work** → implement P9-2 AIO error path
5. **Once kernel R/W achieved** → ucred patch (13 operations, see verified_offsets_14.22.md)

## Files to Deploy

1. `src/native/kernel.js` — updated with signal probes, hardened error handling
2. All other exploit files (unchanged from current state)
3. `host.py` with no-cache headers (already done)

## 14.00 vs 14.10 Differences

- **Offsets file**: needs `firmware/offsets/14.00.js` — WebKit gadget RVAs may differ
- **Calibration**: needs `firmware/calibration/14.00.js` — heap geometry calibration  
- **Kernel globals**: prison0, rootvnode, pidhashtbl will be at different addresses
- **Struct layouts**: expected identical (same kernel codebase)
- **CSS property read**: the byte 7 = 0x44 fix applies to 14.10; 14.00 may work differently
- **STATE.md** (14.00 bench): the proven p931 chain has its own calibration data
