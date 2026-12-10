# Tonight's Test Plan — 2026-12-07 (REVISED)

## ARSENAL: 9 payloads + 1 host tool (172 ideas banked)

| # | File | Key Tests | Priority |
|---|------|-----------|----------|
| 1 | poc/payload.js | pipe fstat, getcontext, kern.msgbuf, thread list | **DEPLOYED** |
| 2 | scratchpad/modinfo_probe.js | kldstat, kldsym, kldfind, shm_open | HIGH |
| 3 | scratchpad/gadget_forge_probe.js | mmap(RWX), mmap(RW)+mprotect, lseek | HIGH |
| 4 | scratchpad/mega_probe_v2.js | fstat ALL, shm_open+lseek, fd inherit, GS/FS base | HIGH |
| 5 | scratchpad/kinfo_dump_probe.js | 6576-byte kinfo_proc, filedesc, auxv | HIGH |
| 6 | scratchpad/direct_debug_payload.js | chicken_switches, sysctl writes, av_control | MEDIUM |
| 7 | scratchpad/timing_oracle_payload.js | copyin timing via host beacon timestamps | LOW |
| 8 | scratchpad/copyin_oracle_payload.js | write-to-pipe kernel addr probing | CONCEPT |
| 9 | scratchpad/host_kaslr_responder.py | Host UDP responder for two-stage ROP | TOOL |

## OPTIMAL FIRING ORDER

### Fire 1: MEGA V1 (already deployed)
Just open the Guide on PS5. UDP listener + notification watcher.
**Looking for:** any 0xFFFFFFFF8xxxxxxx value in UDP data or interesting getcontext registers.

### Fire 2: MODINFO probe → `scratchpad/modinfo_probe.js`
Copy to `poc/payload.js`, restart host.py.
**Looking for:** kldstat address field, kldsym symvalue, shm_open fd.
**If kldsym returns 0xFFFF... → INSTANT KASLR. STOP. Build ucred chain.**

### Fire 2 (CHANGED — NOW TOP PRIORITY): GADGET FORGE → `scratchpad/gadget_forge_probe.js`
**IDA CONFIRMED:** mprotect has NO PROT_EXEC check (kernel passes bits through).
**IDA CONFIRMED:** PS5 uses 16KB pages (0x4000). Payloads already fixed.
**Looking for:** mmap(RW) return != -1 (mapping works). mmap(RWX) will likely fail (HV).
**Key test:** Does mmap(RW) succeed? If YES → next fire builds full forge (write+mprotect+execute).
**If mmap(RW) + later mprotect(RX) works → forge SGDT → GDT base → kbase → debug menu. 2 more fires.**

### Fire 4: MEGA V2 → `scratchpad/mega_probe_v2.js`
**Looking for:** shm_open fd (lseek arithmetic), any seekable inherited fd, GS/FS base values.
**If shm_open works → lseek = ADD gadget.** Unlocks all address computation.
**If GS base = 0xFFFFFFFF... → kernel GS base leaked via sysarch!**

### Fire 5: KINFO DUMP → `scratchpad/kinfo_dump_probe.js`
**Looking for:** ANY 0xFFFFFFFF8xxxxxxx in the 6576-byte kinfo_proc dump.
Key offsets: +0x08 (ki_paddr), +0x48 (ki_addr), +0x188 (ki_wchan), +0x278 (ki_tdaddr).
Also: filedesc kf_sock_pcb, auxv entries.
**If ANY kernel pointer found → compute kbase via host or lseek.**

### Fire 6: DIRECT DEBUG → `scratchpad/direct_debug_payload.js`
**Last resort.** Tries to flip debug settings WITHOUT any kernel address.
chicken_switches, av_control registers, sysctl writes to debug.* nodes.
**If notification appears → check Settings on PS5 for debug menu!**

## DECISION TREE

```
Fire 1-5 results arrive
     │
     ├── Kernel pointer found?
     │     ├── YES → Compute kbase (host or lseek)
     │     │         → Write qa_flag at kbase+0x1A8406D
     │     │         → Need kernel WRITE primitive
     │     │         → Path: sysctl OID flip or IPMI H5
     │     │
     │     └── NO → Continue to mmap test
     │
     ├── mmap(RWX) works?
     │     ├── YES → Forge SGDT gadget → read GDT base → kbase!
     │     │         → Forge write gadget → write qa_flag → DONE
     │     │
     │     └── NO → Continue
     │
     ├── mmap(RW) works?
     │     ├── YES → Need mprotect(RX) test (Fire 7)
     │     │         → If mprotect works → same as RWX path
     │     │
     │     └── NO → Continue  
     │
     ├── shm_open works?
     │     ├── YES → lseek = arithmetic, enables address computation
     │     │         → Still need a kernel pointer leak
     │     │
     │     └── NO → Continue
     │
     └── NOTHING worked?
           → Fire 6 (direct debug, blind)
           → Analyze ALL data for ANY anomaly
           → Check notification return values
           → Check error codes from failed calls
           → Plan next batch of probes
```

## HOST SETUP

### Before testing:
```powershell
# Terminal 1: HTTP server
python host.py --log

# Terminal 2: UDP listener (port 9999)
python -c "import socket; s=socket.socket(2,2); s.bind(('',9999)); print('UDP ready'); [print(f'{len(d)} bytes from {a}: {d.hex()[:64]}...') for d,a in [s.recvfrom(4096) for _ in range(999)]]"

# Terminal 3: KASLR responder (for two-stage ROP)
python scratchpad/host_kaslr_responder.py --ps5 203.0.113.17:9999
```

### Switching payloads between fires:
```powershell
# Copy new payload
copy scratchpad\modinfo_probe.js ..\document\en\ps5\src\poc\payload.js
# PS5: close Guide → reopen Guide → fire
```

## THREE WINNING PATHS

**Path A (SGDT — cleanest, needs mmap+mprotect only):**
mmap(RW) → write SGDT bytes → mprotect(RX) → execute SGDT → GDT base → kbase → write qa_flag

**Path B (Leak + Arithmetic):**
Any kernel ptr leak → shm_open+lseek → compute kbase → kernel write via IPMI H5 or sysctl

**Path C (Leak + Host):**
Any kernel ptr leak → UDP to host → host computes all addrs → two-stage ROP → kernel write

## THE FASTEST PATH (after IDA findings)

**4 fires to debug menu:**
```
Fire 1: MEGA V1 (deployed) → baseline data, getcontext, kern.msgbuf
Fire 2: Gadget forge probe → confirms mmap(RW) returns valid address
Fire 3: Full forge (payload #11) → SGDT → GDT base → host computes kbase
Fire 4: Deploy kernel.js with hardcoded kbase → IPMI H5 → kernel R/W → QA flag
```

**If SGDT crashes (UMIP enabled) — Fire 3 fallback:**
- "FORGE FULL" notification appears but NOT "GDT LEAKED!" → SGDT caused #UD
- Fallback A: forge RDTSC + timing oracle (5 more fires for binary search)
- Fallback B: use shm_open+lseek (confirmed likely works) + any kernel pointer leak

**If mmap(RW) fails — Fire 2 fallback:**
- mmap returns -1 → sandbox blocks mmap entirely
- Try shm_open(SHM_ANON) + ftruncate + mmap(shm_fd) instead
- Or: find Wasm compiled code pages in WebKit memory (idea #133)

**After kbase is known:**
1. Modify kernel.js: set `var KBASE = 0xFFFFFFFFXXXXXXXX;` from host's computed value
2. Deploy modified kernel.js
3. Fire → kernel.js runs: IPMI H5 race → kernel R/W → write QA flag → debug menu

## KEY CONSTRAINTS
- VPS is DEAD. Local LAN only.
- Never reboot the PS5. OOM → close/reopen Guide.
- Each fire: ~30% success rate. Budget 3 fires per payload test.
- Total fires needed: ~18 (6 payloads × 3 attempts). Time: ~1 hour.
