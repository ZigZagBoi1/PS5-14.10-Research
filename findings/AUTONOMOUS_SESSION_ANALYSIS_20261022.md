# Autonomous Session Analysis — 2026-10-22

## Session Overview

**Duration:** ~6 hours (started ~00:00, ended ~06:00 UTC, 2026-10-22)
**Lines of transcript:** 12,092
**Probes written/run:** ~30+ probes (124a through 148a)
**Crashes:** Several PS5 game crashes requiring recovery
**Connection refused:** Multiple, requiring game relaunch

---

## BREAKTHROUGHS (GOLD)

### 1. SROP Arbitrary Syscall Execution (probe 128d)

**The single biggest breakthrough of the session.**

`getcontext(421)` + `sigreturn(417)` achieves arbitrary syscall execution:

- `getcontext(421)` captures a valid ucontext (including FPU state, segment registers, etc.)
- Modify `mc_rax` to desired syscall number
- Modify `mc_rdi/rsi/rdx/r10/r8/r9` for arguments
- Point `mc_rip` at `captured_rip - 2` (the `syscall` instruction 0x0F 0x05 that sits 2 bytes before getcontext's return address)
- Call `sigreturn(417)` with the modified context
- Kernel restores all registers and resumes at the `syscall` instruction → executes the chosen syscall with chosen arguments

**Proof:** RAX=0x1337 → rv=0x1337 (nosys returns its own number). getpid via SROP returned pid=386 == actual pid from make_syscall.

**Why this matters:** This bypasses the Lua loader's C-level syscall dispatch entirely. The kernel executes the syscall directly from the restored register state. Any syscall number + any 6 arguments.

### 2. PS5 ucontext Layout Discovery (probe 128a)

Previous probes assumed `mcontext` starts at `ucontext + 0x10`. The getcontext dump revealed the actual PS5 layout:

| Field | Offset from ucontext base |
|-------|--------------------------|
| mc_rdi | +0x48 |
| mc_rsi | +0x50 |
| mc_rdx | +0x58 |
| mc_rcx | +0x60 |
| mc_r8 | +0x68 |
| mc_r9 | +0x70 |
| mc_rax | +0x78 |
| mc_rbx | +0x80 |
| mc_rbp | +0x88 |
| mc_r10 | +0x90 |
| mc_r11 | +0x98 |
| mc_r12 | +0xA0 |
| mc_r13 | +0xA8 |
| mc_r14 | +0xB0 |
| mc_r15 | +0xB8 |
| mc_rip | +0xE0 |
| mc_cs | +0xE8 |
| mc_rflags | +0xF0 |
| mc_rsp | +0xF8 |
| mc_ss | +0x100 |

**Key insight:** mcontext is at offset **+0x40** from the ucontext base, not +0x10. This 48-byte gap contains `uc_sigmask` and padding fields.

### 3. Syscall Instruction Location

The `syscall` (0x0F 0x05) instruction is located at `captured_rip - 2`. When getcontext returns, RIP points to the instruction *after* the syscall. Subtracting 2 gives the syscall instruction itself, which is in libkernel's `.text` section (execute-only from userland, but the kernel can jump there via sigreturn).

### 4. Loader Bypass — open/read/pipe Now Work (probes 130d, 131c)

The Lua loader's C dispatch blocked `open(5)`, `read(3)`, `write(4)`, `pipe(42)`, and others. Via SROP, these all work at the kernel level:

**open(5) via SROP:**
- `/dev/null` → fd returned
- `/dev/zero` → fd returned
- `/dev/random` → fd returned
- `/dev/dmem0` → fd returned
- `/dev/notification0` → fd returned
- `/dev/hid` → fd returned
- `/app0/eboot.bin` → fd returned

**read(3) via SROP:**
- 16 random bytes successfully read from `/dev/random`
- `/dev` directory listing obtained (32-byte dirent entries)
- `/dev/dipsw` discovered in directory listing

**pipe(42) via SROP:**
- Returns two valid fds (previously returned 0,0 via make_syscall)

### 5. W^X is Kernel-Enforced (probe 132b)

Tested via SROP (bypassing loader entirely):
- `mprotect(RWX)` → fails
- `mmap(RWX)` → gives RW only
- `mprotect(EXEC on RW page)` → fails

**Conclusion:** W^X enforcement is in the kernel's `vm_map_protect()` / `mmap` path, not in the loader's syscall dispatch. There is no simple bypass.

### 6. dipsw Device Discovery (probe 132b)

`/dev/dipsw` (DIP switch device) is openable and responds to ioctl:
- ioctl codes `0x40048806` and `0x40048807` return 0 with value=0
- These are READ operations (checking DIP switch state)
- No WRITE ioctl found (tested `0x80048806`, `0x80048807` → -1)

DIP switches on PS5 likely control debug/development features. Value=0 means all switches are off (retail mode). If a write could be found, this could enable debug features.

### 7. Threading via getcontext Clone (probes 133b, 134a)

`thr_create(430)` works when the ucontext is cloned from a valid `getcontext()` capture:

- Clone the entire getcontext buffer (including FPU state, segment registers)
- Set `mc_rip` = desired entry point
- Set `mc_rsp` = new stack
- Set `mc_rdi` = argument
- CS=0x43, SS=0x3B (already correct from getcontext)
- `thr_create(430)` → rv=0, TID returned

**Key insight:** Building a context from scratch (133a) failed with rv=-1 because the FPU/XSAVE state was zeroed. The kernel validates these fields. Cloning from getcontext provides valid FPU state.

Thread execution verified: `thr_exit` runs cleanly, multiple threads can run simultaneously.

### 8. kqueue and shm_open Work via SROP (probe 135b)

- `kqueue(362)` → returns valid fd (kqueue was blocked by loader)
- `shm_open(482)` → returns valid fd, ftruncate works, mmap works
- `sysctl` kern.version → "r230171/releases/14.10 Sep 28 2026 02:18:33"

### 9. Shared Memory Exploitation Primitives (probe 147a)

shm_open + mmap gives controllable shared memory objects:
- 8 shm objects created with fds 23-30
- Adjacent mappings: 6 of 7 pairs are adjacent (0-1-2-3 contiguous, 4-5-6-7 contiguous)
- Data persists through munmap/remap
- shm_unlink + reopen gives fresh zeroed data (no stale data leak)
- VM ops counter (sys 624) tracks: delta ~5 per mmap

Two independent heap spraying primitives now available: GPU mmap adjacency + shm mmap adjacency.

---

## DEAD ENDS

### 1. CVE-2026-49418 msync MS_INVALIDATE (probe 124a / 58a)
- `msync(65)` with `MS_INVALIDATE` on GPU mmap returns **-1**
- The device-pager UAF path is blocked on 14.10
- MS_SYNC and MS_ASYNC return 0 (success) but MS_INVALIDATE is specifically rejected
- **DEAD**

### 2. kldstat/kldnext/kldsym Are Kernel-Lethal (probe 130a)
- Even via SROP (bypassing loader), these syscalls kill the process
- The kill is at the kernel level, not the loader level
- There is no argument shape that survives

### 3. W^X Bypass (probe 132b)
- Every tested path fails: mprotect(EXEC), mmap(RWX), mmap then mprotect
- Kernel-enforced, no bypass available through syscall manipulation

### 4. dipsw Write (probe 132b)
- All tested write ioctl codes return -1
- Read works but write doesn't → retail firmware rejects write operations

### 5. UMTX PI Mutex Race (probes 146g-146g4)
- Baseline PI mutex lock/unlock/wake all work correctly
- Orphaned kernel waiter primitive works
- Racing m_owner with zero → survived (5 iterations)
- Racing m_owner with fake TIDs → survived (10 iterations)
- The UMTX PI mutex code path is clean on 14.10 — no corruption achievable through tested patterns
- **DEAD for race-based corruption** (but orphaned waiter primitive still useful)

### 6. KASLR Still Undefeated
- Every tested info-leak path is sanitized
- No kernel pointers found in any output
- auxv scan finds no kernel pointers (probe in transcript)
- The KASLR wall remains the primary blocker for kernel exploitation

---

## LARGE-PAGE SHM LEAD — PREREQUISITE NOT ESTABLISHED

### CVE-2026-58094: POSIX shm Largepage TOCTOU Race (probe 148a)

**Found via web search during session.** The vulnerability:
- `FIOSSHMLPGCNF` ioctl sets page size for largepage shm objects
- The handler checks for existing config **without holding the lock**
- TOCTOU: two threads racing the ioctl can create duplicate state → corruption
- Fixed in FreeBSD 14.4-p9 (August 2026)
- PS5 14.10 kernel built Sep 28 2026 → **might not have the fix**

**Evidence correction:** probe 148a did run (`results/phase22_cve_hunt/148a_posixshm_largepage_20261022_054441.txt`). Its `FIOSSHMLPGCNF` calls returned `-1`, but the calls used an ordinary object created by syscall 482. FreeBSD's `shm_create_largepage()` first creates a largepage object through `shm_open2(..., SHM_LARGEPAGE, ...)`, then configures it with this ioctl. The 148a results therefore do not test the vulnerable handler on a valid largepage object. A separate 58d attempt to pass a supposed largepage flag to syscall 482 returned `-1`; that flag's applicability to the PS5 ABI is unverified.

Upstream FreeBSD uses syscall 571 for `shm_open2`, but this repository's PS5 syscall map labels 571 `budget_set` and records a kill on zero arguments. Do not call 571 as `shm_open2` by number without an independently verified PS5 contract. The required largepage-object creation path is missing, so CVE-2026-58094 is not currently an actionable race test. Sources: [FreeBSD advisory](https://lists.freebsd.org/archives/freebsd-security/2026-August/000563.html), [FreeBSD libc implementation](https://cgit.freebsd.org/src/commit/lib/libc/sys?id=d7847a8d351436a4654bd2c746bc9c04401160ee).

### Gezine Debug Menu on 14.10

Web search revealed that researcher "Gezine" privately demonstrated a debug menu running on PS5 14.10. This confirms the firmware IS exploitable — someone has kernel access on this version. Method unknown.

---

## SESSION ARTIFACTS

### Probes Written (approximate, from transcript)
| Probe | Description | Status |
|-------|-------------|--------|
| 124a | msync MS_INVALIDATE gate test | DEAD (rv=-1) |
| 80a | thr_create CS=0x43 threading | GOLD (4 sections pass) |
| 128a | getcontext ucontext dump | GOLD (layout discovered) |
| 128b | SROP initial test | Partial (wrong offsets) |
| 128c | SROP with corrected offsets | Partial |
| 128d | SROP RAX control | GOLD (arbitrary syscall) |
| 129a | SROP getpid verify | GOLD |
| 129b | native.fcall_with_rax test | Confirmed working |
| 130a | SROP kldstat test | DEAD (kernel-lethal) |
| 130d | SROP open/read/umtx | GOLD (loader bypass) |
| 131c | SROP minimal read | GOLD (read works, /dev listed) |
| 132b | SROP W^X + dipsw | Mixed (W^X dead, dipsw read works) |
| 133a | thr_create from-scratch context | Failed (bad FPU) |
| 133b | thr_create cloned context | GOLD (threads work) |
| 134a | Thread execution verify | GOLD (thr_exit confirmed) |
| 135b | SROP kqueue/shm/sysctl | GOLD (all work) |
| 135c | Broader sysctl + kevent | Partial results |
| 145b+ | UMTX PI experiments | Functional but clean |
| 146g-g4 | PI mutex race tests | DEAD (no corruption) |
| 147a | shm exploitation | Useful primitives, no vuln |
| 148a | CVE-2026-58094 largepage | RAN; ioctl `-1` on ordinary shm; valid largepage prerequisite unproven |

### Key Bug Fixes in Session
1. **124a comparison bug:** `failed()` didn't catch -1 because Lua 5.1 unsigned/signed mismatch
2. **80a format error:** `memory.read_byte` returns table, needs `to_num()` wrapper
3. **128a-128d offset correction:** mcontext at +0x40, not +0x10 — THE critical fix
4. **133a→133b FPU fix:** Must clone getcontext state, not build from scratch

---

## CURRENT CAPABILITY STACK (Post-Session)

| Layer | Primitive | How |
|-------|-----------|-----|
| **Syscall** | Arbitrary syscall execution | SROP: getcontext(421) + sigreturn(417) |
| **Syscall** | 6-argument control | RAX=syscall#, RDI/RSI/RDX/R10/R8/R9 via ucontext |
| **File I/O** | open/read/write/pipe | Via SROP (loader-blocked, kernel-allowed) |
| **Threading** | Multi-thread execution | thr_create(430) with cloned getcontext state |
| **IPC** | kqueue, shm_open | Via SROP |
| **Memory** | Heap R/W (256+ pages) | GPU mmap adjacency |
| **Memory** | Adjacent shm mappings | shm_open + mmap (controllable) |
| **Info** | Process VM map | sys 674 (317 regions) |
| **Info** | Module bases | dynlib_get_info(593) |
| **Info** | kern.version string | sysctl via SROP |
| **Side channel** | VM op counter | sys 624 (+5 per mmap, zero jitter) |
| **Network** | Raw packet injection | RAW socket + IP_HDRINCL |

### What's Still Missing
1. **KASLR defeat** — No kernel base address, no kernel pointers found anywhere
2. **Kernel R/W** — Cannot read or write kernel memory
3. **Hypervisor bypass** — Requires kernel R/W first
4. **W^X bypass** — Kernel-enforced, no known path

---

## RECOMMENDED NEXT STEPS

1. **Resolve the largepage prerequisite before racing CVE-2026-58094** — 148a already ran against ordinary shm. Establish a PS5-supported way to create a largepage object before interpreting `FIOSSHMLPGCNF` results.

2. **Explore shm ioctl space** — We now have shm fds. Test `FIOSSHMLPGCNF` and other shm-related ioctls to characterize what the kernel supports.

3. **KASLR side channels via shm** — Use the sys 624 VM counter as a timing/counting oracle during shm operations. Map/unmap patterns might reveal kernel allocation behavior.

4. **kqueue exploitation** — kqueue now works via SROP. Explore kevent with various filters for kernel pointer leaks or race conditions.

5. **File-based KASLR** — With open/read working, try reading `/proc/self/maps`, `/proc/curproc/map`, or other procfs entries that might leak kernel addresses.

6. **Thread-based races** — With reliable threading + arbitrary syscalls, build proper TOCTOU races against kernel paths that check-then-act.

---

*Analysis generated 2026-10-22 from autonomous session transcript (12,092 lines).*
*CONFIDENTIAL — staging repo only.*
