# PS5 Firmware 14.10 - Kernel Research

Open community kernel exploit research on PlayStation 5 firmware **14.10**. This project attacks the PS5 security stack from two directions: a **Lua 5.1 loader** (TCP 9026, via game save exploit) for direct kernel/syscall research, and a **WebKit browser engine** targeting CVEs absent from the PS5's Safari 17.0 fork. 4038 probe scripts (3539 Lua, 97 JS, 402 HTML), 4387 result captures, 430 technical documents, 280+ merged PRs, 180+ documented dead ends, 60 research phases.

> **Goal:** Userland code execution → kernel R/W → hypervisor bypass. Kernel read/write on 14.10 is **not demonstrated yet**. The Lua loader kernel attack surface is **exhausted** — zero kernel pointers across ~400 syscalls, ~32M ioctl calls, and every known info-leak technique. **WebKit FontFace UAF is the active exploit vector**: arbitrary WebProcess read primitive, KASLR defeat, WebProcess base address, ROP gadgets, and **RIP control confirmed on device** (instruction pointer redirect via forged vtable). ROP chain toward kernel R/W is in progress.

---

## Community

<a href="https://discord.gg/xdUZ7RpgC4">
<img src="https://img.shields.io/badge/JOIN-Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Join Discord" height="60"/>
</a>

Join the Discord to follow progress, offer testing help, or discuss findings. **We need testers with PS5 consoles on firmware 14.00-14.10** to run data-collection probes (read-only, does not modify your console). Instructions are in the `#testing` channel.

---

## Help Wanted: 14.10 Testers

We have **RIP control** (instruction pointer redirect) confirmed on PS5 14.10 via WebKit FontFace UAF. The full exploit chain needs firmware-specific module offsets that can only be gathered from consoles running 14.00-14.10.

**What testers do:** Change your DNS setting, open the User Guide browser, and run a data-collection probe. It reads memory addresses from the browser process and reports them. Takes 30-60 seconds. Your console is NOT modified in any way.

**What we collect:** WebProcess module layout (base addresses, vtable pointers, RVAs). This data calibrates the ROP chain offsets for your firmware version.

See `probes/phase13_webkit/data-gather/` for the probe tools, or join the Discord for step-by-step instructions.

---

## License

This work is licensed under [CC BY-NC 4.0](LICENSE). You are free to share and adapt it, but you **must give credit** (link to this repository and name the author) and you **may not use it commercially**. If you post findings from this research, credit [@ZiggyVall](https://x.com/ZiggyVall) and link back to this repo.

---

## Funding

<a href="https://www.paypal.me/SalwanStudios">
<img src="https://img.shields.io/badge/DONATE-PayPal-blue?style=for-the-badge&logo=paypal&logoColor=white" alt="Donate via PayPal" height="60"/>
</a>
<a href="https://ko-fi.com/ziggymar">
<img src="https://img.shields.io/badge/BUY%20A%20COFFEE-Ko--fi-ff5f5f?style=for-the-badge&logo=kofi&logoColor=white" alt="Support on Ko-fi" height="60"/>
</a>

> **When donating via PayPal, please send as Friends & Family** (not Goods & Services) to avoid payment holds and fees.

**Current goal: $150 for AI research credits.** These credits power the automated analysis, CVE triage, and probe generation that keep this project moving. Every dollar goes directly to research tooling.

### Thank You to Our Donors

These people believed in this research and put their money where their mouth is. It means the world <3

```
Ivan Milinski  ·  Felix Dietz  ·  Brian Alejandro Camacho  ·  Jonathan Moreau  ·  Frank Munsche  ·  Mohammed Kazi  ·  Ismael Jesus  ·  Cassidy Poynter  ·  Mohammad Islam  ·  Flix Rely  ·  Paul E Fox  ·  K Lam  ·  Sean Verkempinck  ·  Jacob Maurer  ·  Bastian Seelbinder  ·  Jose Lazaro Da Cruz Da Silva  ·  James Baldino  ·  Josue Acosta Rocha  ·  Arthur Bernrdo do Nascimento  ·  RamenWing  ·  Christian Knaub  ·  SARL Fabien Giordano  ·  Erez Naar  ·  Muhd Noor Aidil Safiee  ·  Vladislav Petrov  ·  Adrian Nowicki  ·  Erik Figueroa  ·  Sander Stolk
```

---

## Contributors

- **[ng643](https://github.com/ng643)** (Rithik Janarthanan) · [Ko-fi](https://ko-fi.com/ng643) - PRs #6-8, #11-18, #21-27, #37, #39, #40, #44, #55-57, #69-77, #95-203: Evidence corrections, sysctl MIB fixes, Tier 1/2/3 handler claim audits, CVE assessments, thr_create(430) full decode, kevent timeout matrix, syscall label table (153 entries), WebKit OOB audit, 14.10 WebKit fingerprint, crash corpus harvester, device inventory (34/76 nodes), UMTX high ops, netcontrol UAF closure, Sony object family sweep, thread budget measurement, JSC corpus, msync syscall correction, sysent tail resolution, fault-code kernel base oracle (`docs/FAULT_CODE_ORACLE_14_10.md`), progress rubric pinning gate
- **[AJV20](https://github.com/AJV20)** - PRs #47-54: PowerShell capture path fixes, CI bounded hardware-free verification, ledger JSON validation, p161 chunk regression coverage, ledger-to-artifact binding, AIO/kevent evidence reconciliation, colliding capture preservation, failed evidence pair cleanup
- **[4TheDoctor](https://github.com/4TheDoctor)** (The Doc) - PRs #19-20, #28: CVE-2026-49418 msync device-pager UAF assessment (top exploit candidate), CVE assessments (58093/49427/49428/49424/49422), thr_* family survey (13 undocumented syscalls), probes 58a/58d/59a/59b
- **[pastawithpesto](https://github.com/pastawithpesto)** - PRs #4-5: Complete kernel handler reverse engineering (145/145 syscalls fw 13.60), WebKit entry vector analysis
- **[cobrajet302gt](https://github.com/cobrajet302gt)** - PRs #30, #32-33, #36, #46: CS=0/iretq thr_create(430) panic hypothesis + probes, live 14.10 WebKit stage-1 test, WebKit canary battery (11 probes), browser entry infrastructure, unattended console control via Remote Play
- **[Unkown607](https://github.com/Unkown607)** - PRs #9, #31, #34-35, #58: 13.60 syscall name maps, compat-table capture identification, static thr_create(430) panic root-cause analysis (13.60 decompile), exploit surface analysis (CVE-2019-5607 + 3 CVEs + 5 race windows)
- **[Portablelle](https://github.com/Portablelle)** - PRs #41-43, #45: umtx 454 evidence correction (phase 1-2 probes called syscall 557 not 454), corrected probes, UMTX_OP_SHM/ROBUST_LISTS reachability probe, WebKit cross-link refresh, p161 blob fix
- **[kaydzer0305-png](https://github.com/kaydzer0305-png)** - PR #10: Offline evidence auditing framework
- **[wsjardijn](https://github.com/wsjardijn)** - Early research contributions
- **[ArjunD717](https://github.com/ArjunD717)** (Arjun Dhir) · [Ko-fi](https://ko-fi.com/arjund717) - PRs #185-189, #201-203: send_probe tooling parity (helper API restored, collision-safe capture publication, CRLF framing, loader-alive resume), Lua 5.1 syntax gate in CI plus the three probes it caught, probe-ID and count corrections across the living docs, AIO double-free retraction, progress-artifact re-pin with the CI check that keeps it honest, `kptr_hunt` output portability
- **Rajkamal ([jsrkamal2002](https://github.com/jsrkamal2002))** - PRs #197-198, #285, #296, #304 + others: sys 601 `mdbg_service` limits-of-evidence write-up, OBJECT-sourced kernel-pointer candidate audit closure, sysent tail contracts for 677-734 (13.60 static), p817 magic-gated base discovery, `parse_beacons` analyzer, boundary() polarity fix
- **[Mohabbadi11](https://github.com/Mohabbadi11)** - PR #199: V88 forge geometry reconciliation, `urllib` fallback in the crash-corpus harvester, the first automated test for the geometry derivation

---

## Attack Surface Overview

The PS5 security stack has multiple layers. This project researches all of them:

![PS5 Security Architecture](findings/images/architecture.svg)

### Entry Vector 1: Lua 5.1 Loader (Research Foothold / Syscall Lane)

The game **Hamidashi Creative** (Artemis/Lua engine) loads a modified save file that starts a TCP listener on port 9026. We send Lua probe scripts over the network. This gives us:

- Direct memory read/write via `memory.*` API
- Syscall invocation via `make_syscall(N)` (bypasses Lua-side filter; kernel restrictions still apply)
- GPU mmap for large heap R/W (256+ pages, no guard pages)
- CClosure function pointer redirect for calling existing Lua C functions
- `native.fcall_with_rax` for arbitrary userland function calls
- Thread creation via `thr_create(430)` with full register control and `thr_new(455)` with arg delivery
- Child thread ROP syscalls (5-arg) via native gadget chains
- Per-connection ASLR (fresh process per TCP connection)

### Entry Vector 2: WebKit / JSC (Browser Engine) — PRIMARY

The PS5's built-in browser runs **WebKit 605.1.15 / Safari 17.0** (confirmed p573, JIT disabled, LLInt only). This is the **only remaining path to kernel access**. This project maintains:

- **FontFaceSet UAF heap leak** (CVE-2026-43715 variant): 192B ArrayBuffer reclaims freed CSSFontFace, engine writes two live heap pointers (+0x58/+0x68) readable by script. Cross-firmware confirmed on 14.00 and 14.10 (probes p563-html/p564-html; measured values in findings/FONTFACE_RECLAIM_LEAK_14_10.md; issue #155)
- **Canvas same-type alias** (CVE-2026-43720): bidirectional R/W via same-type reclaim confirmed on 14.10 (p553)
- **Cross-page bridge** via localStorage confirmed on 14.10
- **JSC crash corpus** of post-Safari 17.0 regression tests (510 cases harvested by `tools/webkit_crash_corpus.py`)
- **462 browser probes** (phase13_webkit, 390 HTML + 72 JS + 4 Lua): FontFace UAF, Canvas forge, engine fingerprint, capability map, crash oracle
- **WebKit canary battery** (11 probes testing Relapse scope-leak, popup isolation, etc.)
- Cross-reference with [pastawithpesto/PS5-14.10-Jailbreak-Research](https://github.com/pastawithpesto/PS5-14.10-Jailbreak-Research) for MetadataTable overflow (CVE-2026-64784) and Canvas UAF chain

**Upstream analysis (2026-10-31):** All three FontFace UAF fixes (WebKit bugs 312202, 313577, 322233) committed in 2026 — 3 years AFTER the 17.0 branch point. The vulnerable pattern (std::reference_wrapper + post-notify m_status assignment) is still present in 605.1.15.

**Upstream convergence (2026-11-01):** RIP control achieved on 14.00 (V59) via fontLoaded vtable dispatch. V88 self-referential forge designed (single 192B lane). 100% reclaim recipe works on 14.10. `WeakPtrImpl` is build-scoped: the 14.10 checking/security-assertions build uses `{+0x00: m_refCount, +0x04: m_ownerThread, +0x08: m_areThreadChecks, +0x10: m_ptr, +0x18: m_thread}` (`findings/V88_FORGE_GEOMETRY_RECONCILIATION.md` §C4; `findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md` §1), while the measured 14.00 Release/NDEBUG build places `m_ptr` at `+0x08` (`findings/FONTFACE_WEAKHASHSET_LAYOUT_1400.md`). Do not transfer fake-impl geometry across builds. fontStateChanged slot is era-dual: vtable+0x28 upstream-header (source-derived) / vtable+0x18 PS5-14.00-fork (device bisect on this board). Remaining absolute-VA blocker: text base / landing mechanism — Lane_VA closed same-cycle by the corrected V102 run (#168 comment 6557880955). 10 physics laws established across 4 ARMs of the exploit chain.

Key constraints: No WebAssembly, no SharedArrayBuffer, no WebGL. IsoHeap OFF, Gigacage DISABLED on x86_64 (plaintext backing-store pointers), JSC Config unfrozen. Popup isolation dead (all methods kill WebProcess). No JIT (ENABLE_JIT OFF, ENABLE_FTL_JIT OFF).

See [findings/WEBKIT_FINDINGS.md](findings/WEBKIT_FINDINGS.md), [findings/WEBKIT_CORPUS.md](findings/WEBKIT_CORPUS.md), [findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md](findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md), and [findings/GALBERIK_USERLAND_CROSSCHECK_2026-11-29.md](findings/GALBERIK_USERLAND_CROSSCHECK_2026-11-29.md).

---

<!-- RESEARCH_PROGRESS:START -->
## Research progress

[![14.10 evidence-weighted milestone estimate: 75/100](findings/images/research_progress.svg)](findings/PROGRESS_AUDIT.md)

**75/100 (~75%) on a subjective, evidence-weighted milestone rubric.** This is not a measured percentage of unknown exploit work, time remaining, or probability of success. **Kernel read/write on 14.10 is not demonstrated.** Hypervisor bypass is excluded from this score.

| Milestone | Points earned / weight |
|---|---:|
| 14.10 research environment | 10/10 |
| Probe tooling and captured evidence | 10/10 |
| Target characterization | 15/15 |
| Kernel attack surface mapping | 10/10 |
| WebKit / JSC attack vector | 10/10 |
| Exploit infrastructure | 5/5 |
| Userland code execution / ROP toward syscall past CFI | 9/12 |
| Validated 14.10 kernel vulnerability | 6/10 |
| Demonstrated 14.10 kernel read/write | 0/10 |
| Repeatable complete kernel exploit | 0/8 |

Audited 2026-11-22. [Evidence and counting rules](docs/PROGRESS_AUDIT.md) · [Machine-readable rubric](docs/progress.json) · [Website](https://marwanmohamed.ca/researchps5#research-progress)

**Correction:** Probe 45c retracts earlier `fn_addr`/ROP execution and W^X-bypass claims. Those are not credited by this meter; historical diagrams and older findings are not current proof. 13.60 artifacts do not establish 14.10 exploitability.
<!-- RESEARCH_PROGRESS:END -->

---

## Confirmed Working Primitives

These are the tools we can use right now on 14.10:

| Primitive | How | Probe |
|-----------|-----|-------|
| **Thread ROP execution** | `thr_create(430)` with CS=0x43/SS=0x3B, full GP register control. Multi-gadget chains (pop rdi, pop rax, mov [rdi],eax;ret) confirmed. Thread wrote 0xDEADBEEF to controlled address. | 80a-80k, 156c/156d |
| **Arbitrary userland function calls** | `native.fcall_with_rax`: getpid=0x22a, socket=0x16, close=0x0 all correct | 129b |
| **C11 threading** | `Thrd_create` spawns 5+ concurrent threads with join. `Atomic_fetch_add_8` as entry verified. Budget: 8 children max. | 126g/126h, PR #71 |
| **Heap R/W (256+ pages)** | GPU mmap adjacency, no guard pages | 41c |
| **CClosure function redirect** | Selected existing Lua C targets (rawequal/rawget/type) produced target-like outputs with restore checks. Arbitrary target/ABI and ROP support remain unverified. | 56c/56f |
| **Raw syscall invocation** | `make_syscall(N)` for tested numbers. Bypasses Lua-side filter only; kernel restrictions apply. | multiple |
| **Userland ASLR bypass** | `dynlib_get_info(593)` returns base addresses for 39 userland modules. Kernel ASLR is separate. | 41o |
| **Full process VM map** | sys 674 returns 317 named regions with protections. All userland VA. | 55e/55f |
| **Network packet injection** | RAW socket + IP_HDRINCL, TCP connect-back with ARP responder | 34-39 |
| **sys 624 VM operation counter** | +5 per mmap, zero jitter, monotonic. Side channel for counting kernel VM ops. | 52b |
| **Device inventory** | 34 of 76 `/dev` nodes open from game process. ioctl(54) reaches all 34 drivers. | 259a-268a |
| **UMTX functional** | UMTX_OP_WAIT blocks on value match, NWAKE_PRIVATE returns 0, MUTEX_LOCK writes owner TID | 56i2, 152k |
| **POSIX shm (shm_open/ftruncate/mmap)** | shm_open(482) works: SHM_ANON, named objects, O_CREAT\|O_RDWR, ftruncate, mmap(MAP_SHARED). shm_open2(571) is nosys. | 391a-391d |
| **Child thread ROP syscalls (5-arg)** | thr_new child with controlled stack executes arbitrary 5-arg syscalls via ROP. Full gadget catalog: pop_rax(+0x992), pop_rdi(+0xC9DFE), pop_rsi(+0xD77D), pop_rdx(+0x3B02D7), pop_rcx(+0xE64), pop_r8(+0x991). Fake TCB fix for errno. | 271g/272a/384b/396f |
| **EVFILT_TIMER + socketpair** | kqueue(362) + kevent(363) with EVFILT_TIMER(-7) at 1ms resolution. AF_UNIX socketpair (SOCK_DGRAM) works. | 271i |
| **AllocateDirectMemory (GOT wrapper)** | `libkernel+0x17EF0` works from sandbox via GOT — rv=0, phys `0x110010000`+. GetDirectMemorySize returns `0x150000000` (5GB GPU pool). | DEM9N101 |
| **dmem0 mmap R/W (main thread)** | `open("/dev/dmem0")` + `mmap(477)` with MAP_SHARED\|MAP_FIXED maps allocated physical pages at controlled VA. Full R/W confirmed. GPU pool only (0x100000000-0x150000000). | 545h |
| **WebKit FontFace UAF heap leak** | FontFaceSet::load() UAF → 192B ArrayBuffer reclaim → two live heap pointers (+0x58/+0x68) readable by script. Cross-firmware confirmed. | p563-html/p564-html |
| **WebKit Canvas same-type alias** | Canvas getContext() reentrancy UAF with bidirectional R/W via same-type reclaim. 12 Canvas2D APIs confirmed. | p553 |
| **WebKit cross-page bridge** | localStorage bridge for cross-page data transfer confirmed on 14.10 | p564 |

---

## Hard Walls (What's Blocking Us)

| Wall | Detail |
|------|--------|
| **No kernel pointers found** | 17+ syscall-side KASLR techniques tested across every accessible Lua interface; zero kernel pointers. The fault-code oracle below recovers the image base per boot without one (presence, not content), so the base is no longer the blocker. WebKit heap is the last search surface. |
| **W^X enforced** | `mmap(RWX)` gives RW only. `mprotect(EXEC)` always fails. No bypass found. |
| **Execute-only memory (XOM)** | System lib .text is XO (reading crashes past pcall). Eboot .text is RX (readable). |
| **kldstat/kldnext are absent slots** | sys 307/308/337 terminate the caller under the default `SIGSYS` disposition; with `SIG_IGN` installed every one returns -1 and the process survives (`findings/SYSCALL_ABSENT_VS_LETHAL.md`). Host-only syscalls, not hostile handlers. |
| **AF_ROUTE sanitized** | Kernel zeroes all pointers in route messages. Relapse KASLR technique is dead on 14.10. |
| **RDMSR blocked** | sys 626 and sys 567 return -1 for all MSR indices. |
| **SMAP enforced** | No timing differentiation between mapped/unmapped kernel VA. |
| **fork/rfork blocked** | `thr_create(430)` and `thr_new(455)` both work. `fork`, `rfork` stay blocked. |
| **Sysent ends at 676** | 677 through 707 terminate the caller the way an absent slot does (thirty-one consecutive). 677 and 678 also take the game down with them. |
| **Device ioctls reject everything** | Sony uses NID-hash command codes, not FreeBSD `_IOC` encoding. 13.60 NIDs don't work on 14.10. |
| **Physical memory limited to GPU pool** | dmem0 mmap only reaches phys 0x100000000-0x150000000 (GPU direct memory). Kernel lives in system RAM (phys < 0x100000000), unreachable via any device fd we can open. Dense 16GB scan (547a-547g): 100% rejection above 5.25GB. dmem1/dmem2 expose the same pool. gc/dce/zero reject all offsets. AllocateDirectMemory only allocates within GPU pool. |
| **Sony syscalls exhausted** | All accessible Sony syscalls tested for kernel pointer leaks (548a). 596=no-op, 604=always -1, 559=boolean, 615/613=gated. Zero kernel pointers from any accessible Sony syscall. |
| **UMTX_OP_SHM stubbed** | All sub-ops return 0 but do nothing. CVE-2024-43102 is not exploitable on 14.10. |
| **netcontrol UAF dead** | Reference leak, not free. Public ExploitNetControlImpl precondition does not hold. |

### Kernel base per boot: the fault-code oracle (working)

The loader's `SIGSEGV` handler receives the faulting thread's context, and `ctx+0x130`
inside it carries the x86 page-fault error word. `(value >> 8) & 0xF` is then `5` for a
mapped supervisor page and `4` for an unmapped one, which is a real answer and not an echo
of the signal: an unmapped kernel address and an unmapped user address both read `4`.
A child thread can fault on a kernel-half candidate and die alone while the process
survives, so the whole kernel range is sweepable in one connection.

Sweep then bisect gives the image base and extent per boot. Two boots measured
`0xFFFFFFFF91800000`, 98 MB, 2 MB aligned, and `0xFFFFFFFFD8000000` - a slide of
`0x46800000`, different on every boot, fixed within one.

It is presence, not content. Every kernel address still faults and leaves the sentinel
intact, so it is not a read primitive, and the kernel data map is not in our page table,
so it cannot locate objects or the sysent table. This also explains the earlier failure
logged below as "signal handler fault recovery oracle": the handler output only becomes
reachable once the chain is rebuilt, which `992a`/`993b` establish.

Write-up: [findings/FAULT_CODE_ORACLE_14_10.md](findings/FAULT_CODE_ORACLE_14_10.md). Probes
`995a`-`1006a` under `probes/phase17_new_vectors/`.

### Tested KASLR Candidates, Syscall Side (All Failed)

These are attempts that ask a syscall for a kernel address. The oracle above makes no
syscall at all, so none of these results are contradicted by it.

| Technique | Result | Probe |
|-----------|--------|-------|
| AF_ROUTE kernel pointer leak (Relapse) | Sanitized | 53b |
| mincore/msync/madvise oracle | All -1 for kernel VA | 56k |
| Timing side-channel via CClosure redirect | SMAP blocks | 56j |
| Signal handler fault recovery oracle | Handler bypasses pcall | 56k2/56k3 |
| RDMSR (sys 626, 567) | Returns -1 | 54k |
| kldstat/kldnext (sys 307, 308) | Absent slot: -1 with `SIG_IGN`, SIGSYS otherwise | 56k4/56k5 |
| mod* syscalls (sys 300-302) | Returns -1 | 56k5 |
| kldsym (sys 337) | Absent slot: -1 with `SIG_IGN`, SIGSYS otherwise | 171a |
| sysctl kernel pointer scan | All sentinels | multiple |
| sys 674 VM map (317 regions) | All userland VA | 55e/55f |
| sys 649 module members | Userland addresses only | 54k |
| kinfo_proc full dump | Only sentinels | multiple |
| net.route.iflistl scan | sockaddr/MAC, no pointers | 54f |
| sys 593 deep struct scan | NID hashes, not pointers | 54f |
| sys 639/638 memory region | Returns -1 | 54f |
| kern.proc.filedesc/vmmap | Blocked (ret=-1) | multiple |
| sys 588 (13.60 exploit path) | No-op on 14.10 | 54d |
| dmem0 16GB physical memory scan | GPU pool only (0-5.25GB), 100% reject above | 547a-547g |
| dmem1/dmem2/gc/dce/zero phys access | Same pool or reject | 547f |
| Sony sys 596/604/559/615/613 | All dead (no-op, -1, boolean, gated) | 548a |
| /dev/gc ioctl surface (32M calls) | Zero kernel pointers, 25 inert commands | 259a-268a |

---

## Current Priority Vectors

These are the active leads, ranked by potential:

### 1. ★ WebKit FontFaceSet UAF → V88 Self-Referential Forge → RIP Control (PRIMARY)

**RIP control achieved on 14.00** (V59, upstream issue #168) via fontLoaded vtable dispatch through the WeakPtrImpl chain: `m_clients(+0x58) → HashTable → bucket[0] → WeakPtrImpl → m_ptr(+0x08 on the measured 14.00 Release/NDEBUG build; +0x10 on the 14.10 checking build) → Client → vtable → gadget`. V88 self-referential forge layout fully designed — a single 192B lane with no external Lane_VA needed. See `findings/FONTFACE_WEAKHASHSET_LAYOUT_1400.md` and `findings/V88_FORGE_GEOMETRY_RECONCILIATION.md` for the build-scoped layouts.

**Confirmed on 14.10:**
- FontFaceSet::load() UAF heap leak (p563-html/p564-html): 192B ArrayBuffer reclaim, +0x58/+0x68 readable
- 100% reclaim recipe (abxanax): dummy FontFace pre-churn, fresh family names, first-page cold boot
- iterateClients confirmed as crash path (p576 T2: forced iteration crashes WebProcess)
- Gigacage OFF, IsoHeap OFF on x86_64 — backing-store pointers are plaintext

**10 physics laws established** (issues #155/#168):
1. Churn-instability law — landing rate is churn-unstable across reload regimes; warm reloads + fresh family names + dummy pre-churn land attempt-1 (23:00-23:12Z #168 record, reproduced by a second bench). Power-cycle is NOT a requirement — the old framing contradicted the 100%-reclaim record directly above.
2. Stale Table Law — leaked +0x58 is valid same-cycle, stale BETWEEN rounds; real-address death means re-leak, geometry never indicted (6557621561, unchallenged through thread end)
3. Wrapper existence-gate — +0x68=0 survives (57%), garbage kills (0/12)
4. Second UAF dead — zero reclaims for second trigger in same process
5. OP-END-SYNCHRONOUS — reclaim window is synchronous at op-end
6. No JIT — ENABLE_JIT OFF, heap not RWX, must use text gadgets
7. Natural refcount law — prefill +0x00=2 (natural), invented values kill
8. First-allocation discipline — capture wave must be literal first allocation in .then()
9. The walk — m_clients → HashTable → Cell → m_ptr → Client → vtable (no TypeID gate)
10. fontStateChanged slot — era-dual: vtable+0x28 upstream-header (source-derived); vtable+0x18 PS5-14.00-fork (device bisect) — neither stamp alone is a measurement (era-duality law, #168 comment 6558077843)

**Only absolute-VA blocker: text base / landing mechanism** — the forge itself is lane-relative (survives lane slide, needs no buffer VA — 6555568694 spec; the insured B+0x18 cell is defensive, not load-bearing). Pre-churn V102 consumed the leaked table VA same-cycle (6557880955; the 12:28:32Z retraction qualified the RIP label, not the landing). ARM-A refused immediate-class landing twice (17:47:37Z, reproduced 17:57:49Z — 6561712602), so exotic slot values await the ARM 5 artifact.

See [findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md](findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md).

### 2. Canvas getContext() Reentrancy UAF (CVE-2026-43720) — Community WebKit Chain

[pastawithpesto/PS5-14.10-Jailbreak-Research](https://github.com/pastawithpesto/PS5-14.10-Jailbreak-Research) has a WebKit chain at stages 5/8 confirmed: UAF trigger, same-type reclaim, alias R/W through 12 Canvas2D APIs, crash oracle, and APNG-based ASLR defeat. **Remaining:** arbitrary R/W (lineDash vector forge) and code exec (vtable hijack + ROP). **Current blocker:** live vtable offset on 14.10 is unknown (13.00 offset ruled out, [issue #47](https://github.com/pastawithpesto/PS5-14.10-Jailbreak-Research/issues/47)). Key PS5 properties: IsoHeap OFF, Gigacage DISABLED, JSC Config unfrozen.

### 3. JSC crash corpus

Post-Safari-17.0 regression tests targeting WebKit bugs the PS5 browser engine predates. Even one crash is a lead. Corpus generated by `webkit_crash_corpus.py` (PR #75). The wrapped cases have been run on-console: 507 of 510 completed, and the one engine assertion reached is debug-only (`findings/WEBKIT_CORPUS.md`). A separate 232-page layout replay finished with zero memory-safety deaths (`findings/WEBKIT_FINDINGS.md`, Finding 11).

### Closed Vectors (previously ranked)

- **AIO double-free** — DEAD (2026-10-25): double-STATUS not double-free, D exclusive lock serializes entry_dispose (probe 70e, 1500+ races, zero corruption)
- **fd-close/sendmsg race** — 20 iterations clean (534e), no progression
- **UMTX PI orphaned waiter** — real kernel state touched (146e/146f) but DoS only, no controlled corruption
- **Lua loader kernel surface** — EXHAUSTED: zero kernel pointers across ~400 syscalls, ~32M ioctl calls

---

## CVE Assessments

This project has assessed 14 FreeBSD CVEs against the 14.10 attack surface:

| CVE | Title | Status | Document |
|-----|-------|--------|----------|
| CVE-2026-49418 | msync device-pager UAF | **Closed** - MS_INVALIDATE returns EINVAL on all game-process mappings | [Assessment](findings/CVE-2026-49418-PS5-14.10.md) |
| CVE-2024-43102 | UMTX SHM race | **Dead** - SHM stubbed | [Evidence](findings/UMTX_454_EVIDENCE.md) |
| CVE-2026-49412 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-49412-PS5-14.10.md) |
| CVE-2026-49419 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-49419-PS5-14.10.md) |
| CVE-2026-49422 | RACK TCP | Assessed | [Assessment](findings/CVE-2026-49422-PS5-14.10.md) |
| CVE-2026-49424 | Linuxulator | Assessed | [Assessment](findings/CVE-2026-49424-PS5-14.10.md) |
| CVE-2026-49427 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-49427-PS5-14.10.md) |
| CVE-2026-58083 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-58083-PS5-14.10.md) |
| CVE-2026-58090 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-58090-PS5-14.10.md) |
| CVE-2026-58093 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-58093-PS5-14.10.md) |
| CVE-2026-45258 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-45258-PS5-14.10.md) |
| CVE-2026-45256 | thr_kill2 permission check | **Dead** - `p_cansignal` result honored on 14.10 | [Assessment](findings/CVE-2026-45256-PS5-14.10.md) |
| CVE-2026-7270 | Kernel vulnerability | Assessed | [Assessment](findings/CVE-2026-7270-ASSESSMENT.md) |
| CVE-2019-5607 | SCM_RIGHTS | Binary verified | [Chain](findings/CVE-2019-5607-EXPLOIT-CHAIN.md) |

---

## Exploit Chain Overview

```mermaid
graph LR
    A["Hamidashi Creative<br/>(Artemis Engine)"] -->|modified save file| B["Lua 5.1 Loader<br/>TCP 9026"]
    B -->|memory.* / syscall.*| C["Confirmed userland primitives<br/>Thread ROP, CClosure redirect,<br/>Heap R/W, arbitrary calls"]
    C -->|"fault-code oracle: base per boot"| D["KASLR defeat<br/>image base and slide known<br/>(presence, not a read)"]
    D -->|"needs a leak, not the base"| E["Kernel R/W<br/>not demonstrated"]
    E -->|requires kernel R/W| F["Hypervisor bypass<br/>not demonstrated"]

    style A fill:#2d5016,stroke:#4a8c2a,color:#fff
    style B fill:#2d5016,stroke:#4a8c2a,color:#fff
    style C fill:#2d5016,stroke:#4a8c2a,color:#fff
    style D fill:#8b0000,stroke:#cd5c5c,color:#fff
    style E fill:#8b0000,stroke:#cd5c5c,color:#fff
    style F fill:#8b0000,stroke:#cd5c5c,color:#fff
```

---

## Environment

| Property | Value |
|----------|-------|
| Firmware | 14.10 |
| Kernel | FreeBSD r230171 (Sep 28 2026) |
| Entry points | Lua 5.1 loader on TCP 9026 + WebKit browser engine |
| Page size | 16 KB (0x4000) |
| CPU | Zen 2, 8C/16T (16 logical cores) |
| Securelevel | 1024 (PS5-specific) |
| Measured sysent | 676 entries (677+ terminate the caller as absent slots) |
| Open /dev nodes | 34 of 76 (gc, dce, ajm, dmem0-2, rng, gic, camera, usb, hid, bt, notification*, HMD sets) |

---

## Repository Structure

```
probes/                              # 4038 probe scripts (3539 Lua + 97 JS + 402 HTML) across 60 phases
  phase1_identity_layout/            # 01-08: system ID, syscalls, memory layout
  phase2_kernel_objects/             # 09-21: UMTX, nwake, dmem, AIO, kqueue
  phase3_signals_codexec/            # 22-26: signals, sigaltstack, W^X, XOM
  phase4_ipc_network/               # 27-31: threading, fd passing, socket opts
  phase5_buffer_io/                  # 32-33: buffer stress, MSG_DONTWAIT
  phase6_raw_packets/               # 34-39: RAW sockets, fragments, IP options
  phase7_heap_exploitation/          # 40-41: GPU mmap, heap R/W, ROP, ASLR bypass
  phase8_live_network/              # 40tcp, 42: TCP fuzz, ktimer, live testing
  phase9_kaslr_defeat/              # 42b-42j: KASLR attempts, ROP architecture
  phase10_untested_theories/         # 43a+: theory-driven probes
  phase11_network_attacks/           # 48a-50d: SCTP, IPv6, TCP inject, exotic protocols
  phase12_kernel_analysis/           # 51a+: kernel dump sysent analysis
  phase12_kernel_dump/              # Kernel dump analysis tools
  phase13_52batch/                  # 52a-52b: Sony syscall survey 627-676 + 624 oracle
  phase13_53batch/                  # 53a-53d: evidence-audit retests
  phase13_webkit/                   # 361 probes (304 HTML + 57 JS): FontFace UAF, Canvas forge, engine fingerprint, crash corpus, p722-p802 info-leak residue campaign (unrun)
  phase14_cclosure_redirect/         # CClosure +0x20 redirect experiments
  phase14_final_push/               # 54a-56l: deep syscall survey, CClosure, KASLR exhaustive
  phase15_native_sysent/            # 57a+: native sysent survey, msync CVE probe
  phase16_thr_create_crash/          # thr_create(430) crash analysis and CS=0x43 fix
  phase17_new_vectors/              # 1805 probes: massive vector exploration
  phase17_seg_hypothesis/           # Segment register hypothesis testing
  phase17_threading/                # Threading primitive development
  phase18_race_conditions/          # Race condition setup
  phase18_race_ingredients/         # Race primitive building blocks
  phase19_umtx_454/                 # 25 probes: UMTX on syscall 454 (corrected from 557)
  phase22_threaded_races/           # 113 probes: PI-mutex races, gadget catalog, child syscalls
  phase23_cve_2026/                 # 2026 CVE triage
  phase23_cve_reachability/         # CVE reachability tests on 14.10
  phase23_newvuln/                  # New vulnerability candidates
  phase24_thread_rop/               # Thread-based ROP chains
  phase27_phys_memory/               # Physical memory mapping (dmem0, device pager, GPU pool)
  phase29_aio_race/                  # AIO TOCTOU race escalation (DoS only)
  phase30_mapdirect_loader/          # MapDirectMemory main-thread (544a-545h: mmap+dmem0 breakthrough)
  phase31_sony_leak/                 # Sony syscall kernel pointer leak hunt
  phase32_aio_race/                  # AIO race escalation (closed: double-STATUS not double-free)
  phase33_umtx_exploit/              # UMTX exploit research
  ...                                # 60 phases total — see probes/ directory

details/                             # 4366 raw output captures (same phase structure)

tools/                               # 65+ scripts and utilities
  send_probe.py                      # Primary probe sender (Python, TCP with 8B LE prefix)
  send_probe.ps1                     # PowerShell probe sender (no Python required)
  run_probe_batch.py                 # Bounded sequential probe execution
  kaslr_bruteforce.py               # Multi-connection KASLR brute-force driver
  syscall_isolation_sweep.py         # One-connection-per-syscall measurement
  webkit_crash_corpus.py            # JSC regression test harvester (post-Safari 17.0 crash tests)
  verify_offline.py                  # CI: hardware-free evidence verification
  analyze_result.py                  # Result file parser and kernel pointer scanner
  deep_result_scanner.py            # Cross-result pattern finder
  bounds_fuzz.py                    # Sony handler buffer size fuzzer
  restart_pressure.py               # Resource accumulation measurement across kills
  console_control/                  # Unattended PS5 control via Remote Play
  browser_battery/                  # WebKit canary test battery
  browser_runner/                   # On-device crash case runner
  ghidra/                           # Ghidra analysis scripts for 13.60 kernel
  v1360-dumper/                     # 13.60 kernel dump tools (C payload + receiver)

findings/                                # 413 technical documents
  ATTACK_SURFACE.md                  # Complete syscall status map (676 entries)
  FINDINGS.md                        # Detailed technical findings
  PROBE_INDEX.md                     # Every probe with status and key result
  STRATEGY.md                        # Exploit strategy and dead ends
  UNTESTED_THEORIES.md              # Ranked exploit theories
  RESEARCH_PAPER.md                 # Full technical research paper
  RESEARCH_EVIDENCE.md              # Evidence ledger guide
  THREADING_ALIVE_14_10.md          # thr_create(430) full decode
  SYSENT_PRESENCE_14_10.md          # Measured sysent boundaries (676 entries)
  WEBKIT_FINDINGS.md                # WebKit engine findings and capability map
  WEBKIT_CORPUS.md                  # JSC crash corpus documentation
  WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md  # FontFace UAF exploit chain analysis
  FONTFACE_MEMBER_MAP_14_10.md      # FontFace member map and forge targets
  AIO_GATE_14_10.md                 # AIO double-free closure (double-STATUS not double-free)
  FONTFACE_STATUS_WRITEBACK_14_10.md # FontFace status writeback measurements
  NETCONTROL_14_10.md               # netcontrol UAF analysis (dead on 14.10)
  UMTX_454_EVIDENCE.md             # UMTX syscall correction (557 was wrong)
  CVE-*.md                          # 14 CVE assessments
  ALL_RESULTS.md                    # Every result concatenated (for large-context AI)
  ALL_PROBES.md                     # Every probe concatenated (for large-context AI)
  USERLAND_ENTRY.md                 # Full setup guide and game details
```

---

## Quick Start

```bash
# Send a probe (Python)
PYTHONIOENCODING=utf-8 python tools/send_probe.py --save probes/phase14_final_push/56c_redirect_nonvm.lua

# Send a probe (PowerShell, no Python required)
.\tools\send_probe.ps1 probes\phase14_final_push\56c_redirect_nonvm.lua -Save

# Run multiple probes sequentially
python tools/run_probe_batch.py probes/phase17_new_vectors/271g_child_thread_rop_kqueue_race.lua

# KASLR brute force driver (multi-connection)
python tools/kaslr_bruteforce.py --ps5-ip YOUR_PS5_IP --step 0x200000

# Syscall isolation sweep (one connection per number)
python tools/syscall_isolation_sweep.py --range 661-670

# Harvest WebKit crash corpus from public regression tests
python tools/webkit_crash_corpus.py --output probes/phase13_webkit/

# Hardware-free CI verification (no console needed)
python3 tools/verify_offline.py
```

See [tools/README.md](tools/README.md) for full tool documentation.

---

## Userland Entry

The exploit chain uses **Hamidashi Creative** (a Japanese visual novel on the Artemis/Lua engine) as the entry point. A modified save file embeds the Lua loader, which starts a TCP listener on port 9026.

```mermaid
graph TD
    A["PS5: Play game, create save"] -->|USB| B["Find PSN Account ID<br/>(hex, from save folder)"]
    B -->|USB| C["Jailbroken PS4: Apollo activates<br/>profile with MATCHING Account ID"]
    C --> D["Decrypt save under<br/>matched profile"]
    D -->|USB| E["PC: Embed Lua loader"]
    E -->|USB| F["Jailbroken PS4: Re-encrypt save"]
    F -->|USB| G["PS5: Import save, launch game"]
    G --> H["Black screen + notification:<br/>'lua loader is loaded'<br/>Listening on TCP 9026"]
    H -->|"LAN: send_probe.py"| I["PC sends Lua probes<br/>over TCP"]

    style B fill:#8b0000,stroke:#cd5c5c,color:#fff
    style C fill:#8b0000,stroke:#cd5c5c,color:#fff
    style H fill:#2d5016,stroke:#4a8c2a,color:#fff
    style I fill:#2d5016,stroke:#4a8c2a,color:#fff
```

> Red = critical step (Account ID must match or PS5 rejects the save)

- **Game:** Hamidashi Creative - free demo on Japanese PSN
- **Loader:** Based on [shahrilnet/remote_lua_loader](https://github.com/shahrilnet/remote_lua_loader)
- **Kernel offsets:** From [@hammer-83](https://github.com/hammer-83)'s [ps5-jar-loader](https://github.com/hammer-83/ps5-jar-loader) (fw 1.00-10.01 only). 14.10 symbol offsets are still unknown, but the image base no longer is: the [fault-code oracle](docs/FAULT_CODE_ORACLE_14_10.md) measures it per boot.
- **Entry method:** Save file exploit via PS4 backwards compatibility

See [findings/USERLAND_ENTRY.md](findings/USERLAND_ENTRY.md) for the full setup guide.

---

## Use AI to Help

All research data is in this repo so anyone can feed it to their AI model of choice.

**For maximum-context models (1M+ tokens):**
- Feed `findings/ALL_RESULTS.md` + `findings/ALL_PROBES.md` for the entire research corpus
- Ask the model to find novel KASLR defeat paths that haven't been tried
- Ask it to cross-reference 13.60 kernel dumps against 14.10 behavior

**For smaller context models:**
1. Start with `README.md` for the full picture
2. Feed `findings/STRATEGY.md` for what's been tried and what's next
3. Feed `findings/FINDINGS.md` for all technical findings
4. Point it at specific probe results in `details/` for raw data analysis

**What we need help with most:**
- **WebKit FontFace UAF exploitation** — heap leak works, need to turn it into arbitrary R/W. Read-only stale pointer strategy is the current direction (issue #155)
- **WebKit heap pointer → kernel pointer** — once the read window is open, scan WebProcess heap for kernel pointers (JIT metadata, VM objects, mach port addresses)
- **A kernel read** — the base is no longer the blocker: the fault-code oracle recovers the image base and slide per boot. What is missing is a way to read memory, and 17+ syscall-side leak techniques are dead, so the WebKit heap is the last search surface
- **13.60 to 14.10 kernel diff analysis** — the companion repo has 13.60 kernel dumps. What changed?
- **WebKit/JSC crash analysis** — the corpus has been replayed; triaging anything that dies for a reason other than the one debug-only assertion is open work
- **14.10 kernel image acquisition** — a dump would reveal exact kernel structures and optimal targets

---

## Related Research

### V13.60 Kernel Research
The companion [PS5 V13.60 Research](https://github.com/ZigZagBoi1/PS5-V13.60-Research) repository maintains the firmware 13.60 Relapse and Byepervisor-Reborn research. Relapse's 13.60 support does not imply support on 14.10 (AF_ROUTE KASLR is confirmed dead here).

### WebKit Research (pastawithpesto)
[pastawithpesto/PS5-14.10-Jailbreak-Research](https://github.com/pastawithpesto/PS5-14.10-Jailbreak-Research) covers the browser side of the same 14.10 chain:
- Their Stages 1-5/8: WebKit UAF trigger, same-type reclaim, alias R/W through 12 Canvas2D APIs, crash oracle, APNG-based ASLR defeat
- This repo: userland/kernel side (Lua loader, syscall surface, kernel exploitation) + FontFace UAF heap leak chain
- MetadataTable overflow (CVE-2026-64784) confirmed on two 14.10 consoles
- FontFaceSet UAF heap pointer leak confirmed on 14.10 (probes p563-html/p564-html), cross-firmware on 14.00 (issue #155)
- Their Stage 3/4 kernel candidates validated against our [ATTACK_SURFACE.md](findings/ATTACK_SURFACE.md)

---

## Key Constraints

- **W^X enforced** - `mmap(RWX)` gives RW only; `mprotect(EXEC)` always fails
- **Execute-only memory (XOM)** - system lib .text is XO (reading crashes); eboot is RX
- **Limited threading** - `fork`, `rfork` blocked; `thr_create(430)` and `thr_new(455)` both work
- **Per-connection ASLR** - fresh process per TCP connection, all addresses must be re-derived
- **SMAP enforced** - no timing differentiation between mapped/unmapped kernel VA
- **No kernel pointers found** - extensive scanning across every accessible interface
- **/dev/dmem0** - GPU aperture only, cannot access CPU/kernel physical memory
- **Port binding restricted** - bind() returns -1 for ports >= 40000, use 1024-32767

---

---

## Documentation Index

| Document | Contents |
|----------|----------|
| [AGENT_PROMPT.md](AGENT_PROMPT.md) | AI agent guide: probe template, helpers, dead ends, current priorities |
| [CHANGELOG.md](CHANGELOG.md) | Phase-by-phase progress timeline |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute to this project |
| [findings/ATTACK_SURFACE.md](findings/ATTACK_SURFACE.md) | Complete syscall status map (676 entries) |
| [findings/FINDINGS.md](findings/FINDINGS.md) | Detailed technical findings |
| [findings/PROBE_INDEX.md](findings/PROBE_INDEX.md) | Every probe with status and key result |
| [findings/STRATEGY.md](findings/STRATEGY.md) | Exploit strategy, tiers, and dead ends |
| [findings/UNTESTED_THEORIES.md](findings/UNTESTED_THEORIES.md) | Ranked exploit theories |
| [findings/RESEARCH_PAPER.md](findings/RESEARCH_PAPER.md) | Full technical research paper |
| [findings/RESEARCH_EVIDENCE.md](findings/RESEARCH_EVIDENCE.md) | Evidence ledger guide |
| [findings/THREADING_ALIVE_14_10.md](findings/THREADING_ALIVE_14_10.md) | thr_create(430) full decode and mcontext layout |
| [findings/WEBKIT_FINDINGS.md](findings/WEBKIT_FINDINGS.md) | WebKit engine findings and capability map |
| [findings/WEBKIT_CORPUS.md](findings/WEBKIT_CORPUS.md) | JSC crash corpus documentation |
| [findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md](findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md) | FontFace UAF exploit chain analysis |
| [findings/AIO_GATE_14_10.md](findings/AIO_GATE_14_10.md) | AIO double-free closure documentation |
| [findings/USERLAND_ENTRY.md](findings/USERLAND_ENTRY.md) | Userland exploit setup guide |
| [findings/ALL_RESULTS.md](findings/ALL_RESULTS.md) | Every result in one file (for AI ingestion) |
| [findings/ALL_PROBES.md](findings/ALL_PROBES.md) | Every probe in one file (for AI ingestion) |

---

## Why This Is Open Source

By publishing every probe, every finding, and every commit publicly, this project is permanently disqualified from Sony's PlayStation Bug Bounty Program. That's a deliberate choice.

This research is for the community. When a kernel primitive is found, it won't be sold, it won't be held back, and it won't be gatekept. It'll be published here, for free, for anyone to use.

Everything here has been funded out of pocket. Donations help offset that cost, but they're never mandatory. This is a research project, not a product. It takes as long as it takes.

**Contributors welcome.** Whether you have the hardware or just want to analyze FreeBSD kernel code, there's work to do. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Community

Contributors coordinate in Discord: **[discord.gg/aznssydKrx](https://discord.gg/aznssydKrx)**.

The channel exists for the parts that need a person faster than a pull request: asking who is on a 14.10 console before a probe is sent, checking whether a capture has already been mined before writing a new probe, and reviewing a claim that contradicts a saved result. Console time is the bottleneck — one process per machine, and a death costs a relaunch — so most of the traffic is scheduling and cross-checking.

Chat is not the record. A finding still arrives here as a probe, a capture, a ledger row and a graded claim; see [findings/RESEARCH_EVIDENCE.md](findings/RESEARCH_EVIDENCE.md).

---

## Credits

- Userland loader: [@shahrilnet](https://github.com/shahrilnet) via [remote_lua_loader](https://github.com/shahrilnet/remote_lua_loader)
- Kernel offsets (fw 1.00-10.01): [@hammer-83](https://github.com/hammer-83) via [ps5-jar-loader](https://github.com/hammer-83/ps5-jar-loader)
- PS4 jailbreak: [GoldHEN](https://github.com/GoldHEN/GoldHEN) by [@SiSTRo](https://github.com/SiSTRo) and the GoldHEN team
- Save file management: [Apollo Save Tool](https://github.com/bucanero/apollo-ps4) by [@bucanero](https://github.com/bucanero)
- Relapse exploit research (fw 7.00-13.60): AF_ROUTE KASLR defeat technique and AIO race condition methodology
- Artemis engine Lua research: the PS5 homebrew scene

## License

This research is for educational and authorized security research purposes only.
