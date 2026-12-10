# Probe Index — PS5 14.10
| 271a | `ioctl_catalog_matrix` | PREPARED — NOT RUN | **13.60-derived ioctl codes.** Tries 57 capstone-verified command codes (groups A/B/D/f/H/O/P/S/t/U from `findings/IOCTL_CATALOG_13_60.md`) on 10 openable /dev nodes; records every return != -1. Companion to PR #74. |
| 272a | `sys532_survey` | PREPARED — NOT RUN | **Syscall 532 (13.60: real, narg 5).** Tries accepted types {1-7,31,0x18-0x1E,0x20,0x2f} with id 0 + id sweep; three zeroed 0x100 buffers; records writes. Closes PR #72's 530-532/537 gap together with `findings/SYSCALL_532_13_60_ANALYSIS.md` (528-531/537 = nosys on 13.60). |
| 273a | `umtx_waiter_vs_remap` | PREPARED — NOT RUN | **Waiter-vs-vm race.** Child thread blocks in 454/op5 on a locked umtx word; main replaces the page via mmap MAP_FIXED and unlocks; munmap control. Panics = kernel bug. Op map from `findings/UMTX_OPS_13_60.md`. |
| 274a | `cs_ss_discrimination` | PREPARED — NOT RUN | **set_mcontext copy map discrimination.** A: CS=0x00 + SS=0x3B + valid RIP/RSP (copy map predicts LIVE); B: CS=0x43 + SS=0x00 (predicts panic; run last). Decides the corrected PR #30/#31 narrative (`findings/THR_CREATE_SETMCONTEXT_COPYMAP_13_60.md`). |
| 275a | `sysent_tail_realargs` | PREPARED — NOT RUN | **677+ real-args discrimination.** 13.60 CSV resolves 53 real handlers in 677-734; probe calls fault-proof members (705/713/733/687/690) with real args. Return = table extends; kill on 705 = strongest table-end signal. |
| 275b | `virtual_query_by_pid` | PREPARED — NOT RUN | **Syscall 728 real args** (13.60 shape: pid, addr, flags-0x20000-mandatory, outbuf, count; sandbox+cred gates). Per-pid VM query attempt with self pid, pid=0, and flag variants. |
| 276a | `aio_lifecycle` | PREPARED — NOT RUN | **Relapse surface recheck.** 13.60-decoded shapes: 669 submit_cmd (cmd&0xFFF in {1,2}, size>=0x81, type in {1,2,3}), 663 wait (ids,count,states,mode,timeout), 670 init. Tests whether submission is accepted on 14.10 (`findings/AIO_FAMILY_13_60_DECODE.md`). |
| 277a | `mmap2_realargs` | PREPARED — NOT RUN | **Syscall 725 real args.** 13.60: 6-arg mmap variant with extended flags + special bit 0x200000 and proc+0xc81 gate. Tests W^X policy (prot RX/RWX/X) through the never-measured second mapping entry point. |
| 278a | `cclosure_control_return` | PREPARED — NOT RUN | **56d ladder step.** Redirect rawequal +0x20 to plain `ret` (garbage result count -> stale Lua stack slots readback), `xor eax,eax;ret` (completes 54p), `pop rdi;ret` last (likely kill). 56c's parser + restore discipline. |

Probe inventory with status and key result. Entries marked PREPARED lack a recorded run here; statuses are curated interpretations, not automatic verdicts. The offline auditor matches each ID separately against exact names or explicit terminal-`*` prefixes; ambiguous group rows require individual mappings. See [the ledger guide](RESEARCH_EVIDENCE.md).

The [2026-10-19 live test session](LIVE_TEST_SESSION_2026-10-19.md) contains 51 additional attempted runs, including probes still marked PREPARED in this older index. Use that session log and its per-run captures for current status until this inventory is reconciled.

| # | Name | Status | Key Finding |
|---|------|--------|-------------|
| 01 | `identity` | OK | fw=14.10, pid=355, Lua 5.1 confirmed |
| 02 | `syscall_sweep` | OK | Mapped ~40 working syscalls out of 600+ |
| 03 | `vmmap_layout` | OK | Process memory layout, heap/stack/code ranges |
| 04 | `kernel_surface` | OK | Syscall availability matrix for kernel objects |
| 05 | `file_recon` | OK | Filesystem access: most paths blocked |
| 06 | `bug_hunt` | OK | Initial targeted bug search |
| 07 | `ipv6_leak` | OK | IPv6 socket options, extension header attempts |
| 08 | `read_offsets` | OK | Memory read primitives, offset mapping |
| 09 | `ipv6_stress` | OK | IPv6 stack stress testing |
| 10 | `umtx_stress` | OK | "umtx" operations — actually called syscall 557 (namedobj_create), not `_umtx_op(454)`; see [UMTX_454_EVIDENCE](UMTX_454_EVIDENCE.md) |
| 11 | `umtx_race` | PARTIAL | Race condition attempts (no threading = no races); also called 557, not 454 |
| 12 | `nwake_robust` | OK | nwake/robust behavior mapping — via syscall 557, not 454 |
| 13 | `nwake_oracle` | OK | nwake as kernel state oracle — via syscall 557, not 454 |
| 14 | `device_ioctl` | OK | Device ioctl — all blocked by sandbox |
| 15 | `dmem_deep` | OK | Direct memory device deep dive |
| 16 | `dmem_mmap` | CRASH | dmem mmap attempts — crashed |
| 17 | `dmem_kptr` | OK | Searched for kernel pointers in dmem |
| 18 | `dmem_phys` | OK | Physical memory mapping attempts |
| 19 | `aio_stress` | CRASH | Historical probe summary says AIO stress caused loader crashes; consult raw logs before generalizing to every AIO entry |
| 19b | `aio_safe` | OK | Historical summary says tested AIO calls were blocked; exact tested calls/arguments are not captured in this table |
| 19c–g | `aio_*` | VARIOUS | Progressive AIO checks; scope is limited to calls/arguments in their raw records |
| 20 | `kqueue_stress` | OK | Read filters and timer filters registered; events observed; close/delete churn completed |
| 21 | `kqueue_deep` | OK | Signal/user filters registered; 2,000 knotes registered/deleted; no copy-on-fork test |
| 22 | `signal_stress` | OK | Signal handler installation works, SIG_IGN/SIG_DFL ok |
| 23 | `sigalt_exploit` | KILLED | sigaltstack + signal delivery → EFAULT, process killed |
| 24 | `sigalt_kwrite` | KILLED | Kernel write via sigaltstack — copyout() validates dest |
| 25 | `sigalt_safe` | OK | Safe sigaltstack — confirmed completely dead |
| 25b | `sigalt_ign` | OK | SIG_IGN behavior with altstack |
| 25c | `sigprocmask` | OK | **sigprocmask is a no-op** — returns 0, does nothing |
| 26 | `gadget_scan` | CRASH | Code page read → SIGBUS (XOM) |
| 26b | `ret_gadget` | CRASH | RET gadget search — XOM blocks all reads |
| 26c | `wxor_gadget` | OK | Confirmed W^X: mprotect(EXEC) always fails |
| 26d | `find_ret` | CRASH | Another code read attempt — XOM |
| 26e | `code_read` | OK | **Execute-only memory confirmed** — cannot read code pages |
| 26f | `kstack_crash` | CRASH | Kernel stack probe via crash handler |
| 27 | `thread_and_fd` | OK | **Threading fully blocked** — fork/rfork/thr_new all -1. dup/dup2 blocked. fstat blocked. |
| 28 | `ipv6_scmrights` | OK | SCM_RIGHTS works, IPv6 ext headers blocked on send |
| 29 | `rthdr_mmap` | INCOMPLETE | Last readable output: UAF test page address in PART 2, followed by a binary tail. No later call result or termination cause is established. |
| 30 | `mmap_fcntl_deep` | INCOMPLETE | Saved output ends at `mlock: rv=0`; no msync/minherit result or termination cause is recorded. |
| 30b | `fcntl_scm` | OK | **writev works** (IOV_MAX=1024), **SCM_RIGHTS validated** (5/5 correct), F_SETFL returns -1 but changes flags, pipe2 blocked |
| 30c | `fcntl_bypass` | OK | **F_SETFL is cosmetic only** — flags appear set but kernel ignores them. F_SETOWN truly blocked. poll() works. kqueue fd allocation also confirmed; see probe 20 for kevent results. |
| 31 | `sockopt_fuzz` | OK | TCP_INFO 236 bytes (no pointers), TCP_CONGESTION="newreno", IP_TTL accepts 256/-1, SO_SNDBUF/RCVBUF accept 1 |
| 31b | `tcpinfo_dump` | OK | Full TCP_INFO hex dump — all protocol metadata, **no kernel pointer leaks**. 23 SOL_SOCKET options accessible. IP_HDRINCL=8 is INP_HDRINCL flag. |
| 31c | `ps5opts_fuzz` | OK | **PS5 custom socket options** (0x2000–0x100000) are boolean flag bits in so_options. Not exploitable. |
| 32 | `bufstress` | HANG | SNDBUF=1 write blocked (F_SETFL nonblock is fake) |
| 32b | `bufstress` | HANG | Same issue — F_SETFL doesn't actually work |
| 32c | `safe_stress` | OK | SETFIB/USER_COOKIE/TS_CLOCK readable but sets blocked. **poll() works perfectly.** SO_TIMESTAMP accepted but no cmsg on UNIX. |
| 32d | `minimal` | RESET | Loader bad state after crashes |
| 32e | `ping` | OK | Minimal ping — loader alive |
| 33a | `sndbuf_step1` | OK | SNDBUF=1 + single write(1) = success (rv=1) |
| 33b | `sndbuf_step2` | HANG | Second write on full SNDBUF=1 buffer blocks (nonblock fake) |
| 33c | `nonblock_test` | HANG | O_NONBLOCK confirmed fake — read blocks on empty socket |
| 33d | `sock_nonblock` | CRASH | SOCK_NONBLOCK (0x20000000) crashes socketpair |
| 33e | `dontwait` | CRASH | **sendto(133)/recvfrom(29) crash syscall.resolve()** |
| 33f | `dontwait_safe` | OK | **MSG_DONTWAIT (0x80) is the real nonblocking mechanism.** recv(empty)=EAGAIN, send works, SNDBUF=1 partial writes correct, 100x rapid cycling clean. |
| 34 | `raw_hdrincl` | OK | **RAW socket + IP_HDRINCL WORKS.** Crafted UDP packet reached listener through kernel ip_input(). TCP SYN dropped (bad checksum). bind/connect on raw socket work. |
| 35 | `frag_fuzz` | FAIL | All 10 fragment tests: no data arrived. Root cause: **listener bind failed** (not fragment-related). |
| 35b | `frag_isolate` | FAIL | Confirmed: bind() returning -1 is the root cause. Even unfragmented UDP fails when bind fails. Need to investigate port restrictions. |
| 36 | `bind_port_sweep` | OK | **Port policy mapped: <1024 and ≥40000 blocked; 1024–32767 bind fine.** Solves the 35/35b bind mystery. |
| 37 | `ip_options` | OK | RR/TS/NOP pass; malformed lens rejected at ip_output (never reach parser); **LSRR/SSRR/TS-overflow sent but dropped on input** — option processing confirmed, need real-network delivery for input-side fuzz. |
| 38 | `untested_syscalls` | INCOMPLETE | **ktimer_create/settime WORK** (timers are live kernel objects!), memfd stub, getrandom/ppoll/cap_rights blocked. Output ends at the isolated minherit section header, before any minherit result. Termination and its cause are unresolved. |
| 39 | `frag_reass` | OK | **ip_reass fully correct on all 7 cases** (baseline, OOO, overlap, tiny-first, dup-final, 9-frag, proto-47). No crash. Deeper fuzz (timeouts, queue limits) still open. |
| 40 | `tcp_connectback` | OK | **TCP connect-back fuzz works.** Fake-IP ARP responder (`run_session40.py`) defeats host-OS RST interference. Full handshake + 26 malformed segments delivered (SACK/URG/seq-overlap/all-flags/RST+data); console stable. |
| 41c | `safe_adjacent` | OK | GPU mmap adjacency confirmed: 256+ adjacent pages accessible without guard pages |
| 41d | `heap_dump` | OK | Heap dump through GPU boundary, analyzed layout |
| 41e | `write_test` | OK | Heap write verified: read/write/restore clean |
| 41f–l | `heap_objects`/`uaf_spray` | OK | Explored heap spraying and object allocation |
| 41m | `vtable_probe` | CRASH | 0x1A3A4EE0 is **unmapped** (SIGSEGV). Crash record format decoded: magic 0x13371337, leaks module code base + heap regs = **ASLR oracle**. |
| 41n–41q | `header_chase*` | OK | Full heap scans (entire mapped heap + anchor-relative windows): **zero 0x1A3A4EE0 objects in fresh sessions** — 41k-era hits were spray artifacts. Dead end documented. |
| 41o | `heap_infoleak` | OK | `dynlib_get_info` ASLR bypass: leaks all 39 loaded module bases |
| 41r–t | `eboot_gadgets` | OK | Full ROP gadget catalog extracted from RX eboot segment |
| 41u–v | `got_dump`/`syscall_ret` | OK | Syscall return mechanisms mapped |
| 41w | `kernel_rw` | OK | Mapped eboot gadgets, confirmed sysctl works via make_syscall |
| 41z | chain_hijack | OK | Chain, fn_addr, and argument slots are writable heap data; probe 45c later recorded tested syscall results persisting after specific metadata mutations, so an execution role is not established. |
| 42a | `ktimer_deep` | OK | Clocks 0+4 usable; **validation correct** (nsec>1e9/-1/2^63 rejected); gettime/delete blocked while settime works (odd split); cap=27 timers. |
| 42b | `memfd_msync` | INCOMPLETE | memfd_create returned fd=1; output ends after the msync section prints `region @ 0x31139cee0`. No msync result or termination record; cause unresolved. |
| 42c | `kaslr_deep` | OK | Dense kinfo_proc and fstat dumps confirm sentinels (0xFFFFFFFF_*); /dev/dmem0 and /dev/hid open at fd=24 |
| 42d | `dmem_kaslr` | OK | /dev/dmem0 ioctls/allocations fail; proc.filedesc and kstack blocked |
| 42e | `sysctl_enum` | OK | MIB tree walking: non-leaf node queries blocked by sandbox |
| 42f | `ps5_syscall_scan` | OK | Probed 576–619: mtypeprotect(585) ret=1, getCpuUsage(617) ret=0; memory queries fail |
| 42f2 | `fast_phys_scan` | OK | Scanned 90 physical offsets: only phys 0 is non-zero |
| 42g | `fnaddr_dump` | OK | Dumped fn_addr target code across multiple module bases |
| 42g2 | `high_phys_decode` | INCOMPLETE | Saved output ends at the STEP 1 kenv header (88 B); no call result or kill record is present. |
| 42g3 | `high_phys_only` | OK | 4GB+ physical address scan: all zeros (no CPU DRAM accessible via dmem0) |
| 42g4 | `minimal_high` | OK | Physical scan of 4GB, 4.5GB, and PS5 hardware ranges: confirms dmem0 is GPU-only |
| 42h | `code_dump` | OK | Code dump of fn_addr target |
| 42h2 | `rop_exploit2` | OK | Identified and mapped 13 argument slots in active ROP chain; sysctl proc.all/file blocked |
| 42i | `vmquery` | OK | virtualQuery/jitCreateShared blocked; mincore works (vec=0x1F); dumped 39 module text ranges |
| 42j | `thread_ptrace` | OK | thr_self works (TID=101819); procctl blocked; libkernel data scanned (no kptrs) |
| 43a | `kldstat_kaslr` | INCOMPLETE | Header-only 145 B log; no syscall result, error, or kill record. Retest 53c prepared. |
| 43b | `kldsym_resolve` | INCOMPLETE | Header-only 116 B log; no syscall result, error, or kill record. Retest 53c prepared. |
| 43c | `sysarch_gsbase` | OK | GET_GSBASE=0 (no kernel ptr). GET_FSBASE=userland TCB. GET_XFPUSTATE=ret 0. |
| 43d | `kinfo_proc_full` | OK | Full 1096B dump: only `0xFFFFFFFF_00000000` at +0x60 (sentinel). Process="boot.bin". FILEDESC blocked. VMMAP ret=-1. |
| 43e | `blocked_syscall_bypass` | PARTIAL | **fstat works** via make_syscall (no kptrs). ioctl=-1 even raw. dup/dup2=-1. **thr_new crashed** (still blocked). |
| 43f | `sysctl_write` | OK | One securelevel-labeled write returned -1. coredump/debug/maxproc reads returned -1; their conditional writes were not reached. somaxconn read returned 0/value 1024; no write test. MIB identities remain probe annotations. |
| 43g | `sony_syscall_sweep` | KILLED | **Syscall 557 returns 16901** (live Sony syscall!). Syscall 620 ret=0. Process killed mid-sweep. |
| 43h | `mtypeprotect_wxbypass` | OK | mtypeprotect returns 1 for ALL prot values (RWX, RX, X). Page still RW after call. mprotect(RX) still -1. **Execution not tested.** |
| 43i | fn_redirect | HISTORICAL CLAIM NOT ESTABLISHED | The run recorded writable fn_addr/slot0; source restores slot0 before getpid, so modified-slot persistence across that call was not tested. Probe 45c recorded tested syscall results persisting after selected mutations. No arbitrary function-call primitive is established, and the dispatch path remains unknown. |
| 43j | `msgbuf_full_read` | OK | kern.msgbuf returns only 8 bytes (stub/filtered). boottime=0x6AD29A84. features=null UUID. No kptrs. |
| 43k | `cpuusage_deep` | KILLED | CpuUsage returns 0 with empty buffers (0-15 CPUs). mtypeprotect(585) consistently ret=1. Crashed during exec test. Syscall 620 alive. |
| 43l | `mincore_kaslr` | OK | mincore works on userland only. **All kernel VA probes return -1.** No KASLR oracle. 32GB (0x800000000) is mapped. |
| 43m | `sockopt_overflow` | OK | setsockopt accepts up to 4KB buffers but getsockopt returns correct 4B. Kernel clamps copy length. **Not an overflow.** |
| 43n | `hid_ioctl` | OK | /dev/hid opens (fd=23). All ioctls return Sony error 0x80740004. FIONREAD=0. /dev/null,zero,urandom open. /dev/bpf,crypto,pf blocked. |
| 43o | `afroute_kaslr` | INCONCLUSIVE | Socket opens, but the RTM_GET write returns -1; the read returned 108 bytes with zero detected pointers and unresolved attribution. No leak was validly tested and patch status is unknown. Retest 53b prepared. |
| 43p | `aio_bypass` | INCOMPLETE | Saved output stops immediately before the first standard AIO call, aio_error(317). Its result and the planned Sony syscall scan (including 663) are unknown. |
| 44a | `mtypeprotect_exec` | EXECUTION NOT ESTABLISHED | NOP success banner required only pcall survival; requested 0x41414141 instead returned PID 121. Neither execute permission nor W^X bypass is established. See 45c controls. |
| 44b | `sony557_deep` | OK | Syscall 557 returns 0x4205 only with buffer arg. Process type/sandbox query. No data in buffer. |
| 44c | `sockopt_heap_corrupt` | OK | No heap corruption. Kernel clamps copy to option size. 40 sprayed sockets unaffected. Not exploitable. |
| 44d | `kaslr_creative` | OK | NET_RT_IFLISTL returns 6.5KB (no kptrs). kern.usrstack=0x7EF5A8000. Signal handler=0x511FD8F4. All other paths blocked. |
| 45a | `native_exec_kaslr` | SIDE EFFECT NOT ESTABLISHED | actual_len=2048 equals its initialization 0x800; result slot retained its sentinel. No native sysctl side effect is demonstrated. |
| 45b | shellcode_write_diag | NO EXECUTION EVIDENCE | Tested return values stayed equal to the process ID and proposed shellcode writes did not land. These observations do not establish execution; probe 45c later showed tested calls persisting after metadata mutations. |
| 45c | `execution_reality_check` | EARLIER MODEL CONTRADICTED FOR TESTED CALLS | Completed 192713 run records sysctl/getpid results after selected fn_addr changes and chain corruption. Earlier 192602 stops in section B and must remain separate. Full dispatch implementation is unknown; earlier fn_addr execution/W^X claims are unsupported. |
| 46a | `sony_syscall_deep` | PARTIAL | Run 1 hit Lua 5.1's unsupported `%b` format option. Run 2 reached Section F and truncated during the 550–625 sweep; the ending call is unknown. Per-call markers and a sweep completion count are now added for a rerun. |
| 46b | loader_dispatch | PARTIAL | The log reports syscall objects sharing a metatable and a C-function __call at 0x311023aa0; it truncates at Section D. The function implementation and its relationship to the ROP-shaped metadata were not established. |
| 46d | `socket_bypass` | PARTIAL | **socketpair works via make_syscall** (ret=0). Socket creation identical between paths. SCTP still -1. TCP connect-back timed out (no server). |
| 47a | `dispatch_deep` | PARTIAL | **Section C (CClosure write test) SKIPPED** — address parse bug (no 0x prefix). 557 version sweep: ver=0 returned 16901; tested positive versions followed 517+ver. No buffer modification. socketpair SCM_RIGHTS: cmsg zeros. LOCAL_PEERCRED: uid=1,gid=1. |
| 47b | `cclosure_hijack` | INCONCLUSIVE | Write loop covered offsets {16,24,32,40,48}; it did not test +0. The log conflicts about the +0 candidate and +16 result. Retest 53d prepared; no control-flow conclusion is established. |
| 48a | `sctp_ipv6_icmp` | OK | **★★ MASSIVE: SCTP raw socket OPEN (fd=22), IPv6 fully available (TCP/UDP/RAW/ICMPv6), 143 raw IPv4 protocols, 17 IPv6 raw protocols.** New kernel attack surface discovered. |
| 46c | `ip_options_listener` | PARTIAL | UDP listener + RAW socket on port 31338, IP_RECVOPTS set. **0 packets received** — PC-side injector not running. Needs coordinated PC+PS5 execution. |
| 48b | `sctp_loopback_fuzz` | OK | 39 SCTP chunk variants to loopback via raw IP+IP_HDRINCL. Send results and COMPLETE are recorded; input-handler processing is not independently established. INIT len=0/1/0xFFFF, SACK maxgaps, COOKIE garbage, 50 ABORTs, FWD_TSN — all survived. Deeper state-based attacks needed. |
| 48c | `ipv6_exthdr_fuzz` | OK | 83 IPv6 extension header variants to ::1. **No crashes, 0 send errors.** HBH overrun, RH Type 0 CVE, frag overlap/bomb, dest opts, 16-deep chain nesting, ICMPv6 option len=0, payload len mismatch — the log reaches COMPLETE. This does not establish complete handler coverage or general parser hardening. |
| 49a | `tcp_inject_loopback` | OK | **★★ TCP_INFO leaks SND_NXT (+108) and RCV_NXT (+112).** 182 injected TCP segments via raw IP to loopback ESTABLISHED connection. RST left the observed state ESTABLISHED; the log does not establish challenge ACK behavior. SACK, PAWS, option parser (len=0/255), URG, zero-window, FIN-data, ACK storm, SYN flood — **COMPLETE recorded**; complete handler coverage and RFC compliance are not established. Port fix: 31337 (original 44444 was ≥40000 blocked). |
| 49b | `ipv6_frag_reassembly` | OK | 280 IPv6 fragments across 12 attack categories targeting ip6_reass(). Teardrop, queue exhaustion (50 incomplete + 101-frag bomb), huge totals (65535/65592/65784), atomic frags, interleaved IDs (10 reverse-complete), ext hdr combos (HBH/RH/DO+frag, nested frag-in-frag), ICMPv6 frags — **COMPLETE recorded**; reassembly coverage and RFC 5722 compliance are not established. |
| 50a | `exotic_protocols` | OK | 86 packets across IGMP/GRE/ESP/AH/PIM/OSPF/VRRP + batch sweeps. **COMPLETE recorded.** This does not establish which protocol handler paths processed the packets or general robustness. |
| 50b | `timer_manipulation` | PARTIAL | Section A (keepalive) completed: TCP_KEEPIDLE/INTVL/CNT all blocked (ret=-1). SO_KEEPALIVE works. Write-after-peer-close ok. **Timed out after Section A** — later sections (linger, timeouts, buffer resize) not reached. |
| 50c | `resource_exhaustion` | PARTIAL | FD limit hit at 63 connections (sandbox cap). Backlog flood timed out (blocked on connect). Sections B-H not reached. |
| 50d | `cross_protocol_tunnel` | CRASH | **★ Consistently kills the loader.** 0 bytes, all subsequent probes fail until PS5 restart. Persistent loader corruption — not just per-connection crash. Needs debug. |
| 50e | `ipv6_msfilter_reach` | PREPARED — NOT RUN | Single-threaded MSFILTER reachability for CVE-2026-49412 (does not attempt the race): join ff02::1, setsockopt(41, 74) with 0/1 sources, malformed registry, getsockopt readback, v4 parity. Validated offline only (Lua compile + stub-loader execution). See [the assessment](CVE-2026-49412-PS5-14.10.md). |
| 51a | `sony_syscall_survey` | PARTIAL | Tested ~55 of 110 Sony syscalls (532-676). **7 accessible: 596, 572, 624 (ret=3377!), 563-566.** Output truncated before completing range. No crashes. |
| 51b | `accessible_syscall_deep` | OK | Tested 30 call patterns. 585, 606, 643, and 640 return non-error results for supplied arguments; output buffers contain no observed kernel pointers. 624 differs by one from 51a; two samples do not establish a counter or side channel. See [cross-firmware pattern research](CROSS_FIRMWARE_PATTERN_RESEARCH.md). |
| 51c | `sony_survey_part2` | PARTIAL | Saved output records only 625 and 626 (both -1). The raw log does not show syscall 661 being called, so no kill boundary or result for 661 is established. |
| 52a | survey_627_676 | CRASH | 627-630 all PCALL-FAIL, **sys 631 killed the process**. Only 5 syscalls tested before crash. (2026-10-18) |
| 52b | 624_oracle | OK | **★★ sys 624 = VM operation counter.** +5 per mmap (size-independent), does not decrement on munmap. Zero jitter across 100 samples. Unaffected by sockets/kqueue/memory.alloc. Monotonic budget meter. (2026-10-18) |
| 53a | `aio_retest` | PREPARED — NOT RUN | Resumable per-call AIO matrix; records return values and Lua errors separately. |
| 53b | `afroute_retest` | PREPARED — NOT RUN | Rebuilds RTM_GET with three header sizes; rejects request echoes and reports failed writes as undelivered. |
| 53c | `kldstat_retest` | PREPARED — NOT RUN | Tests syscall candidates 308/367 and kldsym 337 with before/after markers and bounded output inspection. |
| 53d | `cclosure_retest` | OK | Qword offsets 0/8/16/24/32/40/48 were writable and restored successfully. +0x30 was observed holding an eboot-range pointer; the dispatch-consumed field and any control-flow effect remain unresolved. |
| 54a | `dsp_access_check` | OK | Two console runs; `/dev/null` positive control opened and closed, while `/dev/dsp`, `/dev/dsp0.0`, and `/dev/sndstat` returned all-ones failure values. No errno; absence vs denial unresolved. No mmap/ioctl/overflow test. See [CVE-2026-45258 PS5 assessment](CVE-2026-45258-PS5-14.10.md). |
| 54o | `cfunc_redirect_controlled` | INCOMPLETE | Capture stops after the `type()` C-function field write, before the redirected call returns. No post-call value, restore marker, or execution conclusion. See `details/54o_cfunc_redirect_controlled_20261018_092721.txt`. |
| 54p | `redirect_minimal` | INCOMPLETE | Clean no-watchdog retest at 09:43:26 reached the gadget address, then idled after 394 bytes; it did not reach the `write ok` marker or the redirected call. Earlier runs reset or idled before output. No execution conclusion. See the timestamped captures under `details/phase14_final_push/`. |
| 54q | `cfunc_redirect_return1` | INCOMPLETE | After a clean restart, the one-result C-function redirect reached `[B] Alternate pointer write BEFORE` and idled at 09:45:51 before the post-write marker. This isolates the current boundary to the attempted `+0x20` change; no redirected call or native-execution conclusion was recorded. |
| 54r | `cfunc_code_bytes` | OK | Target bytes for seven functions are consistent with x86-64 prologues in the reported eboot RX range. Bytes and the 55g write boundary alone do not prove dispatch; later 56c provides returned-effect evidence for selected targets. (2026-10-18) |
| 55g | `cclosure_write_diagnostic` | INCOMPLETE | Capture changes to binary output after the +0x20 write marker; this alone does not identify an executed instruction or termination cause. Later 56c returned discriminating outputs for selected +0x20 target changes. The full loader layout and internal calls remain inferred. (2026-10-18) |
| 56c | `redirect_nonvm` | OK | Recorded rawequal→rawget, rawget→type, select→tostring and rawequal→tostring output plus restore checks. A/B give discriminating values; C/D print stringified 42 without recording return type. The identical 111606/111610 captures are not independent replications. Internal use of type() is inferred; arbitrary targets/ABI and ROP chaining are not established. (2026-10-18) |
| 54a2 | `rdmsr_precise` | OK | cmd=1 returns -1 for all 16 PMC indices; cmd=4 ret=0 but output all zeros. WRMSR (cmd=2) -1. No MSR data accessible. (2026-10-18) |
| 54b | `jail_bypass` | OK | All 629 arg patterns return -1; kld* retests crash. No jail fast path. Caveat: Phase 2 labels 430 "thr_new" but 430 is `thr_create` (455 is `thr_new`); the row's -1 is a NULL-context shape failure, not threading evidence. See [the 430 note](SYSCALL_430_MISLABEL.md). (2026-10-18) |
| 54c | `aio_full_attack` | KILLED | **sys 661 instantly kills process.** Confirms AIO is lethal on 14.10. (2026-10-18) |
| 54f | `kaslr_deep` | OK | Multi-section KASLR hunt: sys 598 -1, sys 639/638 -1, net.route.iflistl 6536B no kptrs, sys 593 deep struct no kptrs, AIO 661 kill confirmed. (2026-10-18) |
| 54i | `sys572_buffer_exam` | OK | sys 572: ret=-1 for addr layout, ret=0 but empty for cmd layouts 0-5. No useful VM metadata. (2026-10-18) |
| 54k | `sys649_deep_and_rdmsr` | OK | sys 649 returns userland addresses for member types 1-4,7,8. sys 626/567 RDMSR -1 all indices. sys 612 -1 all members. (2026-10-18) |
| 54l | `rwx_verify` | OK | RWX verification. (2026-10-18) |
| 54m | `cclosure_redirect` | OK | CClosure redirect experiment. (2026-10-18) |
| 54n | `cclosure_real_cfunc` | OK | Real C function pointer examination. (2026-10-18) |
| 55a | `chicken_switches` | OK | sys 643: all 32 bits accepted (ret=0), OR'd into process+0xa34. No effect on W^X/sandbox/syscalls. (2026-10-18) |
| 55b | `batch_vm_ops` | OK | sys 548: opcodes 0,2,3 all ret=-1, processed=0. Dead. (2026-10-18) |
| 55c | `sys622_careful` | VOID | Passed `0x100` as the size field, which 622's entry check rejects, so every command returned `0x800E0001` without dispatching. Regraded: `1335a` dispatches at `0x40` and writes `0xFFFFFFFF`. (2026-10-18; regraded 2026-11-07) |
| 55d | `sys601_process_control` | OK | sys 601: most commands -1. cmd 0x00 ret=0. "Backdoor" 0x0c -1. Game crashed during full scan. (2026-10-18) |
| 55e | `vm_cred_survey` | OK | sys 674: 317 VM regions, all userland VA. sys 587: credential metadata. sys 671: memory budgets. sys 672/676 dead. (2026-10-18) |
| 55f | `674_deep_dump` | OK | Full 317-region VM map dump with 72-byte records. Max addr 0xF_E0400000. Zero kernel pointers. (2026-10-18) |
| 56a | `controlled_redirect` | PARTIAL | Early CClosure redirect attempts; multiple runs with varied results. (2026-10-18) |
| 56b | `redirect_minimal` | PARTIAL | Minimal redirect tests. (2026-10-18) |
| 56d | `gadget_redirect` | PARTIAL | Eboot gadget redirect attempts. nil returns for tested gadget addresses. (2026-10-18) |
| 56e | `clean_gadget` | PARTIAL | Clean gadget test; nil returns for gadget targets. (2026-10-18) |
| 56f | `controlled_return` | OK | **Selected CClosure redirects with return checks.** string.len/math.abs target-like values with restoration. Extends 56c. (2026-10-18) |
| 56g | `syscall_gadget` | PARTIAL | Syscall gadget redirect attempts. Multiple runs. (2026-10-18) |
| 56h | `kldstat_kaslr` | KILLED | kldstat(308) via make_syscall kills process. Confirmed lethal. (2026-10-18) |
| 56h2 | `kldsym_kaslr` | OK | kldsym after kldstat — kldstat kills first so kldsym never reached. (2026-10-18) |
| 56i | `unconventional_kaslr` | OK | Creative KASLR attempts. No kernel pointers. (2026-10-18) Capture is 7 lines and ends inside section B; its umtx(454) SHM/WAKE2 sections never executed. |
| 56i2 | `kaslr_auxv_stack` | OK | Auxiliary vector and stack scanning. No kernel pointers. (2026-10-18) Section [F] is the only saved execution of 454: ops 5 and 21 ret=0, op 5 wrote a TID-shaped owner word. |
| 56i3 | `kaslr_deep_scan` | OK | Deep scan including corrected sysctl MIBs. leaf-35 ret=0 len=0. (2026-10-18) |
| 56i4 | `vm_region_dump` | OK | VM region enumeration for KASLR. All userland. (2026-10-18) |
| 56i5 | `kptr_investigate` | OK | Kernel pointer investigation across multiple sources. None found. (2026-10-18) |
| 56i6 | `kaslr_pivot` | OK | KASLR pivot strategy. No kernel pointers. (2026-10-18) |
| 56i7 | `kptr_validate` | OK | Kernel pointer validation across candidates. All sentinels. (2026-10-18) |
| 56i8 | `eboot_data_kptr` | OK | Eboot data section scan for kernel pointers. None found. (2026-10-18) |
| 56i9 | `kaslr_bruteforce` | OK | KASLR brute force timing attempt. No signal. (2026-10-18) |
| 56j | `timing_kaslr` | OK | Timing-based KASLR attempt. No measurable signal from Lua. (2026-10-18) |
| 56k | `kaslr_bruteforce` | OK | Additional brute force KASLR attempt. (2026-10-18) |
| 56k2 | `signal_oracle` | OK | Signal-based kernel state oracle. No kernel pointers. (2026-10-18) |
| 56k3 | `external_oracle` | OK | External oracle KASLR attempt. (2026-10-18) |
| 56k4 | `kldstat_kaslr` | KILLED | **kldstat(308) confirmed lethal** via make_syscall. (2026-10-18) |
| 56k5 | `modsys_kaslr` | KILLED | **kldnext(307) confirmed lethal.** Both kld syscalls kill process on 14.10. (2026-10-18) |
| 56l | `corrected_mib_probe` | PREPARED — NOT RUN | Corrected sysctl MIBs and ktimer numbering differential. |
| 57a | `native_survey_677_734` | PREPARED — NOT RUN | Survey native sysent 677-734 (58 untested syscalls). |
| 57b | `deep_test_natives` | PREPARED — NOT RUN | Deep test of interesting natives found by 57a. |
| 57c | `kldsym_direct` | PREPARED — NOT RUN | **Direct kldsym(337) without lethal kldnext** — instant KASLR defeat if any symbol resolves. |
| 57d | `loader_dispatch_hunt` | PREPARED — NOT RUN | Hunt for loader's C-level syscall dispatch. Dumps CClosure structures and global tables. |
| 58a | `msync_reachability` | INCOMPLETE 14.10 CAPTURE | Saved 2026-10-19 run maps and writes 16 pages, then stops at `BEFORE msync(MS_SYNC)` with no call result. `MS_INVALIDATE` was not observed. The anonymous mapping's unmanaged-device-pager status is unverified. |
| 58e | `thr_create_ucontext` | PREPARED — NOT RUN | First 430 (`thr_create`) call with a readable context: null baseline, zeroed context, an id-pointer oracle that fires before the context checks, then the three validated fields. 13.60 decode in [the note](THR_CREATE_430_CONTEXT.md). |
| 58f | `kevent_timeout_matrix` | PREPARED — NOT RUN | Fills the missing cell of the kevent 2x2: split-vs-combined x zero-vs-100ms timeout, fresh kqueue and pipe per cell, plus a zero-timeout recovery poll after the 100ms call. |
| 57e | `kldsym_hardened` | PREPARED — NOT RUN | Hardened kldsym(337) probe with pre-flight review. (Merged upstream via PR #13) |
| 58d | `shm_sendfile_reachability` | PREPARED — NOT RUN | **CVE-2026-49427/49428 reachability.** Tests shm_open via make_syscall (loader crash bypass?), sendfile, fspacectl, SHM_LARGEPAGE support. |
| 59a | `linux_abi_detection` | PREPARED — NOT RUN | **CVE-2026-49424 prerequisite.** Detects Linuxulator (linux64.ko) presence via sysctl side channels: compat.linux.*, kern.features.linux64, compat subtree walk. If found, the linux_waitid stack info leak gives a trivial KASLR defeat. |
| 59b | `thr_family_survey` | PREPARED — NOT RUN | Survey 11 of 16 `thr_*` syscalls (430-635). Tests thr_self, get/set_name, thr_kill(sig=0), thr_kill2(sig=0), thr_suspend(zero timeout), thr_wake, ucontext family (632-635). Excludes thr_create (see 58e), thr_exit (lethal), thr_new (blocked per probe 27). |
| 104a | `dispatch_internals` | PREPARED — NOT RUN | Loader __call dispatch code read + chain mutation tracking. |
| 105a | `evfilt_proc_kptr_leak` | PREPARED — NOT RUN | 3 GOLD vectors: EVFILT_PROC event poll, pipe2(542), ktimer SIGEV_SIGNAL. |
| 106a | `sigreturn_srop` | PREPARED — NOT RUN | SROP via sigreturn(417). Full register control bypassing Lua dispatch. Two ucontext layouts tested. |
| 107a | `syscall_addr_finder` | PREPARED — NOT RUN | Follow chain indirect call [rax+8] to find syscall address + 50d crash isolation. |
| 108a | `scm_rights_fd_lifecycle` | PREPARED — NOT RUN | **SCM_RIGHTS fd passing — NEVER TESTED.** 6 sections: basic send/receive, cmsg heap leak scan, close-before-receive lifecycle, self-referential GC stress, rapid fd churn, multi-fd batch. Classic FreeBSD exploit surface. |
| 82a | `umtx_exploit_vectors` | PREPARED — NOT RUN | umtx exploit vectors via make_syscall(454) with FreeBSD 11 argument layouts (NWAKE overflow counts, ROBUST_LISTS sizes, RW lock state machine, SHM lifecycle). First revision bound syscall 557 by mistake; corrected with probe 110a. See [UMTX_454_EVIDENCE](UMTX_454_EVIDENCE.md). |
| 109a | `kernel_infoleak_sweep` | PREPARED — NOT RUN | Kernel info leak sweep: fstat on pseudo-fds (kqueue/socket/socketpair), getsockopt 30-option sweep (LOCAL_PEERCRED, SO_PEERLABEL, etc.), sockaddr_un padding scan, kevent event data deep scan (EVFILT_USER/TIMER/PROC/READ). |
| 110a | `vm_page_manipulation` | PREPARED — NOT RUN | **VM page ops on GPU mmap — NEVER TESTED.** madvise(MADV_FREE/DONTNEED) + mlock/munlock + mincore residency on GPU pages. Also getrusage/getlogin/getcwd/getgroups padding, profil kernel PC sampling, ptrace self-trace. |
| 110b | `umtx_shm_reachability` | PREPARED — NOT RUN | **_umtx_op(454) SHM/ROBUST_LISTS reachability — never exercised before.** Correct-layout UMTX_OP_SHM create/lookup/alive/destroy cycle + churn, robust-lists registration (24/32/0), mutex owner readback, and a same-shape syscall 557 negative control. CRASH_CLASS: LOW. |
| 111a | `heap_feng_shui` | PREPARED — NOT RUN | **Kernel heap feng shui via sys 557/558 + sys 624 VM oracle.** Mass handle creation (200), deletion patterns (sequential/random/every-other), cross-type allocation in freed slots (kqueue+socketpair), sys 624 oracle calibration (per-op counter delta), double-free test + handle recycling. |
| 112a | `sys605_gpu_rw_flag_or` | PREPARED — NOT RUN | **sys 605 GPU Page R/W + Process Flag OR — CRITICAL, NEVER TESTED.** Arg sweep 0-255+specials, proc flag comparison with sys 643, GPU mmap address as arg, device ID probing (crypto processor 0x3cc80700), struct-based control with output buffer. |
| 113a | `untested_handler_trio` | RAN (section B captured; index entry outdated) | **sys 615/559/636 — three ZERO-probe handlers.** Section B ran: sys 615 VM introspection self-process (9 arg layouts) — `ret=-1 MODIFIED@+0x0 (2 dwords)` exactly and only on self/0 id shapes, the signature of the decoded self short-circuit (see `findings/SYS_611_613_615_STATS_FAMILY_13_60.md`). |
| 114a | `gpu_mmap_alias_race` | OK | GPU mmap aliasing: ten regions are adjacent with no guard page; `MAP_FIXED` inside a live GPU region replaces it, the replaced pages read back zero and neighbours keep their sentinels. Recorded in [ATTACK_SURFACE](ATTACK_SURFACE.md). |
| 93a | `gpu_vm_range_ops` | PARTIAL | sys 654/655/657 on a live GPU mapping: 654 is `-1` for operations 0, 3 and 10-15, 655 is `-1`, 657 is `-1` with `processed=0` for opcodes 1-5; pages stay RW. Recorded in [ATTACK_SURFACE](ATTACK_SURFACE.md). |
| 98a | `gpu_pte_wxbypass` | PARTIAL | sys 547 returns the region record (start, end, packed protection word: `0x33` GPU, `3` heap); sys 653 returned `22`/`23`/`640` once and `-1` ever after, and changes no protection. Recorded in [ATTACK_SURFACE](ATTACK_SURFACE.md). |
| 99a | `hw_write_vm_selfmod` | OK | sys 617 returns `0` for every byte 0x00-0xFF and wide arguments; sys 620 returns `0` once and five times in a row; the VM counter (624) never moves. Recorded in [ATTACK_SURFACE](ATTACK_SURFACE.md). |
| 115a | `flag_or_priv_bypass` | PREPARED — NOT RUN | **sys 643 flag OR → privilege bypass chain.** Baseline then post-flag-OR tests of priv-gated syscalls (559/603/636/625), per-bit isolation (32 individual bits vs 559 gate), sys 605+643 combined flag OR, kldstat(308)/kldsym(337) after flag OR, sys 625 MSR read/write after flag OR. Tests whether proc+0xa34 flag bits control priv_check gates. |
| 116a | `umtx_pi_gpu_mmap` | PREPARED — NOT RUN | **UMTX PI mutex on GPU mmap pages — kernel casuword() to GPU memory.** TRYLOCK/LOCK/UNLOCK on GPU-backed mutex (kernel writes m_owner via casuword), SET_CEILING on GPU pages, fake owner→unlock PI chain confusion, contested bit corruption, mass lock-corrupt-unlock cycle, post-PI kernel pointer scan. Tests kernel write to GPU-backed VA. |
| 117a | `gadget_redirect_clean` | PREPARED — NOT RUN | **Clean CClosure gadget redirect verification.** Isolates xor eax,eax;ret (eboot+0x471) as FIRST test (56d garbled output by testing dangerous ret gadget first). 5-round verification on rawequal, cross-validation on rawget. Section B: mov eax,1;ret scan + bare ret. Section C: pop rdi/rsi/rax;ret stack layout probes. Section D: CClosure struct dump + varying arg count tests. Decisive test for arbitrary gadget execution. |
| 118a | `eboot_syscall_scanner` | PREPARED — NOT RUN | **Eboot syscall instruction discovery.** Scans entire eboot .text for 0F 05 (syscall) and CD 80 (int 0x80) instructions. Dumps ±32 bytes around each for pattern analysis (mov eax,N;syscall, syscall;ret). Locates the loader's dispatch function via fn_addr/ropchain addresses. Maps the path from CClosure redirect to arbitrary kernel syscall. |
| 119a | `evfilt_proc_leak` | PREPARED — NOT RUN | **EVFILT_PROC kernel info leak via kevent.** kevent works (probes 20/21) but EVFILT_PROC was NEVER tested. Registers EVFILT_PROC on own PID with NOTE_EXIT/FORK/EXEC/TRACK, polls event data for kernel pointers. Cross-tests EVFILT_PROCDESC/FS/USER. EVFILT_USER trigger+readback analysis. Older FreeBSD leaked kn_data/kn_fflags with kernel addresses. |
| 120a | `pdfork_capsicum` | PREPARED — NOT RUN | **pdfork(518) + capsicum via make_syscall.** Probe 02 tested pdfork at WRONG number 475 (via resolve). Real FreeBSD pdfork=518, pdgetpid=519, pdkill=520, pdwait4=521. Goes through different code path than fork — may bypass fork block. Also tests pipe2(542) via make_syscall (only tested via resolve = -1), cap_enter(516), cap_getmode(517). |
| 121a | `procctl_comprehensive` | PREPARED — NOT RUN | **procctl(544) comprehensive via make_syscall.** Only tested via resolve (blocked). Tests all status commands (ASLR/trace/stackgap/protmax/wxmap), PROC_ASLR_CTL with FORCE_DISABLE (could disable ASLR!), PROC_WXMAP_CTL with WX_MAPPINGS_PERMIT (could bypass W^X!), PROC_REAP_ACQUIRE, Sony-specific commands 23-50, kernel pointer scan in all output buffers. |
| 76c | `thr_create_safe_longjmp` | OK | thr_create(430) with longjmp-based entry: rv=0, real TID allocated, post-canary clean. Thread created but panics kernel (CS=0 in context). (2026-10-19) |
| 76d | `thr_create_exit_only` | OK | thr_create(430) with thr_exit entry: rv=0, real TID, canary clean. Confirms thread creation itself succeeds. (2026-10-19) |
| 76e | `thr_create_exit_wait` | PARTIAL | thr_create(430) with wait after exit-only thread. Output truncated. (2026-10-19) |
| 77a | `panic_boundary_map` | PREPARED — NOT RUN | Maps the panic timing boundary: how many instructions can the child thread execute before kernel panic? |
| 78a | `thr_suspend_race` | PREPARED — NOT RUN | **GOLD: thr_suspend(442) race against panicking thread.** Freeze child thread before CS=0 fault triggers panic. If suspend wins: live kernel thread under control. |
| 78b | `thr_heap_spray` | PREPARED — NOT RUN | **Kernel heap spray via rapid thr_create.** Multiple threads to fill slab cache with controlled struct thread objects. |
| 78c | `controlled_rsp_trapframe` | PREPARED — NOT RUN | **GOLD: sendsig() RSP→GPU mmap.** Set child thread RSP to GPU pages; kernel writes signal frame (pcb_fsbase/gsbase, all GPRs) to our controlled memory. Potential KASLR leak. |
| 78d | `kevent_evfilt_proc` | PREPARED — NOT RUN | EVFILT_PROC on own PID to capture thread fault events. Older FreeBSD leaked kernel addresses in kn_data/kn_fflags. |
| 80a | `thr_create_cs43_threading` | REJECTED — see 156c | The context is never accepted: it writes `CS`/`SS`/`RFLAGS`/`RIP`/`RSP` at `+0x90..+0xB0` and the length magic at `+0x118`, while the handler validates `+0x108`. Re-run on 2026-10-20 returns `rv = -1` plus a TID that the thread list does not contain. The "no panic" was a rejection, not a thread. The accepted context is in 156c/156d. (2026-10-20) |
| 80b | `thread_rop_chain` | OK | Thread ROP chain execution via thr_create. (2026-10-19) |
| 80c | `thread_register_exec` | REJECTED | `thr_create` returned `rv = -1` and the marker stayed `0x41414141`; the capture itself prints "marker unchanged — thread did not write". No register-controlled execution was observed. (2026-10-19 capture, reviewed 2026-10-20) |
| 80d | `thread_diag` | OK | Thread diagnostic probe. (2026-10-19) |
| 80e | `cs_sweep` | OK | CS register value sweep for thread creation. (2026-10-19) |
| 80f | `get_current_cs` | OK | Read current CS register value. (2026-10-19) |
| 80g | `thread_correct_offsets` | OK | Thread context offset verification. (2026-10-19) |
| 80h | `thread_write_test` | PARTIAL | `thr_create` answered `rv = 0`, so the context was accepted, but the capture ends in binary bytes and never reads the marker back; the write is not recorded. (2026-10-19 capture, reviewed 2026-10-20) |
| 80i | `thread_write_final` | UNSUPPORTED | All four captures stop at "calling thr_create" and end in binary bytes; none records a return value or a marker readback, so the DEADBEEF write is not in the evidence. The reproducible version of this test is 156d. (2026-10-19 captures, reviewed 2026-10-20) |
| 80j | `two_stage` | OK | Two-stage thread execution. (2026-10-19) |
| 80k | `rop_chain` | OK | Full ROP chain execution via thread. (2026-10-19) |
| 80l | `gadget_scan` | OK | Gadget scanning via thread execution. (2026-10-19) |
| 80m | `toctou_race` | OK | TOCTOU race attack via threads. (2026-10-19) |
| 80n | `infinite_thread` | OK | Infinite thread execution loop. (2026-10-19) |
| 56i5b | `ro_candidate_fingerprint` | COMPLETE on retry | After a zero-byte reset and an overstrict first-qword match, revised probe found the old `FFFFFFFE_082E0057` at region 51 `+0x7F8`. Adjacent qword repeats `082E0057` as a field, supporting packed data rather than a kernel pointer. See `details/phase14_final_push/56i5b_ro_candidate_fingerprint_20261020_101756.txt`. |
| 100a-C | `kernel_table_modlist_sectionC` | TOTAL_TIMEOUT | Syscall 659 module-handle section sent after a healthy loader session; no response bytes in 30 seconds. No module or pointer result. See `details/phase17_new_vectors/100a_kernel_table_modlist_sectionC_20261020_101957.json`. |
| 156a | `thr_create_spin_observable` | COMPLETE — no thread | **Existence oracle for `thr_create(430)`.** Same wrong offsets as 80a plus a `jmp $` child and a `thr_kill(433, sig=0)` check. `rv = -1`, a TID was written, `thr_kill(tid, 0) = -1`: the TID is stale. Control `thr_kill(main_tid, 0) = 0`. (2026-10-20) |
| 156b | `ucontext_layout` | COMPLETE — dead | **`thr_get_ucontext(634)` as a layout oracle.** Both `634(buf)` and `634(tid, buf)` return `-1` and leave the 0x400 buffer zeroed, so the real ucontext cannot be read back. (2026-10-20) |
| 156c | `thr_create_correct_offsets` | COMPLETE — THREAD CREATED | **The gates plus the register-copy offsets.** `+0x108 = 0x480`, `+0x0d0 = 0`, `+0x110 = 0x10000`, `CS = 0x43` at `+0x0c0`, `RIP = jmp $` at `+0x0e0`, `RSP` at `+0x0f8`, `SS = 0x3b` at `+0x100`. `rv = 0`, TID `0x18ee3`, `thr_kill(tid, 0) = 0`, console alive. (2026-10-20) |
| 156d | `thr_create_child_executes` | COMPLETE — CHILD EXECUTED | **Execution proof.** The child runs `mov [rdi], rax; ret` (`48 89 07 c3` at `0x64832c67`), stores `0xdeadbeefcafe` into a mapped page, then spins at `jmp $` (`0x647b5481`). `thr_kill(tid, 0) = 0`; `thr_suspend(442)` returns `-1`. (2026-10-20) |
| 157a | `syscall_loop_thread` | COMPLETE — LOOPING THREAD | **A child thread that stays inside the kernel.** `RIP = syscall_address - 7`, the libkernel `mov rax, 116; mov r10, rcx; syscall; ret` wrapper the loader derives from `gettimeofday_import + 7`; `RSP` is a 1 MB page pre-filled with that same address, so each `ret` re-enters the wrapper. The `struct timeval` advanced 21 ms while the main thread ran; `thr_kill(tid, 0) = 0`; sys 624 stayed flat, as `gettimeofday` does no VM work. `thr_kill(tid, 9)` ends the whole process, so the session only ends with a game relaunch. (2026-10-20) |
| 544a | `fcall_stub_layout` | TESTED — LAYOUT CAPTURED | **fcall_stub internal layout.** Dumps fcall_stub fields: fn_addr, rax value, 6 arg slots, chain pointer, native handler address. Confirms native.fcall_with_rax passes 6 args max. (2026-10-25) |
| 544b | `mapdm_7arg` | TESTED — CRASH | **MapDM 7-arg child thread attempt.** Tried calling sceKernelMapDirectMemory (libkernel+0x15020) from child thread with 7-arg stub. Crash — function is 6-arg, not 7. (2026-10-25) |
| 544c | `mapdm_diag` | TESTED — CRASH | **MapDM diagnostic.** Main thread MapDM via native.fcall_with_rax with 6 args. Returns rv=0 but subsequent memory operations crash with 0x1337 dump. (2026-10-25) |
| 544d | `alloc_diag` | TESTED — KEY | **AllocateDirectMemory diagnostics.** AllocDM (libkernel+0x17EF0) works via fcall_with_rax: rv=0, phys=0x110010000+. GetDirectMemorySize returns 0x150000000. Pool range 0x100000000-0x150000000. Alignment <0x4000 rejected (0x80020016). First 256MB rejected (0x80020023). (2026-10-25) |
| 544e | `mapdm_real` | TESTED — CRASH | **MapDM with real AllocDM phys addr.** Child thread 7-arg stub with phys from AllocDM. Hung — 7-arg layout wrong. (2026-10-25) |
| 544f | `mapdm_mainthread` | TESTED — CRASH | **MapDM main thread 6-arg.** native.fcall_with_rax(MapDM, virt_out, len, prot, flags, phys, align). Returns rv=0, subsequent memory.read crashes. (2026-10-25) |
| 544g | `mapdm_stub_patch` | TESTED — CRASH | **MapDM with stub field patching.** Modified fcall_stub fields before call. Crash pattern unchanged. (2026-10-25) |
| 544h | `mapdm_readbuf` | TESTED — CRASH | **MapDM with native.read_buffer.** Used native.read_buffer instead of memory.read_dword after MapDM. Same crash. (2026-10-25) |
| 544i | `mapdm_minimal` | TESTED — CRASH | **Minimal MapDM.** Stripped to bare minimum call. Same crash. (2026-10-25) |
| 544j | `mapdm_isolated` | TESTED — CRASH | **Isolated MapDM test.** Separated AllocDM and MapDM with barriers. Same crash. (2026-10-25) |
| 544k | `mapdm_nativeread` | TESTED — CRASH | **MapDM + native memory read.** Used native.read_buffer for post-MapDM reads. Same crash. (2026-10-25) |
| 544l | `mapdm_pureprint` | TESTED — PARTIAL | **Pure Lua after MapDM.** Only print/math/string after MapDM. Pure Lua SURVIVES but any C function (memory.*, native.*) crashes. (2026-10-25) |
| 544m | `mapdm_fixedaddr` | TESTED — CRASH | **MapDM with fixed address hint.** Set *virt_out=0x880000000 before MapDM. Still crashes. (2026-10-25) |
| 544n | `mapdm_noread` | TESTED — CRASH | **MapDM no return read.** Discarded return value entirely. Post-MapDM C functions still crash. (2026-10-25) |
| 544o | `mapdm_directaccess` | TESTED — CRASH | **Direct access at target VA.** Skipped virt_out, accessed 0x880000000 directly. Crash. (2026-10-25) |
| 544p | `mapdm_flags` | TESTED — CRASH | **MapDM flag variants.** Tested prot=3, prot=0x33, flags=0/1/0x10/0x400000. All crash. (2026-10-25) |
| 544q | `mapdm_fcalltable` | TESTED — CRASH | **MapDM with pre-created fcall objects.** Pre-allocated all syscall/native objects before MapDM. Post-MapDM use still crashes. (2026-10-25) |
| 544r | `mapdm_writeonly` | TESTED — CRASH | **MapDM write-only test.** Confirmed both memory.read AND memory.write crash after MapDM. Establishes crash is not read-specific. (2026-10-25) |
| 544s | `mapdm_syscall_after` | TESTED — CRASH | **Syscall after MapDM.** Tests whether make_syscall works post-MapDM. ASLR crash before reaching test. (2026-10-25) |
| 544t | `mapdm_apollo_flags` | TESTED — CRASH | **Apollo loader flags.** Used exact Apollo flags: prot=0x33, flags=MAP_NO_COALESCE(0x400000). Same crash — flags don't fix it. (2026-10-25) |
| 544u | `mapdm_uint64_read` | TESTED — INCOMPLETE | **uint64 read after MapDM.** Child thread attempt, not run cleanly. (2026-10-25) |
| 544v | `mapdm_survive` | TESTED — CRASH | **Survival test.** Ordered minimal tests post-MapDM. ok=true printed then crash at to_num(mrv) — accessing return value object crashes. ASLR-dependent. (2026-10-25) |
| 544w | `mapdm_atomic` | TESTED — CRASH | **Atomic print test.** Individual print statements post-MapDM. "A", "42", "B" printed then crash at string.format — inconsistent crash point confirms ASLR-dependent heap corruption. (2026-10-25) |
| 545a | `mapdm_child` | TESTED — CRASH | **Pre-created syscall after MapDM.** Tests if pre-created make_syscall(20) works post-MapDM. ASLR crash during MapDM. (2026-10-25) |
| 545b | `mapdm_fixedaddr` | TESTED — CRASH | **Fixed address 0x880000000.** Set *virt_out=0x880000000 as hint. MapDM rv=0 but virt_out read still crashes. Kernel ignores hint. (2026-10-25) |
| 545c | `mapdm_failfirst` | TESTED — **ROOT CAUSE** | **Bad-phys MapDM isolation test.** MapDM with invalid phys addr (0xDEADBEEF) returns rv=0 AND memory.read_dword works fine afterward (rd=0x12345678). **Proves crash is caused by the MAPPING overwriting heap, not by the function call itself.** (2026-10-25) |
| 545d | `mapdm_premmap` | TESTED — CRASH | **Pre-mmap + MapDM.** Pre-mapped anon page at 0x880000000, set *virt_out=0x880000000. MapDM rv=0 but virt_out read crashes — kernel ignores the hint address. (2026-10-25) |
| 545e | `mapdm_direct` | TESTED — CRASH | **Skip virt_out, test target.** ASLR collision during MapDM itself. (2026-10-25) |
| 545f | `mapdm_mapfixed` | TESTED — CRASH | **MAP_FIXED flag (0x10).** flags=MAP_NO_COALESCE|MAP_FIXED (0x400010). ASLR collision during MapDM. (2026-10-25) |
| 545g | `mapdm_native_after` | TESTED — CRASH | **Native handler test.** Tests if native handler or only memory.* dies after MapDM. ASLR collision during MapDM. (2026-10-25) |
| 545h | `mmap_dmem_raw` | TESTED — **BREAKTHROUGH** | **mmap(477) + /dev/dmem0 fd bypass.** Raw syscall 628 returns -1 (as before). BUT: open("/dev/dmem0", O_RDWR)→fd=23, then mmap(0x880000000, 0x4000, 0x33, MAP_SHARED\|MAP_FIXED, fd, phys)→rv=0x880000000. write_dword(0x880000000, 0xBEEFCAFE) + read_dword → **R/W CONFIRMED**. Bypasses sceKernelMapDirectMemory entirely. No heap collision, no crash. Physical memory limited to GPU pool (0x100000000-0x150000000). (2026-10-25) |
| 546a | `mapdm_child_rop` | FAIL | **MapDirectMemory child ROP chain — basic.** Chain bug: missing pop_rax_ret between syscall phases. After `syscall; ret`, next stack slot consumed as RIP instead of syscall number. (2026-10-26) |
| 546b | `mapdm_child_rop_fixargs` | FAIL | **MapDirectMemory child ROP chain — fixed args.** Same chain bug as 546a. (2026-10-26) |
| 546c | `mapdm_child_rop_minimal` | FAIL | **MapDirectMemory child ROP chain — minimal.** Same chain bug as 546a. (2026-10-26) |
| 546d | `mapdm_child_rop_debug` | FAIL | **MapDirectMemory child ROP chain — debug.** Same chain bug as 546a. (2026-10-26) |
| 546e | `mapdm_child_rop_bugfix` | WRITTEN — NOT RUN | **MapDirectMemory child ROP chain — bug fix.** Added pop_rax_ret between syscall phases. Untested on PS5. (2026-10-26) |
| 547a | `dmem0_phys_scan_0_256m` | DONE | **dmem0 phys scan 0-256MB.** Maps OK, reads zero/GPU data, no kernel pointers. (2026-10-26) |
| 547b | `dmem0_phys_scan_256m_1g` | DONE | **dmem0 phys scan 256MB-1GB.** Same: GPU pool only, no kernel pointers. (2026-10-26) |
| 547c | `dmem0_phys_scan_1g_2g` | DONE | **dmem0 phys scan 1-2GB.** Same: GPU pool only. (2026-10-26) |
| 547d | `dmem0_dense_0_1g` | DONE | **dmem0 dense scan 0-1GB.** 12 non-zero pages out of 65536, all GPU data patterns. (2026-10-26) |
| 547e | `pool_rest_1g_5g` | DONE | **dmem0 GPU pool rest 1-5.25GB.** Pool confirmed: 0 to 5.25GB (0x150000000). (2026-10-26) |
| 547f | `dmem12_other_devices` | DONE | **dmem1/dmem2/gc/dce/zero mmap test.** dmem1/2 expose same GPU pool as dmem0. gc/dce/zero reject all mmap offsets. No alternate phys access. (2026-10-26) |
| 547g | `high_phys_scan` | DONE — **DEAD END** | **High phys scan 5.25-16GB via dmem0.** 100% chunk rejection above 5.25GB. dmem0 is GPU-pool-only — cannot reach system RAM where kernel lives. (2026-10-26) |
| 548a | `sony_leak_hunt` | DONE — **DEAD END** | **Sony syscall leak hunt (596, 604, 559, 615, 613).** ALL dead. 596=no-op (GOT unchanged), 604=always -1 (all arg patterns), 559=boolean only, 615/613=gated. Zero kernel pointers from any accessible Sony syscall. (2026-10-26) |
| p550 | `canvas_uaf_transform_leak` | WRITTEN — NOT RUN | **Canvas getContext() reentrancy UAF (CVE-2026-43720).** JS probe: spray 300 Canvas2D contexts with sentinel transform, trigger reentrancy, read getTransform() on stale wrapper. Untested on PS5 WebKit. (2026-10-26) |
| p563 | `canvas_crosstype_reclaim` | RUN — Canvas | **Canvas crosstype reclaim.** Beacon log: `details/phase13_webkit/p563_canvas_crosstype_reclaim_20261028.txt`. This ID is not the FontFace probe; that one is `p563-html`. (2026-10-28) |
| p563-html | `fontface_reclaim_leak` | RUN — FontFace | **Freed `CSSFontFace` reclaimed by a 192-byte `ArrayBuffer`.** `P563-HIT-b19-s192-o0-n9`; measured values are in `findings/FONTFACE_RECLAIM_LEAK_14_10.md` because no result capture was saved under the FontFace probe name. (2026-10-29) |
| p564-html | `fontface_reclaim_template` | RUN — FontFace | **Two-stage template refill with the engine's own pointers.** Beacons: `details/phase13_webkit/p564_canvas_force_reclaim_20261028.txt`; that file name predates the Canvas/FontFace split. (2026-10-28) |
| p647 | `canvas2d_layout_map` | DONE | **Same-type sentinel → AB reclaim field-offset map of the 768B CanvasRenderingContext2D struct.** Note: p647/p648 emit unprefixed beacon tags (`P1`/`P2`/`P3`/`DUMP`), so their beacon anchor is file-level only — prefix on rerun. (2026-11-05) |
| p648 | `canvas_ab_forge_sweep` / `daz_denormal_test` | DONE — **DEAD END** | DAZ/denormal float test + Canvas2D UAF AB(768) cross-type forge with zero/pattern fill. (2026-11-05) |
| p649–p649j | `canvas_forge_variants` | DONE — **DEAD END** | Ten cross-type forge variants (alive, getter-only, hybrid, wide-zone, keepalive, uniform, field-diagnostic). Getters AND setters crash on `m_canvas` binding access; cross-type reclaim bitmaprenderer↔Canvas2D is structurally impossible. (2026-11-05) |
| p650 | `setter_first_forge` | DONE — **DEAD END** | Setter-first forge pattern — also crashes on canvas access. Canvas2D forge path 100% dead across all 13 probes (p647-p650 series). (2026-11-05) |
| p651 | `two_phase_address_leak` | DONE — **DEAD END** | T-W delta varies 808K-841K across runs; too unstable to derive AB address from T. (2026-11-05) |
| p652 | `load1_determinism` | DONE — **CONFIRMED (3-mode ceiling)** | Load-1 heap determinism: hit_index=4 constant across **9** cold-boot load-1 samples (`beacons_20261105_191808.log`), both load>=2 samples MISS. T has three modes: `0x10008a8100` x6, `0x10008ac100` x1, `0x10008b0100` x2 (sums to 9) — alternates at exactly +0x4000/+0x8000 (16 KiB allocator-span steps, not jitter). Bake carries the three modes (+-0x8000 window), graded per load; ~67% dominant mode (6/9) is not a baked address. (x7 -> x6 corrected on cobrajet302gt receipt-check, PR #236; the x7 was the original review's miscount.) (2026-11-05; count/modes corrected per cobrajet302gt desk review, PR #236) |
| p653 v1-v5 | `gc_freelist_leak` | DONE — **DEAD END** | GC free-list leak via ~FontFace deref blocked by design: `fonts.load()` internal Promise.all never settles for the freed face → LoadRequest holds refs → GC never collects. Mechanism precision (cobrajet302gt, PR #236): the pin is the `FontFaceSet::load` pending-promise faces vector holding wrapper→`Ref<CSSFontFace>` — a **refcount pin, not a GC block**. The dtor never runs, the weak-table block is never deallocated, and no 80B-class hole is minted at all in this scenario; clean-lane sweeps are structurally predicted, not measured negatives. (2026-11-05) |
| p654 | `fontface_load_gc_leak` | DONE — **DEAD END** | FontFace load() GC leak attempt — no stale pointers. (2026-11-05) |
| p655 | `cross_frame_gc_destructor` | DONE — **DEAD END** | Iframe separate-realm GC does not trigger ~FontFace on the spray buffer. Destructor path remains one-shot. (2026-11-05) |
| p656 | `two_phase_forge_write` | DONE — **CONFIRMED (blind), adopt path** | Two-phase FontFace forge write: Phase 2 UAF redirects +0x58 to T1. Beacon-observed (n=1, `beacons_20261105_222233.log` — six P656-START: one full arm plus five bare restarts; no P656-DATA): forged +0x58 retained == T1, +0x68 W2 nonzero, rc seed+1, status 0. Against pinned source that trio pins the **adopt path** (sole +0x68 writer `setWrapper`, CSSFontFace.cpp:520-533; adopt's `m_backing->addClient(*this)` same block, FontFace.cpp:328-330); retained +0x58==T1 refutes the fresh-face `create()` writer, which re-stamps +0x58 with its own fresh table. **Not observed:** the T1-block write itself — "writes WeakPtrImpl* into target bucket, kc increment" is source-inferred, not beacon-observed (T1 is a separate 80B `zeroedMalloc` allocation, HashTable.h:1158/:592). Pre-registered upgrade lane: reclaim T1's freed block with an 80B request and read T-relative — header u32s at T-0x10 expect {deletedCount, keyCount, mask 7, size 8} and cell T+0x08 should equal W2 (the UAF-wrap-vs-creator discriminator, cobrajet302gt law thread comment 6603133339). Blind without target VA. (2026-11-05; graded per cobrajet302gt desk review, PR #236) |
| p657 | `apng_overread_leak` | DONE — **DEAD END** | 7 malformed APNG variants (pastawithpesto V674): zero heap residue, decoder robust. (2026-11-05) |
| p658 | `statestack_realloc_ab_alias` | DONE — **DEAD END** | save()×64 Vector realloc + 400 AB spray × 25 sizes: zero marker matches. IsoHeap isolation holds; pastawithpesto stateStack→ARW chain structurally impossible. (2026-11-05) |
| p659 | `yarr_backreference_oob_leak` | DONE — **PATCHED** | CVE-2026-43740 (YARR, Feb 2026) patched on PS5 14.10 WebKit. (2026-11-06) |
| p660 | `webkit_fingerprint_2026` | DONE | **API fingerprint:** TransformStream, ResizableArrayBuffer, Set.union, RegExp.v present. Absent rows graded [S] per cobrajet302gt desk review (PR #236): WebAssembly absent because `ENABLE_WEBASSEMBLY` hard-depends on `ENABLE_JIT_DEFAULT` (WebKitFeatures.cmake:247/:280/:297-307) — JIT-OFF forces Wasm-OFF; SharedArrayBuffer's global exists only `if (Options::useSharedArrayBuffer())` (JSGlobalObject.cpp:1174), option default-false (OptionsList.h:579) and the PS5 port is the one platform receiving launch option strings (`JSSetOptions`, JSBase.cpp:144-158) — the row reports Sony's option string; ClipboardItem is a runtime setting (`EnabledBySetting=AsyncClipboardAPIEnabled`, ClipboardItem.idl:37); Temporal ungraded (no gate found in the pinned drop). The Safari 26.3-in / 26.4-out cutoff therefore rests on the presence rows plus the p659 patched-YARR device row alone. (2026-11-06) |
| p661–p662 | `reflect_set_toctou` | DONE — **VULNERABLE, NOT WEAPONIZABLE** | CVE-2026-84635 TypedArray Reflect.set spec violation: valueOf fires, but toNativeFromValue coercion + post-coercion bounds check block all OOB write paths (resize, detach, proto). (2026-11-06) |
| p663–p666 | `ftl_phantom_butterfly` | DONE — **LIVE, NO LEAK** | CVE-2026-28905 FTL PhantomNewArrayWithButterfly: stale slots contain previous iteration's own map callback results, not heap data. (2026-11-06) |
| p667–p669 | `oob_statestack_read` | DONE — **DEAD END** | OOB state stack read: state API is typed, no OOB index reachable through last()/save() on the stale ref. (2026-11-06) |
| p670 | `datalist_uaf_detect` | DONE — **DEAD END** | DataList UAF: datalist not supported on PS5 WebKit. (2026-11-06) |
| p671 | `private_fields_seal_freeze` | DONE — **PATCHED** | Private fields seal/freeze JIT confusion patched. (2026-11-06) |
| 500a–500o | `cve_2026_45251_poll_close` | DONE — **CONFIRMED, UNEXPLOITABLE** | CVE-2026-45251 poll/close UAF: seldrain absent 150/150 (500c), but 0/35 reclaim across same-CPU readback and safe-reclaim oracles (500n/500o). Zone isolation blocks all spray paths tried. See `findings/CVE_2026_45251_POLL_CLOSE_UAF.md`, `findings/SESSION_HANDOFF_500_SERIES.md`. (2026-11-06) |
| p682 | `fontface_canvas_arbread` | RUN — 10-variant sweep @178 boots (`beacons_20261105_195903.log`, host 203.0.113.21, a second bench — the p647-p682 corpus has two contributing hosts, 203.0.113.21 and 203.0.113.46) | **Combined FontFace + Canvas UAF arbitrary-read probe** (two-stage). Contradicts the earlier WRITTEN label. Per-variant: v3 x20 boots → `DONE: fontface-failed` x12 (the FontFace stage never landed, so the Canvas arb-read stage was never exercised — CLEAN); v4 x37 → `DONE: complete` x30 with stage B exercised (B1-UAF x34, B3-RECLAIM x29, B4-ALIAS x30, B5-PIX x9 log-wide); v5-v10 x96 → zero DONE beacons (last observed beacons A0/C1-NO/B7/E0 — silent stops, no crash claim available from this log); v11/v12 x25 → `p682vN-complete` x22. The v11/v12 `G-LEAK` verdicts close by arithmetic: all 55 "CODE PTR?" hexes are the little-endian IEEE-754 encodings of the probe's own planted pre-free canvas state (`0x40de9a540e410b63` = lineWidth 31337.31337, `0x3ff0000000000000` = 1.0, `0x4024000000000000` = 10.0) — readback equal to the issued write is an echo, not a leak; those runs grade ran-clean. **Provenance gap:** the committed `p682_fontface_canvas_arbread.html` is v3-era (lacks B3-RECLAIM/B4-ALIAS/B5-PIX/D3p/G-LEAK and the planted constants), so it cannot produce the v4-v12 beacons; the 30 v4 + 22 v11/v12 "complete" verdicts are log-only [I] unless the variant HTMLs are committed. See `findings/FONTFACE_HEAP_LEAK_TECHNIQUE.md`. (2026-11-05; sweep restated per cobrajet302gt receipt-check, PR #236) |
| p832 | `apng_malformed_decoder` | WRITTEN — bench run pending (zero console runs) | Malformed-APNG decoder probe (phase23): valid control (A), IDAT cut mid-row/no IEND (B), declared-length overrun/no CRC/no IEND (C), corrupt CRC (D), conforming-short contrast (E), read-only Canvas-UAF lane draw comparison (F). Offline-checked 2026-12-05 (HTML parse, extracted-script `node --check`, builder assertions in Node); CRASH_CLASS MODERATE. Audit: `findings/PROBE_AUDIT_P565_P569_APNG_2026-12-05.md`. Success criterion per `findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md` (repeatable absolute qwords across fresh boots, absent in controls). (2026-12-05) |
| 1199a–c | `fault_oracle_kaslr` | OK | **Kernel image base + slide measured per boot** from the user-fault status words (no syscall, no pointer). Lower/upper half sweep + 4KB edge resolution. Presence, not a read. See `findings/FAULT_ORACLE_KASLR_14_10.md`. (2026-11-04) |
| 1199d–q | `spectre_v1_campaign` | DONE — **DEAD END** | Cache timer works (1199m: cold/warm 1.9x), kernel cache footprint measurable (1199n: ~2.8 ticks/syscall), but **no observable speculative channel** across OOB-sysent (1199o), deep-OOB sysent range (1199p), or fd-table lookup (1199q). Mitigation vs channelless window is not separable by this instrument (cobrajet302gt review). Zenbleed: 0 `vzeroupper` in eboot (wrong binary); the kernel-image scan on the retained 13.60 capture finds 0 hits of `C5 FC 77`, corroborating pending a 14.10-image scan. Verdict: `findings/SPECTRE_KREAD_CAMPAIGN_VERDICT_2026-11-06.md`. (2026-11-05) |
| 1300a | `kread_survey` | DONE — **DEAD END** | 660 dynlib_get_info2 answers 3 handles (userland only, kp=0); 547 on kernel VA -1 (both stub page and measured image base); 656 after debug_init -1 (h0-5); 647/623/641/642/611/613/615 all -1. Zero kernel pointers. (2026-11-05) |
| 1300b | `dlsym_real_handles` | DONE — **DEAD END** | 659 get_list2 returns 3 handles (eboot, libSceFios2, libc); 660 resolves all three (userland segments); **591 dynlib_dlsym resolves 0/72 symbols with real handles** — not merely name-blocklisted, resolves nothing from a game process. Zero kernel pointers. (2026-11-05) |
| p664 | `fontface_fullwindow_swap` | DONE — **timer hypothesis refuted** | display:swap (block=0/swap=∞, CSSFontFace.cpp:546-568): 8 loads R0 hit=lane2, dump static, R1 beacon never escaped — same death as auto; timer never arms in local() flow (pump arms+stops synchronously, `setStatus(Success)`→`stop()` :622-625). `beacons_0fb77885`. (2026-11-11) |
| p665 | `r1death_bisect_substeps` | DONE | S1-S6 substep beacons: all fired r1/r2; R1=MISS (structural parity, NOT XHR interference — S5 fires pre-free, S6 post-spray; p663 baseline missed R1 29/29 with zero beacons); R2 silent death. Two clusters: death lands ~150ms post engine write. `beacons_30051b11`. (2026-11-11) |
| p666 | `batch_forensics_variants` | DONE — **laws 4-5 established** | Route-based variants (PS5 browser drops URL hash): #sp24 death-in-R1-window 9/9; **#nosp survived R0+R1 complete** (gf=0→1) then died R2 ⇒ stale writes into freed-unreused memory harmless ≥2 rounds; spray accelerates death by exactly one round. `beacons_d8faf68b`/`beacons_ec2486dc`. (2026-11-11) |
| p667 | `keepspray_alive` | DONE — **freed-backing-store hypothesis DEAD** | `__sprayAlive` (never drop lanes): identical R1-window death as sp24 — keeping buffers alive changed nothing. Killer is slot-content/structural, not buffer lifetime. `beacons_98f166b5`. (2026-11-11) |
| p668 | `benign_forge_zero_size_skip` | DONE — **BREAKTHROUGH: first multi-round forge** | /size (float-only seed @+0x44 m_sizeAdjust): 9/9 loads R0 hit=1 rc=1 (engine re-ref proof on zeroed buffer) → R1 MISS gf=1 → **R1LATE ALIVE** → death R2 — first R1 beacon escape ever with spray active. /zero died R1 12/12 (different WebProcess gen — confound documented); /skip null-table oracle consistent. Old +0x08 lane-id seed = the historical R1 killer. `beacons_15d69ac8`. (2026-11-11) |
| p669 | `opcount_clamp` | DONE — **amortizedCleanup hypothesis DEAD** | OBS: opc=0 rc=1 st=0 Tsame=y across r0-r1; clamp never fired (opCount never incremented — no WeakHashSet iteration touches the forged object). R2 killer only READS the object; engine writes it exactly once at reclaim-setup (T/W/rc). `beacons_eff19147`. (2026-11-11) |
| p670 | `nulltable` | DONE — **table is dual-use; never null +0x58** | m_table=0 at LATE: death PRE-R1 9/9 (earlier than p669's R2) — intact dangling table kept teardown reads alive; null table = earlier null-deref death. `beacons_76a07991`. (2026-11-11) |
| p671 | `rcinflate_0x7FFFFFF0` | DONE — pre-R1 death | rc=0x7FFFFFF0 at LATE (destructor blocker verified in source: RefCounted.h:129-144/:187-192): death PRE-R1 like p670. Optimistic (rc live control) vs pessimistic (any LATE write kills) left to p672. `beacons_d6d8c262`. (2026-11-11) |
| p672 | `rcsweep_rc2` | DONE — **LAW: any LATE-window write kills** | rc=2 (destructor-blocking "normal" value): death PRE-R1 9/9 ⇒ pessimistic reading confirmed — ANY post-LATE write to the hit lane in +3500..+3900 window kills, value irrelevant. p669 (no writes) = best base; next = spray-time seed. Also logged 6th first-gen anchor T=0x10001cb0d0. `beacons_69487766`. (2026-11-11) |
| p673 | `groom_series` | DONE — **law #8: reclaim fully deterministic** | 10/10 loads identical: R0 hit=lane 1 ALWAYS, T constant per generation (0x10001ca9a0), rc=1, only owner=r0 lane=1 stamped (R1 parity-misses, R2 death eats the window). Multi-round lane dataset BLOCKED by R2 death — survival needed first. `beacons_034835cf`. (2026-11-11) |
| p674 | `spraytime_rcseed` | DONE — rc==2 lethal even at spray time | Seed rc=1 (engine +1 ⇒ 2 post-reclaim, R0 hit confirmed rc=2): death PRE-R1 — same window as LATE-write probes ⇒ rc==2 specifically lethal (no refCount guard found in source; Sony fork or timing). Law: rc=2 forbidden value. `beacons_d6d8c262` lineage. (2026-11-11) |
| p675 | `status_seed_st4` | DONE — **law #9: st=4 = reclaim OFF switch** | Seed +0x82=4: ZERO hits across all loads, pages survived R0..R5+ (project record), getters fired every round — Failure status diverts engine BEFORE reclaim-setup (fontFace() continue :466-467, pump early-return :645-647). No T, no rc ref, no forge, no killer. `beacons_343d9f12`. (2026-11-11) |
| p676 | `selective_forge_v1` | DONE | All lanes st=4 except clean target (lane 1): R0 hit TARGET + haze never touched — selective reclaim works. Base for p676b corridor narrowing. (2026-11-11) |
| p676b | `haze5_corridor` | DONE — **STABLE FORGE ACHIEVED (law #10)** | Clean corridor 0..4 + haze ≥5: **first FULL 8-round survival WITH active R0 forge+leak in project history** (2 complete loads ALIVE end-r8-selective, T=0x10001cb0d0, rc=1, R1-R7 MISS alive, haze never touched). Trade-off: no multi-hit (corridor too narrow for parity). `beacons_b03dd4fe`. (2026-11-11) |
| p677-h8 | `haze8` | DONE — threshold sweep | Corridor 0..7: ~12 loads, R0 hit always (first-gen T), R1 MISS alive past R1LATE, NO R2 hit — survival kept, parity not. `beacons_f152381c`. (2026-11-11) |
| p677-h10 | `haze10` | DONE — threshold sweep | Corridor 0..9: 9 clean loads, R0 hit always with NEW-generation anchors 0x10008a4010/0x10008a8010/0x10008ac010, R1 miss alive, NO R2 hit. New-gen anchor band 0x10008a0010-0x10008ac010 mapped. `beacons_294387f5`. (2026-11-11) |
| p677-h12 | `haze12` | DONE — threshold sweep (fragile) | Corridor 0..11: ~35 STARTs, loads die at R2 (fast reloads); R0 hit + R1 miss alive when beacons fire; no confirmed R2 hit in grep. Verdict with h5/h8/h10: **law #11 — survival-vs-parity is a continuous trade-off in static haze; no magic threshold. Unblock = dynamic corridor (per-round spray-time seeding).** `beacons_0bf6bd98`. (2026-11-11) |

| p678 | multihit r3 80ms (sem névoa) | R0 19/24 hits, R1 escapa, morte pré-R2 — cadência não é o killer |
| p678b | multihit slow 3750ms | R0 10/12, morte PRÉ-R1 — 2ª trigger mata independente de cadência |
| p679 | double-corridor haze>=12 | R1 vivo em todas, R2 morte janela — névoa ponta segura trigger 2 |
| p680 | dynamic corridor 5r | ALIVE end-r8, R2-R7 todos MISS — espaço dinâmico varrido |
| p681 | partial-keep | R1/R2 MISS — freelist não é o bloqueio |
| p682 | W-vector | W ilha 0x10007e6xxx span 0x3F0, session-stable — MELHOR ÂNCORA |
| p683 | timerfire data: | gf=-1 (async mata getter) — híbrido: forge ok, st82=0 (nunca Loading) |
| p684 | realfont woff2 válida | st82=0 persiste com fonte válida async — timer gadget MORTO |
| p685 | variantseed W-prev | **SEED 64-BIT NOSSO VIVO NO DUMP COM ENGINE WRITES** — fundação gadget #1 |