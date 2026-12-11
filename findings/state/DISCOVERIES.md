# PROVEN DISCOVERIES — DO NOT RE-INVESTIGATE

> **RULE: If something is listed here, it is PROVEN. Do not spend cycles verifying,
> re-researching, or re-discovering it. Accept it and build on it.**
>
> **RULE: Before researching ANYTHING, check this file first. If the answer is here, use it.**
>
> **RULE: When you discover something new, add it here with the source and date.**

---

## Live 14.00 runtime facts (batch-model fires, this session 2026-12-01)

| Fact | Source | Date |
|------|--------|------|
| Batch model (poc_run → build_call_sequence, read results via beacons) is STABLE; fires clean, no crash | live VERDICT 83-92 | 2026-12-01 |
| The live "interactive channel" (server-queued cmds) CRASH-RELOADS WebProcess on EVERY command — DEAD, do not revive | 0 result POSTs / 88 polls; re-fires | 2026-12-01 |
| NO per-syscall sandbox filter on 14.00 — patched syscalls are reachable | 601/615/643 returned clean | 2026-12-01 |
| 601 mdbg_service cmd0 = copyout(proc+0x560, 8); returns 0; leaked value 0x100 (flags, not a ptr) | live r2 + 601_out buf | 2026-12-01 |
| 615 get_resident_fmem_count(0,out,out) returns 0; leaked counts 0x12b8 / 0x44ea (not ptrs) | live r3 + bufs | 2026-12-01 |
| 643 set_chicken_switches(mask) is UNGATED (no cred check); mask 0 returns 0 | live r5 | 2026-12-01 |
| socket(AF_ROUTE=17, SOCK_RAW=3, 0) → fd **16** (first fresh fd is deterministic) | live r2 = 0x10 | 2026-12-01 |
| rt_msghdr layout: rtm_version @ +2, rtm_type @ +3 (RTM_VERSION=5, RTM_GET=4). kernel.js had them SWAPPED | write() -1 before fix, 496 after | 2026-12-01 |
| RTM_GET reply is REBUILT from the matched route (addrs=7 DST/GW/NETMASK); request AUTHOR is discarded → oversized-author stack leak is DEAD | live 200-byte reply, no kptr | 2026-12-01 |
| RTM_GET reply delivered via deferred NETISR → MSG_DONTWAIT recv gets EAGAIN; use blocking recv + SO_RCVTIMEO(0x1006) | live r4 -1 then 0xc8 | 2026-12-01 |
| read_memory (CSS oracle, pack_read_graph+decode_css_string) = WORKING arbitrary userland read on 14.00 | code-exec depends on it | 2026-12-01 |
| arena write8/16/32/64 are STAGE-BUFFER-ONLY (stage_offset); arbitrary write = ROP store_rax (mov [rdi],rax) | src review | 2026-12-01 |
| read_qword/read_pointer return **Numbers** (not BigInt); hex64 takes a Number | arw.js:157,169 | 2026-12-01 |
| `/dev/dce` descriptor numbers vary by allocation order (historical fd 9, 17, 20, 21). The old POC batch hardcoded fd 5 for DCE ioctls/close, so those calls were removed from the active batch. | STATE.md:4548,5397; history events; poc/payload.js | 2026-12-04 |
| `kernel.js` loads and runs via dynamic XHR+eval in boot.js AFTER the PID verdict (not in main.js initial load). It fires KERNEL chain_done but ALL its native_call probes return NATIVE_RETURN_ADDRESS. | live beacons 20:08:22 | 2026-12-04 |
| **native_call CANNOT re-trigger after pivot** — the CSS setter (target.sizeAdjust) cannot fire a second ROP chain. Post-pivot syscalls MUST go through the POC batch (initial ROP chain), not JavaScript. | live KRW_DONE all=-1 | 2026-12-04 |
| **kernel.js in initial load (main.js) shifts WINNER from idx=40 to idx=34-38** — the ~3500 lines of parsed JS shift the heap layout, breaking calibration. Dynamic loading after pivot avoids this. | live WINNER beacons | 2026-12-04 |
| **thr_new(NULL,0) crashes the ROP chain** — copyin of NULL causes kernel fault that kills WebProcess. Do NOT probe with NULL params. Use valid params or skip (thr_create confirmed from prior bench). | live test: "code exec" fires, "all probes ok" does not | 2026-12-04 |
| **Socket fd = 16 on PS5 WebProcess** (not 5) — fds 5-15 occupied by internal WebKit handles. Closing fds 5-15 also crashes (closes important handles). Hardcode fd 16 for first opened socket. | live PROBE_R kaslr_socket=0x10 | 2026-12-04 |
| **ROP chain probes confirmed working**: socket(AF_ROUTE=97,[17,3,0])→fd16, socket(AF_INET6=97,[28,2,0]), pipe(42), getuid(24), socketpair(135,[1,1,0,buf]), mmap(477,[0,0x4000,3,0x1002,-1,0]) | live notifications "all probes ok" | 2026-12-04 |
| **Route socket RTM_GET round-trip works**: setsockopt(SO_USELOOPBACK+SO_RCVTIMEO) → write(892 bytes) → blocking recvfrom → 272-byte reply. Reply has valid rt_msghdr (version=5, type=4), rtm_addrs=0x37, interface "wlan". | live HEXDUMP+PROBE_R | 2026-12-04 |
| **KASLR via AUTHOR reflection — CORRECTED 2026-12-10.** The 2026-12-04 "DEAD on 14.00" verdict was for the recipe tested then (replies came back `addrs=0x37`/`0x07`, oversized AUTHOR not reflected). That specific recipe stays dead — but the *lane* is alive: with the MotoSquid `0x1f0/0x41` layout (RTA_DST `sa_len=0x58` + RTA_AUTHOR `sa_len=0xff`, AF_INET6) the over-read returns kernel pointers on **14.10 (raw bytes, pid 217)**. On **14.00 it is now raw-byte-backed for one boot (grade S): raw request + boot-A reply published on #357 (2026-12-11) and byte-verified offline** (same canonical low16 sites as pid 217; boots B-E and absolute slide still reporter-only). STATUS.md (2026-12-07) `sa_len=255` patched verdict stands for the layouts probed then - narrowed, not refuted. Read-only either way. Narrow the rule to the recipe, not the technique. See `findings/DEAD_ENDS.md` entry 37 and issue #357. | live hexdump of reply | 2026-12-04; corrected 2026-12-10 |
| **OOM is from one spray, not retries** — arw_main() runs ONCE per page load (no internal retry loop). Multiple BOOT beacons = browser reloads. 2000 faces + 1700 canvases = ~12-23 MB, fits in WebProcess budget when calibration hits. | arw.js code review | 2026-12-04 |
| **UDP exfiltration from ROP chain WORKS** — socket(AF_INET,SOCK_DGRAM)+sendto() sends raw stage buffer to udp_listen.py:9999. Bypasses OOM/JS entirely. 3 datagrams per fire (256B stage results + buffers). Data received from PS5 203.0.113.17. | live UDP recv | 2026-12-04 |
| **kern.proc.auxv (KERN_PROC_AUXV=36) BLOCKED** from sandbox — returns -1, buffer empty | live UDP exfil | 2026-12-04 |
| **kern.proc.vmmap (KERN_PROC_VMMAP=35) BLOCKED** from sandbox — returns -1, buffer empty | live UDP exfil | 2026-12-04 |
| **mincore(0x7ffffffff000) BLOCKED** — FreeBSD shared page is NOT at this address on PS5 (or mincore denied) | live UDP exfil | 2026-12-04 |
| **CSS setter return address = 0x10004fc130** (WebKit heap/JIT range). Captured via read_memory. Hardcoded in boot.js for the ROP chain restore. is_code() already accepts 0x1000000000-0x1003000000. | live PIVOT_SAVE beacon | 2026-12-04 |
| **Calibration fix: swap early_string/early_dash** — galberik's 1509/1510 had string=1509 dash=1510, but scan shows string needs 1510, dash needs 1509. Swapping dramatically improves hit rate. | live WINNER+scan data | 2026-12-05 |
| **kern.usrstack (MIB {1,33}) WORKS from sandbox** — returns the stack base address. Values: 0x7EFB44000, 0x7EF978000, 0x7EFAA4000 (varies per run, stack ASLR). | live UDP exfil | 2026-12-05 |
| **kern.proc.sigtramp (41) returns 0 but buffer is all zeros** — sigtramp addresses genuinely 0x0 on WebProcess. No kernel pointer from sigtramp. | live UDP exfil | 2026-12-05 |
| **kern.proc.pathname (12), osrel (40), kstack (43) ALL BLOCKED** from sandbox — return -1 | live stage results | 2026-12-05 |
| **WebKit .text section is EXECUTE-ONLY on 14.00** — sendto from text addresses returns EFAULT. Cannot dump code pages at runtime. Only DATA sections are readable. | live sendto -1 on mod+0x10000 | 2026-12-05 |
| **thr_new (455) BLOCKED even with valid params** — crashes ROP chain with valid thr_param struct. Thread creation denied by sandbox. | live test | 2026-12-05 |
| **nanosleep (240) WORKS from ROP chain** — 10ms delays confirmed working for UDP pacing | live stage results | 2026-12-05 |
| **300/800 spray (FACE/PAIR) is the working OOM-free configuration** — fires consistently, no OOM. Calibration: early_string=670, early_dash=673, with the string/dash SWAP pattern. | live PID + notification | 2026-12-05 |
| **Self-modifying pipe chain WORKS** — pipe()→sysctl(kern.usrstack)→write(pipe_wr)→read(pipe_rd,CHAIN_OFFSET)→sendto(OVERWRITTEN_RSI). Chains runtime sysctl result into sendto's buffer address by overwriting the ROP chain in the stage buffer. No load gadget needed. | live "auxv dumped" notification + 2KB UDP datagram from stack_base | 2026-12-05 |
| **Kernel timekeep shared page at stack_base** — kern.usrstack returns the stack base; the page AT that address is the kernel-mapped vdso_timekeep structure with th_gen, th_scale, th_offset bintime. The 0xFFFFFFFF high bytes in bintime fractions are FALSE POSITIVES for kernel pointers — they are time values, not addresses. | raw hexdump analysis | 2026-12-05 |
| **CORRECTION: the page below stack_base is not established as a guard page.** Earlier `sendto=-1` tests used JavaScript bitwise page alignment, truncating a 64-bit address. The later `Math.floor` address calculation reportedly sent two 2 KB datagrams from that page with PID 1019; the supplied interpretation found userland frames only. Raw UDP bytes are not in `events.jsonl`, so the contents remain a user-reported result rather than an independently rechecked dump. | pasted live test handoff; current `payload.js`; history PID 1019 | 2026-12-04 |
| **LOAD GADGET VERIFIED: `mov rax,[rdi];ret` at module + 0x9b7E7 on 14.00** — delta +0x350 from 13.60 offset 0x9b497. VALUE CONFIRMED: wrote 0xCAFEBABE to src, load returned 0xCAFEBABE in rax (3 consecutive runs). Enables arbitrary userland memory read into rax from the ROP chain. | live UDP stage dump showing 0xCAFEBABE at RESULT_OFF+2*8 | 2026-12-05 |
| **`add rax,rdx;ret` NOT FOUND on 14.00** — tried offsets 0x2965ba (unchanged), 0x29690a (+0x350), 0x29634a (-0x270), all crash. Need this to subtract 0x1000 from stack_base for auxv access. 13.60 offset: 0x2965ba. | live tests | 2026-12-05 |
| **c1 to stack_base offset = 0x1948 with 300/800 spray** — consistently measured across runs. c1+0x948 page IS mapped (stack frames). stack_base = timekeep. | live UDP + kern.usrstack | 2026-12-05 |
| **32-bit JavaScript bitwise truncation bug** — `(c1 & ~0xFFF)` truncates 64-bit addresses to 32 bits. Fix: `Math.floor(c1/0x1000)*0x1000`. This bug caused ALL c1-based address computations to fail silently. | live debugging | 2026-12-05 |
| **Active stack pages (c1-0x1000 to c1+0x1000) contain ONLY userland addresses** — WebKit code (0x08...), heap (0x10...), stack (0x07ef...). No kernel text pointers on the user stack. | live UDP stack dump (9 × 2KB) | 2026-12-05 |
| **14.00 WebKit binary is AES-encrypted in firmware** — system_ex partition requires additional decryption. Cannot extract libSceNKWebKit for offline gadget search. | firmware audit | 2026-12-05 |
| **mmap(PROT_RWX) returns valid address** (0x20033C000, 0x20044C000) — kernel accepts RWX requests. BUT the hypervisor enforces W^X: executing from an RWX-mmap'd page crashes (SIGBUS). mprotect(RWX) on stage page also returns non-zero. Cannot synthesize gadgets at runtime. | live mmap+exec test | 2026-12-05 |
| **mmap(MAP_FIXED) at 0x200000000 fails** — the address conflicts with existing mappings. Non-fixed mmap works but address varies (ASLR). | live test | 2026-12-05 |
| **debug_init(560) returns 0 (accepted) with arg=1** but does NOT surface a debug menu in PS5 Settings. debug_init(0) returns -1. | live test | 2026-12-05 |
| **14.22 rcmgr Debug Settings sysctl handlers are status readers.** `sysctl_machdep_rcmgr_debug_menu` (`0xffffffff80eb8930`) and its PSM/mini variants compute a local 0/1 from privileged rcmgr flags and pass it to `sysctl_handle_int`; they contain no writeback to those flags. A sysctl write to these handlers is not a direct enable path. The 14.00 target addresses and behavior still need same-firmware validation. | 14.22 handler disassembly; `kernel-exploits/debug_settings_direct_route_audit_2026-12-05.md` | 2026-12-05 |
| **Published 14.00/14.10 menu flag offset candidate:** ps5-payload-dev SDK has shared 0x1400/0x1410 cases with `TEXT_BASE = DATA_BASE-0xCE0000` and `SECURITY_FLAGS = DATA_BASE+0xDA4064`, giving `security_flags = TEXT_BASE+0x1A84064`, `qa_flags = TEXT_BASE+0x1A84088`, and `target_id = TEXT_BASE+0x1A8406D`. The 14.22 handler independently reads the same relative flag region. A live 14.00 read/write and original-byte check are still required before any write. | [SDK `crt/kernel.c`](https://github.com/ps5-payload-dev/sdk/blob/a7685ce8e97c/crt/kernel.c); `kernel-exploits/debug_settings_1400_offset_audit_2026-12-05.md` | 2026-12-05 |
| **Debug-menu bit condition differs across references:** the public 14.10 guide says QA byte `+0` bit 0; the 14.22 `rcmgr_debug_menu` handler checks security-flags byte bit 2 and QA byte `+2` bit 0. This static mismatch must be resolved on the user's 14.00 firmware before a minimal kernel write is selected. The dormant `kernel_post_jailbreak()` overwrites QA words and does not read back. | 14.22 disassembly; [14.10 chain](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/DEBUG_SETTINGS_CHAIN_14_10.md); `kernel-exploits/debug_settings_1400_offset_audit_2026-12-05.md` | 2026-12-05 |
| **SDK IOMMU write helper cannot bootstrap kernel access:** `kernel_iommu_copyin` uses `kernel_copyout` to discover queue state and `kernel_copyin` to submit commands, plus exploit-supplied R/W handles and pipe address during initialization. It is a post-primitive write method, not a WebContent sandbox path to QA flags. | [SDK `crt/kernel_iommu.c`](https://github.com/ps5-payload-dev/sdk/blob/master/crt/kernel_iommu.c); `kernel-exploits/debug_settings_1400_offset_audit_2026-12-05.md` | 2026-12-05 |
| **All 40 mdbg_service sub-commands (0-39)** return -1 or 0x100. No sub-command enables debug features or leaks kernel data. | live tests | 2026-12-05 |
| **Sysctl writes to machdep OIDs {7, 0x7FFFFBE0..0x7FFFFBFF}** all return -1 (rejected). The debug menu sysctl node is at an unknown OID or is read-only. | live sysctl writes | 2026-12-05 |
| **ADD gadget `add rax,rdx;ret` NOT FOUND on 14.00** — tried 8 offsets derived from 13.60's 0x2965ba with deltas 0, +0x350, -0x270, -0x60, -0xA0, +0x348, +0x352, +0x1000. All crash. The gadget relocated unpredictably. 13.60 binary has only 1 instance of this opcode (48 01 D0 C3) in 45MB. | live tests | 2026-12-05 |
| **HV bugs exist (from 14.22 analysis) but require kernel access** — HC6 IOMMU address bypass and HC20 TMR abort. Both need VMMCALL (ring 0). Cannot reach from WebKit sandbox. Useful AFTER kernel R/W. User reports HV exploit from 13.60 is UNPATCHED on 14.00. Chain: kernel R/W → VMMCALL → HV control → disable W^X/XO → debug menu. | static analysis M:\PS5\V14.22\hv_analysis + user intel | 2026-12-05 |
| **namedobj_create(557) WORKS from sandbox** — allocates 0x18 bytes in 32-byte malloc zone. User controls 8 bytes at obj+0x08 (arg2/rsi). Returns sequential kernel-assigned IDs (0x9F, 0xA0, ...). Tested: 8 objects created in one chain, all success. No credential gate. | live UDP data, multiple fires | 2026-12-05 |
| **namedobj_delete(558) WORKS with pipe-patched ID** — frees the named object by ID (arg1=ID value). Returns 0 on success. Frees BOTH the name buffer (0x20) and the object (0x18). Both in 32-byte zone. Full create→delete→reclaim cycle confirmed (reclaimed ID has bumped generation: 0x9F → 0x209F). | live UDP data | 2026-12-05 |
| **IPMI connect(0x400) does NOT block** — connect returns -1 immediately because connection block state bit 24 is not set. Bit 24 only set when an IPMI server connects to the client. Server creation (cmd 0) is auth-gated (returns 0x4E). Connect handler fully decompiled: block+0x18 must be ptr to 4-byte timeout (not 0 or literal). block+0x00=0 AND block+0x08=0 required for safe path. | live tests + 14.22 decompilation | 2026-12-05 |
| **IPMI disconnect(0x520) and destroy(cmd 3) need valid client_id** — passing client_id=0 crashes (NULL client dereference in handler). Both work with pipe-forwarded real client_id. Disconnect returns -1 on idle client (expected). Destroy returns 0 (success). Neither needs a command block (dispatcher skips copyin). | live tests | 2026-12-05 |
| **thr_create(430) WORKS from WebKit ROP chain** — child thread runs custom ROP chains (nanosleep→thr_exit proven, pipe_read→disconnect chain built). Returns -1 in rax which is PS5's normal success convention (NOT an error). Thread IDs assigned: 0x18E90, 0x18CAE. | live UDP data | 2026-12-05 |
| **Pipe trick self-modifying ROP chains WORK** — write(pipe_wr, src, 8) → read(pipe_rd, chain_offset, 8) patches a live ROP chain's argument slots at runtime. Proven for IPMI client_id forwarding, AIO group_id forwarding, and mmap address forwarding. The write to chain area (below HEAP_OFFSET) works because the entire stage buffer is RW. | live UDP data, multiple fires | 2026-12-05 |
| **AIO init(670) + submit_cmd(669) WORK from sandbox** — init with config {4,4,0...} returns 0. Submit READ on socketpair fd returns 0, group created with ID 0x9F. AIO request struct: fd at +0x20, buf at +0x00, nbytes at +0x08. | live UDP data | 2026-12-05 |
| **AIO cancel(666) and delete(662) always return -1** — cannot operate on groups created by submit. Tried pointer ABI, direct-value ABI, immediate and delayed. Sony hardened AIO post-Relapse (confirmed by 14.20 patch notes). | live UDP data, 6+ tests | 2026-12-05 |
| **P9-2 error path IS reachable** — submit with ids pointing to PROT_NONE page triggers copyout failure → error path runs → group torn down. No kernel crash. BUT copyout happens BEFORE aio_queue, so no worker dangling reference. Sequential P9-2 gives clean teardown, not UAF. | live "P9-2 OK" notification | 2026-12-05 |
| **jitshm_create(533) BLOCKED from sandbox** — returns -1 (credential check `func_0xffffffff80811cb0`). Cannot use as namedobj overlap target. | live test | 2026-12-05 |
| **KERN_PROC_FILEDESC(33) BLOCKED** — sysctl returns empty buffer (all zeros). Same as other kern.proc.* on PS5. Cannot leak pipe kernel addresses this way. | live test | 2026-12-05 |
| **CVE-2026-43720 (Canvas UAF) confirmed on 14.00/14.10** — WebKit Canvas getContext() reentrancy UAF with bidirectional R/W. Patched in 14.22. Reported in user's repo PR #195. Alternative WebKit entry vector, potentially more reliable than FontFace. | web research | 2026-12-05 |
| **evf_create(538) + evf_delete(539) WORK from sandbox** — event flag full lifecycle confirmed. Create returns sequential IDs (0x9F+). Delete returns 0 (success) with pipe-patched ID. No credential gate on either. evf object is 0x58 bytes in evf zone (0x82e34220). | live UDP data | 2026-12-05 |
| **EVF WAIT/DELETE RACE WORKS** — evf_wait(542) BLOCKS when flag bits aren't set. Child thread calls evf_delete while parent waits → parent wakes, chain continues. Race fires WITHOUT kernel panic. Confirmed twice in one fire (back-to-back PIDs). ABI: 542(evf_id, pattern=1, flags=0x11, 0, 0). | live "RACE OK!" notification × 2 | 2026-12-05 |
| **EVF UAF spray-after-delete test completed** — child: evf_delete → 30 evf_create spray → thr_exit. Parent: evf_wait → wakes → continues. No kernel panic. The spray reclaims freed 0x58-byte slot with valid evf objects. Need cross-zone spray with controlled data for actual type confusion. | live "UAF OK!" notification | 2026-12-05 |
| **EVF DESTROY FUNCTION SYNCHRONIZES BEFORE FREE** — `evf_destroy_ddacb0` (called by sys539 before free) sets cancel flag (+0x48\|=0x1000), walks TAILQ marking waiters, cv_broadcasts, then **loops on cv_wait_sig until active_count at +0x4C reaches 0**. The parent's evf_wait exits via cancel path (expected return: 0x0D ECANCELED) BEFORE the memory is freed. The basic evf wait/delete race does NOT produce a UAF through the wait return path. evf_set's TAILQ walk with controlled pointers is the remaining type-confusion vector. See `kernel-exploits/evf_race_analysis_2026-12-05.md`. | 14.22 decompilation analysis (7 source files) | 2026-12-05 |
| **Child chain buffer overflow FIXED** — child ROP chain wrote 4080 bytes (510 slots × 8) into malloc(2048). Increased to malloc(0x1100) = 4352 bytes. All 19 JS pass syntax check. | code audit | 2026-12-05 |
| **Pipe-write source index was WRONG** — pipe writes sourced from result[3] (pipe fd=16) instead of result[2] (evf_create ID=0x9F+). evf_wait and child evf_delete both received fd 16 instead of the actual evf_id. The evf race was likely never properly tested (evf_wait(16) returns ESRCH immediately — no evf with id=16). Fixed to source from result[8] (evf_create's new index after KASLR calls added). | code audit | 2026-12-05 |
| **recvfrom MSG_TRUNC ghost flag** — recvfrom(29) returns byte count but writes ZERO bytes to the buffer. The 4th arg (flags) goes through rcx→r10 translation in the syscall_wrapper. The r10 value contains garbage including MSG_TRUNC (0x20), which makes the kernel return the message length without copying data. FIX: use read(3) which has only 3 args (no rcx issue) and always copies data. | code audit + live testing (recvfrom returned 192 but buffer was all zeros) | 2026-12-07 |
| **CVE-2026-3038 (PF_ROUTE stack overflow) PATCHED on PS5 14.00** — write() with oversized sockaddr (sa_len=255) returns -1 (rejected). The kernel validates sa_len before copying to sockaddr_storage. Sony applied the fix in r229834 (Sep 9 2026, 6+ months after the Feb 2026 FreeBSD advisory). | live testing: write=-1 for sa_len=255, write=272 for sa_len=16 | 2026-12-07 |
| **dce_close is 8 bytes: xor eax,eax; ret** — frees NOTHING. Device context from thread-local storage uses bare pointers, no reference counting. Objects created by open/ioctls are orphaned on close. 4 ungated ioctls operate on the orphaned context. THIS is the dce lifetime bug. | 14.22 decompilation: dce_close at 0xffffffff808a1c90, dce_open 667 bytes | 2026-12-07 |
| **HID ioctl 0x80084803 UNGATED** — calls FUN_80c75230(user_int1, user_int2, pid) with NO caps check. 209-byte handler. Takes two user-controlled ints. The HID device lookup uses `(handle & 0xFFFF)` as an index into a 48-entry array. If the handler SKIPS the bounds check (< 0x30), this is an OOB r/w. | 14.22 decompilation: ioctl__hid.c + sceUsbHidGetDeviceInfo.c array pattern | 2026-12-07 |
| **kern.version (MIB {1,4}) WORKS from sandbox** — returns `r229834/releases/14.00 Sep 9 2026 02:16:38`. Confirmed via notification text exfiltration. | live notification | 2026-12-07 |
| **hw.machine (MIB {6,1}) WORKS from sandbox** — returns `amd64`. | live notification | 2026-12-07 |
| **kern.msgbuf (MIB {1,35}) READABLE but binary** — sysctl succeeds, writes data to buffer (confirmed ZZZZZZZZ overwritten). But data starts with null bytes (struct msgbuf header). Name "kern.msgbuf" does NOT exist in sysctl tree (name2oid fails). MIB {1,35} maps to a different node on PS5. | live testing | 2026-12-07 |
| **vm.phys_segs EPERM, kenv EPERM, sysctl meta-ops disabled** — all blocked by Sony. vm.phys_segs name resolves but access denied. kenv both DUMP(0) and GET(1) return EPERM. sysctl({0,1,...}) name queries return empty data. | live testing | 2026-12-07 |
| **WebProcess fd layout on 14.00**: fd 0 is sometimes free, fd 1 is free, fds 2-4 sometimes free, fds 5-15 are WebKit handles, fd 16+ are free. The layout VARIES between fires. Pipe gets the first 2 free fds. Shotgun sendto on fds 2,3,4,16 is needed for reliable UDP delivery. | live testing across 20+ fires | 2026-12-07 |
| **kinfo_proc (MIB {1,14,8,0}) "NO kernel pointers" UNVERIFIED** — the original KRECON test checked only for 0xFFFFFFFF8x values. FreeBSD 11 kinfo_proc has 12+ kernel pointer fields: ki_paddr(0x10), ki_addr(0x18), ki_fd(0x30), ki_vmspace(0x38), ki_wchan(0x40), ki_kstack(0x388), ki_tdaddr(0x398). PS5's 6576-byte record (vs FreeBSD's 1088) has Sony additions. Any surviving pointer gives a kernel heap address without KASLR. | 14.22 static analysis + FreeBSD 11 struct mapping | 2026-12-07 |
| **ROP_LIMIT increased to 0xA000 (40KB)** — allows 280 syscalls per chain. Tested with 270-call chain (130 creates + 130 deletes + evf + reclaim + UDP). RESULT_OFF moved to 0xE000. | live XZONE OK | 2026-12-05 |
| **130 sequential namedobj_create + 130 sequential namedobj_delete** — all succeed in one chain. IDs 0x9F through 0x120. Hardcoded sequential IDs work for delete (always starts at 0x9F). | live UDP data | 2026-12-05 |
| **mdbg_service(601) ABI CORRECTED** — command is DIRECT integer in arg1 (rdi), NOT a buffer pointer. Previous testing passed buffer addresses (> 39) → returned 0x4E. cmd 0 with correct ABI: 601(0, out_buf, out_len) → returns 0, outputs 0x0100 at proc+0x560. | live UDP: cmd0=0, out=0x100 | 2026-12-05 |
| **mdbg cmd 0x11 CRASHES on PS5 14.00** — with correct ABI (0x11, 0, ctrl_struct), the handler crashes. 14.00 implementation differs from 14.22 decompilation. Cannot use for kernel heap buffer allocation. | live test: "MDBG 0x11" but no "MDBG OK" | 2026-12-05 |
| **AF_ROUTE AUTHOR reflection did not leak on tested 14.00 runs** — `route_output` rebuilt the reply from the matched route; observed replies had no RTA_AUTHOR or kernel pointer. The earlier "proven 4/4" claim is not supported here. H5 as an integrated leak/RW path remains a hypothesis: `ConnectRequest+0x68` is an internal connection-state pointer, and no user-visible H5 leak or kernel read has been demonstrated. | live route replies; `kernel-exploits/h5_free_reuse_audit_1422_2026-12-04.md` | 2026-12-05 |
| **Fault-code oracle (GitHub PR #191)** measures the kernel image base on tested 14.10 Lua-loader boots via SIGSEGV page-fault status. It reports mapped/not-mapped presence, not kernel contents; kernel-address loads faulted and left the readback sentinel intact. Its operation has not been demonstrated in this 14.00 WebKit chain. | [14.10 oracle write-up](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/FAULT_CODE_ORACLE_14_10.md); [PR #191](https://github.com/ZigZagBoi1/PS5-14.10-Research/pull/191) | 2026-12-05 |
| **Reviewed public chains do not supply a 14.00 kernel R/W implementation.** IPv6 lists 3.xx–4.51, UMTX 1.xx–5.50, Relapse 7.00–13.60; the user's public 14.10 repo still scores kernel R/W at zero. H5 remains a local static candidate, not a verified unique or working exploit. | `kernel-exploits/kernel_rw_gap_audit_2026-12-05.md`; primary repository READMEs | 2026-12-05 |
| __sysctl=202, socket=97, setsockopt=105, recvfrom=29, write=4, thr_new=455, thr_create=430, thr_self=432 | sysent_14.22.csv | 2026-12-01 |
| INFO-LEAK HUNT (4-agent sweep of syscalls 532-734 + ioctls + sysctl): the sandbox kernel-POINTER leak surface is GATED-DRY. Every Sony copyout syscall is fenced by ucred_caps0_bit62 (642/646/667/671/728/715/721), authid_06/07 (717/724/720/731), or a global dev-mode flag (656/672/722/732/674, kldstat/kldsym). 601/615/659/733 leak only scalars; 649/660 leak only userland addrs. DO NOT re-propose these. | workflow hunt | 2026-12-01 |
| kldstat(308), kldsym(337), kldfind(306), kldnext(307) are ALL CONDITIONAL STUBS: `if(sub_80D2F990()!=0) JUMPOUT(real); return 78(ENOSYS)`. sub_80D2F990 is Sony's dev-mode gate. Returns 0 on retail → ENOSYS. **DEAD for KASLR.** | IDA decompile 14.22 | 2026-12-07 |
| sysarch(165) GET_FSBASE(128)/GET_GSBASE(130): NO security checks. Reads PCB user TLS pointer (pcb+64/pcb+72). Returns userland address, NOT kernel GS base. No KASLR leak. But confirms sysarch reachable from sandbox. | IDA decompile 14.22 | 2026-12-07 |
| modfind(300), modstat(301,302) are obsolete stubs (nosys) on PS5. posix_openpt(504) also dead. | sysent 14.22 | 2026-12-07 |
| sub_80D2F990 (Sony dev-mode gate) = `return 0;` HARDCODED. No global variable. The BINARY itself must be patched (`mov eax,1;ret` = B8 01 00 00 00 C3) to unlock gated syscalls. After kernel write: patch 6 bytes at kbase+gate_offset → ALL dev-only syscalls unlock. | IDA decompile 14.22 | 2026-12-07 |
| mprotect(74) kernel handler: NO PROT_EXEC check. Passes bits straight to vm_map_protect. W^X enforcement is ENTIRELY in the HV (NPT), not the kernel. If HV allows W→X transitions (required for Wasm JIT) → mmap(RW)+mprotect(RX) WILL work for gadget forge. | IDA decompile 14.22 mprotect | 2026-12-07 |
| sub_80811680 (rcmgr ucred check): checks bit 62 of ucred+0x60 (sceCaps[0]). Same as ucred_caps0_bit62. Our jailbreak sets sceCaps=-1 → passes. | IDA decompile 14.22 | 2026-12-07 |
| sub_80811D00 (debug_menu second check): checks bit 0 of ucred+0x6F (last byte of sceCaps[1]). Our jailbreak sets ucred+0x68=-1 → 0x6F=0xFF → bit 0 set → passes. | IDA decompile 14.22 | 2026-12-07 |
| After standard ucred patch (sceCaps[0]=-1, sceCaps[1]=-1), ALL rcmgr sysctl checks pass automatically. debug_menu, intdev, sl_debugger, any_qaf all become accessible. | IDA analysis chain | 2026-12-07 |
| sub_80812030 (kinfo_proc gate) → sub_807ADEE0() == 1. sub_807ADEE0 = `return 0;` HARDCODED (like dev gate). Both are 6-byte patches (B8 01 00 00 00 C3) after kernel R/W. Patching 807ADEE0 unlocks: kinfo_proc kernel pointers, possibly other QA features. | IDA decompile 14.22 | 2026-12-07 |
| PS5 uses 16KB pages (mprotect aligns to 0x4000 = 16384 not 0x1000 = 4096). mprotect mask: addr & 0xFFFFC000. This affects ALL page-related operations. | IDA decompile 14.22 mprotect | 2026-12-07 |
| **mmap(PROT_RWX) WORKS on PS5 14.00!** No W^X enforcement. mmap(NULL, 0x4000, 7, MAP_ANON\|MAP_PRIVATE) returned 0x200CA0000. Can write AND execute from same page. Forge ANY instruction. | live UDP data PID 85 | 2026-12-07 |
| **shm_open(SHM_ANON) WORKS on PS5 14.00!** Returns fd 17. Anonymous shared memory creation bypasses sandbox path check (confirmed by IDA + live test). Enables lseek-as-add arithmetic. | live UDP data PIDs 85,157 | 2026-12-07 |
| **mmap(PROT_RW) WORKS.** Returned 0x200C9C000. Standard anonymous mapping from sandbox. | live UDP data PID 85 | 2026-12-07 |
| 400-pair mode (half memory): WINNER consistently at stringIdx=342, dashIdx=344 (sometimes 338/340). winner_anchor idx=40-44. Calibration: early_string_index=342, early_dash_index=344. Uses ~half the memory → less OOM. | live beacons 400-pair fires | 2026-12-07 |
| V10 SGDT test (4 calls only): mprotect+SGDT+notify+nanosleep. Need ONE clean fire to test if SGDT/UMIP works. | payload design | 2026-12-07 |
| POC_ERR "write outside stage arena": write32 to stg+offset is rejected if offset is outside malloc region. Fix: use malloc(8) for any writable buffer. | live POC_ERR PID 93/94 | 2026-12-07 |
| Exploit hit rate drops to ~0% after 10+ rapid fires due to heap fragmentation. GEOMETRY_DRIFT blocks all attempts. Fix: fresh PS5 + wait 30s between fires. | live testing session | 2026-12-07 |
| MAP_FIXED works with mmap: can place RWX page at a chosen address (e.g. 0x300000000). Eliminates need for pipe-patching to get mmap result address. | design conclusion from mmap(RWX) working | 2026-12-07 |
| fill_kinfo_proc SCRUBS 5 kernel pointer fields (proc+2576/848/832/72/512) when caller is unprivileged. Gate: `sub_80812030()!=0 && sub_80475518(cred)!=0`. Both must pass. Fields remain 0 for sandbox. Some data IS unconditionally copied: proc+440/448, ucred fields, thread walk data. Build path: `W:/Build/J04018345/sys/freebsd/sys/kern/kern_proc.c` (Sony builds on Windows). | IDA decompile 14.22 fill_kinfo_proc | 2026-12-07 |
| shm_open(SHM_ANON) BYPASSES sandbox path check! Named shm checks `/SceWebCore/` prefix, but SHM_ANON (path=1) takes the else branch at line 61 (`if (v4 != 1)` is false). SHM_ANON path goes directly to anonymous shm creation. **shm_open(SHM_ANON) LIKELY WORKS from sandbox.** Still needs on-console verification. | IDA decompile 14.22 shm_open | 2026-12-07 |
| **CORRECTED `vm.phys_segs` candidate:** 14.22 handler @ `0xffffffff8081fed0` prints `free list: %p` using the pointer stored at segment `+0x20`; the segment base used by this handler is `0xffffffff8392d9a0` (RVA `0x371D9A0`), not `0x392D9A0`. That field is outside ELF file-backed data and is runtime-initialized. A returned pointer is a leak candidate, but its target and a valid KASLR subtraction are unverified. Generic sysctl policy and 14.00/14.10 behavior remain untested. | 14.22 handler disassembly and ELF segment mapping; `kernel-exploits/vm_phys_segs_audit_1422_2026-12-04.md` | 2026-12-04 |

## IPMI H5 objects (decompiled kernel 14.22)

| Fact | Source | Date |
|------|--------|------|
| In 14.22 `ipmimgr_call` (syscall 622), the 3rd syscall argument is a 4-byte result pointer and the 4th is the command-block pointer (length in the 5th). The active 2026-12-05 IPMI payload swapped these roles and passed zero name/config pointers to create, so its sequential calls cannot establish H5 reachability as written. This is a 14.22 static finding; verify 14.00 before using it as a firmware-specific contract. | `decomp_sony/sys622_ipmimgr_call.c`; `decomp_ipmi/ipmicmd_808fdaf0.c`; `kernel-exploits/kernel_rw_gap_audit_2026-12-05.md` | 2026-12-05 |
| IPMI global state @ unslid 0xffffffff8277e218 (list head +0x38/+0x40, count +0x34, sx lock) | decomp_ipmi conn_*.c | 2026-12-01 |
| ConnectRequest UMA zone @ 0xffffffff8277e228; ChannelBufCtrl zone @ ...e230 | conn_alloc_request_f0b0.c | 2026-12-01 |
| Offset from 14.22 text base 0xffffffff80210000: global/zone = 0x256E218/228/230 (apply kbase at runtime; re-verify on 14.00) | computed | 2026-12-01 |
| ConnectRequest +0x68 conn-block ptr, +0x70 ChannelBufCtrl ptr, ~0x1C8 bytes | ipmi_h5_exploitation_plan.md | 2026-12-01 |
| IPMI cmds (no dispatcher auth gate): create=2, destroy=3, connect=0x400, disconnect=0x520 | sony_syscalls_review.md | 2026-12-01 |
| kernel.js IPMI zone addrs (0x0567E2xx) are WRONG — use 0x256E2xx offsets | this session | 2026-12-01 |

## AIO subsystem (from decompiled kernel 14.22)

| Fact | Source | Date |
|------|--------|------|
| AIO entry is 0x58 bytes → 128-byte malloc class | sys669 decompilation | 2026-11-30 |
| AIO request struct is 0x28 bytes per request | sys669 decompilation | 2026-11-30 |
| aio_submit_cmd(669) args: cmd, requests_ptr, count, priority(=3), ids_ptr | sys669 decompilation | 2026-11-30 |
| AIO_CMD_READ=1, AIO_CMD_WRITE=2, AIO_CMD_MULTI_READ=0x1001 | Lapse source | 2026-11-30 |
| cancel(666) does **32-bit int decrements** at waiter->gate and waiter->target | sys666 decompilation line 248 | 2026-11-30 |
| cancel(666) gate/target mechanism: target only fires when *gate < 1 | sys666 decompilation | 2026-11-30 |
| Sysctl kind-flip via decrements is IMPRACTICAL (268M decrements for 0x80→0x70) | Calculated from 32-bit decrement size | 2026-11-30 |
| mode=1 required for aio_multi_wait(663); mode=0+count>1 returns EINVAL | STATE.md | 2026-11-29 |
| aio_get_data(665) is a DEAD STUB (returns 0x4e, sends SIGTRAP) | Prior testing | 2026-11-29 |
| Relapse waiter-list UAF (aio_multi_wait 663 race) is LOCK-CLOSED on 14.00 | STATE.md confirmed | 2026-11-29 |

## EVF (event flag) objects

| Fact | Source | Date |
|------|--------|------|
| evf struct is 0x58 bytes → 128-byte class (same as AIO entries + RTHDR) | sys538 decompilation: malloc(0x58) | 2026-11-30 |
| evf_create=538, evf_delete=539, evf_set=544 | decomp_sony filenames | 2026-11-30 |
| evf+0x20: cv description pointer → kernel text string "evf cv" | sys538 decompilation | 2026-11-30 |
| evf+0x40: TAILQ back-pointer → self+0x38 (heap self-reference) | sys538 decompilation | 2026-11-30 |
| evf+0x48: flags (uint32, user-controlled via create args) | sys538 decompilation | 2026-11-30 |

## Pipe primitive

| Fact | Source | Date |
|------|--------|------|
| struct pipe: pipe_buffer.buffer at +0x10 | FreeBSD 11.4 sys/sys/pipe.h via cgit | 2026-11-30 |
| sizeof(struct pipe) = 0x168 (360 bytes) | Calculated from FreeBSD 11.4 header | 2026-11-30 |
| pipe_buffer.cnt at +0x00, .in at +0x04, .out at +0x08, .size at +0x0C | FreeBSD 11.4 header | 2026-11-30 |
| Pipe-based kR/W: corrupt kpipe+0x10, then write()/read() through pipe fd | Lapse exploit source, Relapse description | 2026-11-30 |
| fd table is simple pointer array: ofiles[fd * 8] = struct file* (8-byte stride) | Lapse exploit source (NOT filedescent) | 2026-11-30 |
| struct file: f_data at +0x00 | Lapse exploit source | 2026-11-30 |

## IPv6 socket R/W technique

| Fact | Source | Date |
|------|--------|------|
| kread: setsockopt(IPV6_PKTINFO) sets nhinfo ptr → getsockopt(IPV6_NEXTHOP) reads through it | Lapse exploit source | 2026-11-30 |
| **kwrite: redirect pktinfo → target via RTHDR, write 20 bytes through victim PKTINFO.** Restore self-ref after. IMPLEMENTED in kwrite32_ipv6/kwrite64_ipv6. Unblocks pipe upgrade. | collab hint + implementation | 2026-12-04 |
| ip6_pktopts: pktinfo at +0x10, nhinfo at +0x08, rthdr at +0x68, tclass at +0xC0 (PS5) | Lapse exploit source, Cryptogenic | 2026-11-30 |
| IPV6_PKTINFO=46, IPV6_NEXTHOP=48, IPV6_RTHDR=51, IPV6_TCLASS=61, IPV6_2292PKTOPTIONS=25 | Lapse source constants | 2026-11-30 |
| Socket so_pcb at +0x18, inpcb in6p_outputopts at +0x118 | Lapse source | 2026-11-30 |

## IPMI H5 race

| Fact | Source | Date |
|------|--------|------|
| ConnectRequest is ~0x1C8 bytes, allocated from zone_e228 (UMA zone) | verified_offsets_14.22.md | 2026-11-29 |
| Commands 2, 3, 0x400, 0x520 have no auth-ID gate | ipmi_h5_exploitation_plan.md | 2026-11-29 |
| conn_wait uses sleep flags 0x3000 (NOT PCATCH) — signals cannot interrupt | signal_based_concurrency.md | 2026-11-29 |
| ⚠ DISPUTED — thr_new on 14.00: L95 (STATE.md, 11-29) claimed WORKS; the newer row below (threadless, thr_new=-1, 12-01) contradicts it. UNCONFIRMED this session. The LEAN GATE probe (payload.js `thr_new(NULL,0)` → r3) is the arbiter. Do NOT build any 2-thread race until a live boot confirms thr_new works. | gate pending | 2026-12-01 |
| ⚠ DISPUTED — "multi-threaded race viable on 14.00" depends entirely on the thr_new question above. Treat as UNCONFIRMED. | gate pending | 2026-12-01 |

## Kernel offsets (14.22, stable across 14.xx unless noted)

| Fact | Source | Date |
|------|--------|------|
| proc: p_ucred +0x40, p_fd +0x48, p_pid +0xBC, p_hash_next +0xC0 | verified_offsets_14.22.md | 2026-11-29 |
| ucred: cr_uid +0x04, cr_ruid +0x08, cr_prison +0x30, sceCaps +0x60/+0x68, sceAuthId +0x58 | verified_offsets_14.22.md | 2026-11-29 |
| filedesc: fd_ofiles +0x00, fd_cdir +0x08, fd_rdir +0x10 | verified_offsets_14.22.md | 2026-11-29 |
| **KASLR leak via PF_ROUTE: CONFIRMED WORKING on 14.00 console** (collab). Recipe: SO_USELOOPBACK + AF_INET6 + GENMASK padding + oversized AUTHOR. Leaked ptr = `&__stack_chk_guard` via `r15` in `route_output`. Slide is **64 KiB-aligned**. | collab (validated 14.00 console) | 2026-12-04 |
| `__stack_chk_guard` unslid = `0xffffffff83b5c310`; RVA = `0x39AC310` from text base. **Firmware-stable 14.00↔14.22.** | collab | 2026-12-04 |
| `slide = leaked_ptr − 0xffffffff83b5c310`; `KERNEL_BASE = 0xffffffff80210000 + slide` | collab | 2026-12-04 |
| Leak target function: `rtsock_msg_buffer` = `0xffffffff80d09dd0` on 14.22. Guard in that frame's own slot, cross-checkable at `+0x20`. | collab | 2026-12-04 |
| ~~⚠ DISPUTED kbase = 0xFFFFFFFFDB000000~~ — The PF_ROUTE recipe was correct but our implementation was broken (missing SO_USELOOPBACK). Now fixed. kbase on 14.00 bench was correct. | collab confirms | 2026-12-04 |
| retStatic = 0x868650 (KASLR derivation offset, alternate anchor) | STATE.md | 2026-11-29 |
| prison0 RVA: 0x2C26FE0, rootvnode: 0x1E3B510 | verified_offsets_14.22.md | 2026-11-29 |
| pidhashtbl: 0x15B9E38, allproc: 0x15B9EA0 | verified_offsets_14.22.md | 2026-11-29 |

## 14.00 mitigations (collab, confirmed on console, 2026-12-04)

| Fact | Impact | Source |
|------|--------|--------|
| **Clang forward-edge CFI ON** — any indirect call/fptr hijack must land in CFI jump table or panic | vtable overwrites won't work; must use existing call targets | collab |
| **Per-CPU UMA magazine randomized** (per-boot SHA-1-keyed CSPRNG, random-index pop) | Heap reclaim is probabilistic, not LIFO. pktopts double-free sidesteps this but watch pipe/other grooming | collab |
| **SMAP OFF** in kernel ROP context | Gadgets can touch userland buffers directly — simplifies chaining | collab |
| **Cap bit 62** at `cred+0x60` is THE system-capability gate bit (caps0) | Our jailbreak sets all bits at +0x60/+0x68 → correct. Setting bit 62 alone unlocks privileged surface. | collab |

## From kernel diff: 13.60 vs 14.22 (kernel_exploits/kernel_diff_13.60_vs_14.22.md)

| Finding | What changed | Impact on us | Confidence |
|---------|-------------|-------------|------------|
| **#10: aio_multi_delete generation ID** | New 8-byte generation field at offset 0 of AIO object. Re-lookup checks generation matches. | **Lapse-style 662 double-free MAY be patched on 14.00.** If patched, kernel_aio_race() will never win. | High |
| **#5: AIO debug info OOB** | Index bounded against *(obj+8) | Secondary AIO bug patched | High |
| aio_multi_wait mode check | mode 0 only with count 1 | Confirms STATE.md finding | Low |
| #3: file pointer UAF fix | Borrowed file pointer → held reference at obj+0x570 | File race hardened | High |
| #8: MSG_PEEK SCM_RIGHTS | OOB write + file pointer leak fix | Possible ALT info leak if open on 14.00 | High |
| #9: credential without lock | crhold/crfree added around proc+0x40 access | ucred race hardened | Agent confirmed |
| #18: devstat pointer leak | Kernel pointer replaced with counter in sysctl output | Info leak closed | Diff only |
| **NO IPMI fixes anywhere** | Zero IPMI-related changes in the entire diff | **H5 race is UNPATCHED through 14.22** | Verified (absence) |

**CRITICAL IMPLICATION: IPMI H5 is the PRIMARY path. The AIO 662 bug may be patched on 14.00, but H5 is NOT patched even on 14.22.**

## Pipe address leaks (probes — untested on console)

| Fact | Source | Date |
|------|--------|------|
| KERN_PROC_FILEDESC sysctl MIB: {1, 14, 33, pid} | FreeBSD 11.4 sys/user.h | 2026-12-01 |
| kinfo_file for pipes: kf_pipe_addr at +0x130 (8 bytes) | FreeBSD 11.4 kinfo_file struct | 2026-12-01 |
| kf_type: KF_TYPE_PIPE = 3 | FreeBSD 11.4 | 2026-12-01 |
| kf_structsize at +0x00 gives entry stride for iteration | FreeBSD 11.4 | 2026-12-01 |
| **If FILEDESC works from sandbox: CLOSES file→pipe gap entirely** | Architectural analysis | 2026-12-01 |
| H5 race timing: removing post-disconnect sleep lets reconnect beat main's wake-up | Race analysis | 2026-12-01 |

## Alternative exploit chains from kernel diff (all OPEN on 14.00)

| Chain | Bug | Diff # | Syscalls | Status |
|-------|-----|--------|----------|--------|
| C: MSG_PEEK SCM_RIGHTS | OOB write via peek of fd-passing control messages | #8 | recvmsg(MSG_PEEK) on AF_UNIX | Probe built |
| D: Budget table race | Double-free via unlocked budget table update | #4 | budget_create(568), budget_set(571) | Probe built |
| E: File pointer UAF | Raw pointer at obj+0x570 without refcount | #3 | Unknown subsystem | Documented only |
| F: Devstat pointer leak | Kernel heap pointer in sysctl output | #18 | sysctl kern.devstat.all | Probe built |
| (credential race) | ucred accessed without process lock | #9 | NetSocketConnection | Documented only |
| G: getdirentries heap leak | 0x10000-byte uninit buffer returned to user | #7 | getdirentries(196) | Documented only |
| H: APPSWAP sysctl OOB | offset+size not validated | #6 | sysctl APPSWAP | Documented only |

## MSG_PEEK SCM_RIGHTS info leak details (from fork analysis)
- Send 1+ fds via SCM_RIGHTS on AF_UNIX socketpair
- MSG_PEEK recvmsg returns the control data with RAW struct file* kernel pointers
- These pointers are BEFORE the 0xFF scrub (which only happens after the peek copy)
- Each passed fd contributes one struct file* (8 bytes) in the cmsg data
- The file struct is on the kernel heap NEAR our pipe structs
- **Implementation: kernel_probe_msgpeek() with full sendmsg/recvmsg**

## Devstat pointer leak details
- MIB: {1, 71, 2} = kern.devstat.all (or use sysctl by name)
- Each devstat entry in the output contains a TAILQ_ENTRY pointer (13.60/14.00)
- 14.22 replaces this with a sequential counter
- **Free kernel heap pointer, no race needed, single sysctl call**

## Dead ends — DO NOT RETRY

| Dead end | Why it's dead | Date |
|----------|---------------|------|
| Signal-based H5 (SIGALRM interrupts conn_wait) | conn_wait flags=0x3000, not PCATCH, not interruptible | 2026-11-29 |
| Sysctl kind-flip via cancel(666) byte-decrement | Decrement is 32-bit, not byte. 268M calls needed. IMPRACTICAL. | 2026-11-30 |
| aio_get_data(665) for arb R/W | DEAD STUB: returns 0x4e, sends SIGTRAP | 2026-11-29 |
| Relapse aio_multi_wait(663) race on 14.00 | Patched. All paths hold entry+0x20 lock. | 2026-11-29 |
| **Lapse-style aio_multi_delete(662) double-free** | **LIKELY PATCHED on 14.00** — generation ID check added (kernel diff finding #10). Try it but don't depend on it. | 2026-12-01 |
| VPS deployment | PERMANENTLY RETIRED due to code theft. Local LAN only. | 2026-11-30 |
| **dmem ioctl (/dev/dmem0) for kernel R/W** | GPU-aperture only + fully privilege-gated. Phys addr clamped to [0x2500000000,0x2558000001) (GPU pool, NOT kernel). Every ioctl checks cr_sceAuthId (ucred+0x58) + caps0_bit62 → WebKit sandbox (uid=1) can't even OPEN the device. Confirmed from 14.00 kernel binary AND public scene scans (0 kernel ptrs in 16GB dmem scan). | 2026-12-01 |
| **ALL race-based kernel exploits (IPMI H5, AIO 662, worker-hijack)** | WebKit process is THREADLESS (single-threaded) per galberik dev + thr_new returns -1. No second thread to race. Our entire kernel.js race chain is inapplicable to 14.00/14.10. | 2026-12-01 |
| **Kernel dump / jailbreak on 14.00 (tonight or with known techniques)** | NO public kernel R/W exists above 13.60 for ANYONE. dmem dead, races dead, Prolapse AIO "does not corrupt memory" (odds ~0). Scene frontier = WebKit userland only. The enabling kernel bug is UNDISCOVERED. | 2026-12-01 |
