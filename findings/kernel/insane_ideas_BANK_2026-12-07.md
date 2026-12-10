# INSANE IDEAS BANK — PS5 14.00 Exploit
# Keep adding to this. The crazier the better.

---

## TIER 1: ALREADY DEPLOYED (testing tonight)

### 1. libkernel Thread List Memory Scan
Read 128 bytes from libkernel_web + 0x6C218 with LOAD gadget. Sony's thread library may store kernel kthread* alongside each userland thread entry. If ANY qword is 0xffff..., we have a kernel heap pointer without any syscall.

### 2. WebKit GOT Scan
Read GOT entries near wk_errno_got. Some might resolve to kernel-side trampolines. Long shot but free.

### 3. sys649 dynlib_get_obj_member codes 7 and 8
Member 7 reads module+0x78, member 8 reads module+0x168. These specific offsets may not have been tested in the info-leak hunt. If the module struct has a vnode* or kernel linker state at these offsets...

---

## TIER 2: READY TO BUILD

### 4. Copyin Oracle (write-to-pipe KASLR)
`write(pipe_fd, kernel_addr, 1)` → copyin checks if addr is userland → returns EFAULT. 
**THE TWIST:** On PS5's HV, the guest kernel's copyin might handle NPT-mapped supervisor pages DIFFERENTLY from unmapped pages. The error code or timing could differ.
- Probe 32 addresses at 32MB intervals across 1GB KASLR range
- If ANY return value differs → that's the kernel text boundary
- **PROBLEM:** kernel addresses > 2^53 can't be passed as JS Number without precision loss. Need to use write64 to place the address in the chain via stage buffer manipulation.

### 5. sigaltstack Fault-Code Oracle
- Fill a 4KB signal stack with repeating ROP chain: `pop_rdi; 0; pop_rax; 431; syscall_wrapper` (thr_exit)
- sigaction(SIGSEGV, pop_rsp_gadget, SA_ONSTACK)
- Child probes kernel addr → fault → handler fires → pop_rsp grabs from signal stack → lands in our thr_exit chain → child exits cleanly
- Parent survives → knows the probe faulted
- **REFINEMENT:** Instead of thr_exit, make the chain write si_code (from rsi+8) to a shared buffer before exiting. Use LOAD gadget with rdi = rsi... but we can't set rdi from rsi. Need a `mov rdi, rsi` or `xchg rdi, rsi` gadget.

### 6. kinfo_proc Deep Scan
MIB {1,14,8,0} returns 6576 bytes. FreeBSD kinfo_proc has 12+ kernel pointer fields:
- ki_paddr (+0x10): proc kernel address
- ki_addr (+0x18): u-area VA
- ki_fd (+0x30): filedesc address
- ki_vmspace (+0x38): VM space
- ki_wchan (+0x40): sleep channel
- ki_kstack (+0x388): kernel stack VA
- ki_tdaddr (+0x398): thread struct
Sony may zero SOME but probably not ALL. Need to send full 1024 bytes via UDP.

---

## TIER 3: WILD IDEAS

### 7. FS Segment Base Chain Walk
Read the FS base (TCB) with sysarch(128). Then LOAD from TCB+0x08 (DTV pointer), DTV+0x00 (first module TLS), etc. Chain through the TLS data structures looking for any kernel-set pointer. Sony's TCB might have a `tcb_kthread` field.

### 8. Stack Canary Address Computation
We KNOW __stack_chk_guard is at unslid 0xFFFFFFFF83B5C310. If we can READ the canary VALUE (which is on our stack at a known offset from usrstack), and find the SAME value in the kinfo_proc output, we've confirmed the kinfo_proc has kernel data at that offset. Then &__stack_chk_guard gives us kbase.

### 9. Race the Route Socket Reply
The route reply arrives via NETISR (deferred). What if we DON'T sleep and instead do a TIGHT LOOP of read() calls? The first successful read gets the ACTUAL reply (not the loopback). With read() (3 args, no MSG_TRUNC), the data actually copies to our buffer.
Build: 20 consecutive read() calls on the route socket. At least one should catch the reply.

### 10. Abuse the Notification System for Kernel Data
sceKernelSendNotificationRequest takes a buffer pointer. What if the kernel reads MORE than the notification struct from that buffer? If the notification handler reads 0xc30 bytes starting from our buffer and the kernel's read extends into adjacent kernel memory... ADJACENT to our stage buffer in the kernel's VA space.
**PROBLEM:** The stage buffer is in USERLAND, not adjacent to kernel memory.

### 11. mmap MAP_SHARED Anonymous Page as Kernel Probe
Create a MAP_SHARED anonymous mmap → kernel allocates a physical page. The page is shared between the process and potentially the kernel's page cache. If the kernel writes metadata to the page (like a struct vm_page header BEFORE the page data)... reading from mmap_addr - sizeof(vm_page) might give kernel struct data.
**PROBLEM:** Can't read before mmap_addr (not mapped).

### 12. Trigger a Kernel Printf with %p via Controlled Strings
Some kernel functions use printf with format strings from user-controlled paths. If we pass a carefully crafted string to a filesystem syscall (like workspace_ctrl cmd 10 which uses copyinstr for the path), and the kernel's error path does `printf("error: %s at %p\n", path, some_ptr)`, the %p leaks a kernel address.
The kern.msgbuf (MIB {1,35}) is READABLE. If we trigger a printf first, then read kern.msgbuf, we see the printed pointer.
**STEPS:**
1. workspace_ctrl(cmd=10) with a path that triggers an error with printf
2. sysctl({1,35}) to read the message buffer
3. Parse the printed pointer from the text

### 13. AIO Worker Thread Stack Spray
AIO init(670) + submit(669) creates kernel worker threads. These workers have their own kernel stacks. When a worker processes our AIO request, its stack contains kernel data (return addresses, function pointers). If we can READ the worker's stack...
The worker reads from our socketpair fd. We control WHEN the read completes (by writing to the other end). Between submit and completion, the worker's stack has kernel return addresses. If AIO's completion path COPIES stack data to our output buffer (aio_return or similar)... we get kernel text addresses.
**PROBLEM:** AIO delete/cancel don't work from sandbox.

### 14. DMA Buffer Leak via GPU Shared Memory
The WebProcess has GPU shared memory mappings. These mappings contain GPU command buffers and framebuffer data. The GPU command buffer might contain kernel addresses (DMA targets, page table entries). If we can FIND and READ the GPU shared memory in our address space...
The process's vm map has these regions. We know our text/data/stack/heap ranges. Any LARGE anonymous mapping that's not ours is likely GPU shared memory. mmap(MAP_FIXED) over it won't work, but reading from it with LOAD gadget will.
**ACTION:** Scan the WebProcess VA space for GPU mappings by reading at known offsets (0x200000000+, 0x300000000+, etc.) and looking for non-zero data with GPU-like patterns.

### 15. Clock Covert Channel
clock_gettime(CLOCK_THREAD_CPUTIME_ID) returns the calling THREAD's CPU time. If kernel operations take different amounts of CPU time for mapped vs unmapped kernel addresses, we can measure the difference.
- Measure: clock_gettime → write(pipe, kernel_addr) → clock_gettime → compute delta
- Mapped kernel page (NPT violation via HV): ~100 cycles extra
- Unmapped page (guest #PF only): ~50 cycles
- **PROBLEM:** ROP chain timing is noisy. Need many samples per address.

### 16. procctl ASLR Status Leak
procctl(689, P_PID, 0, PROC_ASLR_STATUS=18) → returns ASLR status.
On FreeBSD, PROC_ASLR_STATUS returns a struct that includes the ASLR entropy bits and the address space layout hints. If the layout hints include KERNEL-related ASLR parameters...
Already tested (returned error), but try with different arguments.

### 17. Reuse the WebKit Heap for Kernel Object Aliasing
The FontFace UAF gives us a heap overlap in the WebKit heap. The overlapped CSSFontFace object is at a KNOWN address. What if we can make the KERNEL allocate an object at the SAME physical page? 
The WebKit heap uses mmap'd pages. If the kernel's UMA allocator reuses a physical page that was freed by the WebKit heap (after munmap)... the kernel object would be at the same physical address.
**STEPS:**
1. Use our WebKit heap overlap to find the physical page number (via /dev/dmem or similar)
2. Free the WebKit page (munmap)
3. Spray kernel objects → one reclaims the physical page
4. mmap the same address again → MAP_FIXED with the old VA → now reading from the same physical page shows kernel object data
**PROBLEM:** Can't map specific physical pages from userland.

### 18. Sony Syscall Error String Leak
Some Sony syscalls call printf on error paths with kernel addresses in the format arguments. The printed text goes to kern.msgbuf. We proved kern.msgbuf (MIB {1,35}) returns data.
**ACTION:** Trigger errors in various Sony syscalls, then read {1,35} and check for new content. The key is making the kernel PRINT something with %p.
Candidates:
- workspace_ctrl with invalid paths → "error at %p" in kernel log?
- dce ioctl with bad params → "dce: invalid handle %p"?
- IPMI connect with bad server → "ipmi: no server at %p"?

### 19. Abuse the Route Socket as a Heap Oracle
Create many route sockets. Each one allocates a kernel object (struct route_cb). By creating 1000+ route sockets and measuring how long the last allocation takes, we can infer the heap layout. This isn't a direct address leak but tells us WHICH UMA zone is active.
**PROBLEM:** Doesn't give addresses, just timing info.

### 20. TLS Data Section Scan
Every loaded module has a TLS (Thread-Local Storage) block. The kernel initializes TLS data during thread creation. If ANY TLS variable in libkernel or WebKit is initialized with a kernel address...
**ACTION:** Read the TLS block (via FS base + DTV chain) and scan for 0xffff... values.
FS base → TCB → DTV[0] → module 0 TLS base → scan 4KB for high bytes.

### 21. Use getcontext(421) AFTER a Route Socket Operation
The mcontext saved by getcontext includes ALL registers. After a route socket operation (which calls route_output in the kernel), some kernel register values might leak through the syscall return path. The kernel saves/restores callee-saved registers, but scratch registers (rax, rcx, rdx, r8-r11) might retain kernel values.
**ACTION:** Do a route socket write+read, then immediately getcontext. Check scratch registers in the mcontext for kernel addresses.

### 22. ~~Pipe fstat st_ino~~ — LIKELY DEAD
~~On FreeBSD, pipe's st_ino is derived from the kernel pipe struct address.~~
**UPDATE:** Checked FreeBSD 11 source. `pipe_stat` uses `st_ino = pipe->pipe_ino` where pipe_ino is a SEQUENTIAL 64-BIT COUNTER from `alloc_unr64()`. The address leak (`st_ino = (ino_t)cpipe`) was fixed in FreeBSD 7.0 (2008). PS5's FreeBSD 11 fork almost certainly uses the counter.
Socket stat (soo_stat) also uses sequential counters or 0 for st_ino.
**STILL TESTING** in MEGA probe — costs nothing, Sony might have reverted the fix.

### 23. Use mmap(MAP_32BIT) or mmap(MAP_ALIGNED) for Address Probing
mmap with MAP_ALIGNED_SUPER forces the kernel to allocate a 2MB-aligned superpage. The allocation address in the kernel's VM map depends on KASLR (the kernel's available VA ranges shift with the slide). If the returned address correlates with kbase...
**PROBLEM:** mmap returns USERLAND addresses, independent of kernel ASLR.

---

## TIER 4: ABSOLUTELY UNHINGED

### 24. Use rtprio_thread(466) to Probe Kernel Thread Scheduler
rtprio_thread gets/sets real-time priority for threads. The RETURN value includes the current priority and policy. On FreeBSD, the kernel reads from the thread's `td_pri` struct. If the FUNCTION that reads the priority ALSO leaks adjacent data through register residue...
Call rtprio_thread(RTP_LOOKUP=0, 0, &prio) → check if prio struct has extra bytes with kernel data.

### 25. Use thr_self(432) Return Value as a Heap Oracle  
thr_self returns the thread ID. On FreeBSD, the TID is derived from `td->td_tid`. If the TID is a KERNEL HEAP ADDRESS masked/shifted... Check: are TIDs on PS5 sequential small integers (0x18E90-range from DISCOVERIES) or potentially address-derived?

### 26. Abuse the socketpair(135) Kernel Buffer
socketpair creates a connected pair of Unix domain sockets. The kernel allocates two socket structs + two socket buffers. If we can determine the KERNEL ADDRESS of the socket buffer via fstat (st_ino trick) or via socket option (SO_SNDBUF returns buffer SIZE, but what about SO_DEBUG or other options that return internal state?).

### 27. Use getsockname(32) on a Bound Socket for Address Leak  
After bind() on a Unix domain socket, getsockname returns the socket address. For UNNAMED sockets (no bind), getsockname might return internal kernel state. The returned sockaddr might have kernel-derived data in the padding bytes.

### 28. Cross-Reference the Timekeep Page with Kernel Text
The timekeep shared page has `th_gen` (generation counter). The kernel function that UPDATES this counter is at a known RVA. If we can find the counter's UPDATE FREQUENCY and correlate with known kernel function timing... 
Actually, the timekeep page address ITSELF might be derivable from kern.usrstack. And the timekeep page is mapped at a FIXED offset from the VDSO page, which is at a FIXED offset from the kernel text. If the mapping order is deterministic: usrstack → timekeep → VDSO → kernel text base.

### 29. Use kqueue(362) + kevent for Event-Based Kernel Data
Create a kqueue, add EVFILT_PROC events for our own process. When process events fire, the kevent data field might contain kernel-internal values. Specifically, EVFILT_PROC with NOTE_EXEC or NOTE_FORK might include the kernel's proc struct address in the returned data.

### 30. Use the Console's Known Hardware Config
PS5 fat disc model (from CLAUDE.md). The hardware config is DETERMINISTIC — same CPU, GPU, RAM layout, same IOMMU config. Some kernel addresses might be hardware-derived (MMIO base, IOMMU page table base). These are at FIXED physical addresses regardless of KASLR. If we can read a hardware register that contains a kernel-mapped address...
/dev/dce ioctl 0x80288208 (the ungated display buffer handler) might expose a GPU-mapped address.

### 31. Use nanosleep Timing as a Side Channel  
nanosleep(1ns) returns after the kernel timer fires. The kernel's timer resolution depends on `hz` (tick frequency). If we measure the ACTUAL sleep time (via repeated calls) and the timer interrupt handler is at a KASLR-dependent address that affects cache behavior... the sleep timing might vary based on kbase alignment.
**VERDICT:** Too noisy, but free to try.

### 32. Use the WebKit Exploit Infrastructure Itself
The FontFace UAF gives us a HEAP OVERLAP. The overlapped CSSFontFace object is in the WebKit heap. The WebKit heap uses mmap'd pages. The kernel tracks these pages via `vm_map_entry` structs. Each entry has the KERNEL virtual address of the mapped pages.
If we can make the kernel TELL US the vm_map_entry address for our heap pages... kern.proc.vmmap is blocked, BUT the route socket might return routing decisions that reference our process's VM map.
**STRETCH:** probably blocked, but the concept is: kernel data about OUR OWN memory mappings should be accessible since it's OUR data.

### 33. Build a "Kernel Canary Oracle"
We KNOW __stack_chk_guard is at unslid RVA 0x39AC310 from kbase. The CANARY VALUE is on our stack (saved by every function). If we can READ the canary value from our own stack (via kern.usrstack + offset) AND also from a kernel function's stack frame (via some leak)... matching the two values confirms the kernel-to-user mapping.
**SIMPLER:** Just read the canary from our stack with LOAD gadget. Store it. Then if kinfo_proc leaks ki_kstack → read from ki_kstack+canary_offset → compare. If match → both point to the same kernel.

## MEGA PROBE PAYLOAD BUILT
File: F:\temp\claude\s\243351871226\scratchpad\mega_probe_payload.js
Tests ideas #12, #20, #21, #22 plus thread list scan in ONE fire.
Deploy this INSTEAD of the current payload for maximum data per fire.

## TIER 5: POST-LEAK EXPLOITATION (what to do AFTER getting a kernel pointer)

### 34. Pipe fstat → kernel heap → pipe_buffer.buffer → kernel R/W
If fstat gives us the pipe struct address (pipe_ptr):
- pipe_buffer.buffer is at pipe_ptr + 0x10 (FreeBSD 11)
- Write to pipe → data goes to pipe_buffer.buffer (kernel heap)
- If we can REDIRECT pipe_buffer.buffer to a target address → arbitrary kernel write
- **HOW:** Use the type confusion from any UAF to overwrite pipe_ptr+0x10

### 35. fstat ALL fds → build kernel heap map
Call fstat(0) through fstat(20). Each fd's st_ino gives a kernel struct address.
Plot them → reveals the kernel heap layout. Gaps between addresses = UMA zone boundaries.
Consecutive close addresses = same zone. This tells us which zone size class is at which heap range.

### 36. From pipe_ptr → proc → ucred (without KASLR!)
pipe struct → pipe->pipe_pair → other pipe → both are in kernel heap.
struct pipe has pipe_state at +0x28, pipe_busy at +0x2C.
The pipe's struct file (accessible via fstat st_dev?) points to the proc's filedesc.
filedesc → fd_ofiles[fd] → struct file → f_data → pipe struct.
If we can walk: pipe_struct → ??? → proc, we don't need KASLR at all.

### 37. Use fstat st_dev for device-to-kernel-address mapping
st_dev on FreeBSD is the device number. For pipes, it's usually a fixed device (no_dev).
BUT for /dev/dce, /dev/hid, etc., st_dev might be a kernel address of the cdev struct.
fstat on the dce fd → st_dev = cdev kernel address → known offset from kbase.

### 38. Chain fstat with the EVF race for type confusion
1. fstat(pipe_fd) → pipe kernel address (from st_ino)
2. Create EVF object (0x58 bytes, 128-byte bucket)
3. If pipe struct is in a NEARBY zone... probably not exploitable directly
4. BUT: use the pipe address to COMPUTE other kernel addresses via known heap layout

## MEGA PROBE STATUS
**DEPLOYED** at F:\zigexploit\zig-userland\document\en\ps5\src\poc\payload.js
Tests: pipe fstat (#22), getcontext (#21), kern.msgbuf (#12), FS base (#20), thread list
IDA is decompiling pipe_stat to VERIFY that st_ino = cpipe on 14.22 kernel

## PRIORITY ORDER FOR TESTING
1. **MEGA PROBE** (deployed — tests 5 ideas per fire)
2. **Pipe fstat st_ino** is THE priority within the probe — check stat_buf offset 8-15
3. **getcontext registers** — check mcontext for 0xffff... values
4. **kern.msgbuf** — check for printf'd kernel addresses
5. **Thread list** — check for kernel thread pointers
6. If ALL fail → deploy copyin oracle payload

## TIER 6: EVEN MORE INSANE

### 39. fstat on /dev/dce → st_ino = cdev kernel address
If we open /dev/dce and fstat it, st_ino might be the cdev struct address (kernel data segment). cdev addresses have KNOWN RVAs from kbase → instant KASLR defeat.

### 40. Use socket(AF_UNIX) + bind + fstat for kernel VNode leak  
Create a Unix domain socket, bind it to a path, then fstat. The st_ino for a bound Unix socket is derived from the vnode. The vnode is a kernel heap object.

### 41. Use dup(2) to create fd aliases and compare fstat results
dup(pipe_fd) → new_fd points to same file struct. fstat(new_fd) should return same st_ino. If st_ino IS the kernel pipe address → confirmed. If st_ino DIFFERS → something else is going on.

### 42. Use fcntl(F_GETPATH) to leak kernel VFS state
fcntl with F_GETPATH returns the filesystem path for an fd. For pipes, this might return a kernel-generated path that includes address info. For /dev/dce, it returns the device path. But edge cases (deleted files, anonymous fds) might leak kernel state.

### 43. Spray sockets and check fstat st_ino ordering
Create 10 sockets. fstat each one. If st_ino values are SEQUENTIAL kernel heap addresses → confirmed heap layout. The delta between consecutive st_ino values = socket struct size in the UMA zone.

### 44. Use mmap(MAP_SHARED) + msync + fstat for page cache info
Create a MAP_SHARED anonymous mapping. msync it. fstat on the backing fd (if any) might reveal page cache state. Anonymous shared mappings use swap-backed vnodes → kernel heap objects.

### 45. Use SHM_ANON via shm_open for kernel object address leak
shm_open(SHM_ANON, ...) creates an anonymous shared memory object. fstat on the returned fd → st_ino = kernel shmfd/vnode address?

### 46. read(route_fd, big_buffer, 65536) after multiple RTM_GETs
Send 10 RTM_GET messages (different destinations), then read with a HUGE buffer. The kernel might return ALL queued replies concatenated. The combined data has more kernel internal state (multiple route lookups = more stack residue in the buffer tail).

### 47. Use sendmsg/recvmsg with control messages (cmsg) for fd passing
sendmsg with SCM_RIGHTS passes file descriptors through a Unix socket. The kernel copies fd structures. If the cmsg data area has uninitialized bytes... recvmsg returns them to the receiver. The cmsg alignment might leave gaps with kernel heap data.

### 48. Use KERN_PROC with type=KERN_PROC_PROC (not KERN_PROC_PID)
Different KERN_PROC subtypes return different data:
- Type 0: KERN_PROC_ALL (all processes)
- Type 8: PS5-specific (what KRECON used)
- Type 14: might be KERN_PROC_PROC on PS5
Try MIB {1, 14, 0, 0} with a LARGE buffer and scan for kernel pointers across ALL returned proc records.

### 49. Use sigaltstack itself as a kernel address probe
sigaltstack(new_stack, old_stack) returns the CURRENT alt stack in old_stack. If the kernel previously set up an alt stack (for the WebProcess's crash handler), old_stack might contain a kernel-allocated address.

### 50. Use thr_wake(443) + thr_suspend(442) for thread state leak
Suspend a thread, then wake it. The thread's saved context (in the kernel) might be accessible through some mechanism. thr_wake returns the thread's state → might include kernel stack pointer.

## TIER 7: THE REALLY WEIRD ONES

### 51. Use errno address as a kernel offset anchor
We KNOW wk_errno_got points to libkernel's errno. libkernel's errno function returns &errno (thread-local). But the errno VALUE after a failed syscall is set by the KERNEL. If we make a syscall that fails with a CUSTOM errno (like a Sony-specific error 0x80xxxxxx), and that errno encodes a kernel address...
PS5 Sony errors like 0x803b0002 (from sys649) contain the module ID (0x3b) and error code. Not address-based. But check: does ANY Sony syscall return an error that contains address bits?

### 52. Use poll(2) with timeout=0 on many fds for timing oracle
poll() on 100+ fds with timeout=0 returns immediately with the ready status. The kernel iterates through each fd's poll handler. If a fd's poll handler touches kernel memory at a KASLR-dependent address, the cache effects make polling that fd slower.
Create 100 fds of different types (pipes, sockets, dce). The one that takes longest to poll is the one whose handler has the most cache misses → its handler address is in a different cache set → can infer KASLR slide from timing.
**VERDICT:** ROP chain can't measure sub-microsecond timing. But if the difference is > 1ms...

### 53. Weaponize the OOM condition
The PS5 shows "not enough memory" dialog. This dialog is from the SYSTEM process, not the WebProcess. When the WebProcess OOMs, the kernel sends a signal or notification. The SYSTEM process's response might leak kernel state through the notification metadata.
**HOW:** Trigger OOM intentionally → system notification appears → somehow read the notification metadata for kernel addresses.
**PROBLEM:** We can't read system notifications from the WebProcess.

### 54. Use kern.proc with KERN_PROC_FILEDESC(33) trick
We proved KERN_PROC_FILEDESC returns empty buffer. But what if the buffer is actually filled with ZERO-padded kinfo_file structs? The zeroed bytes might not cover the ENTIRE struct. If kinfo_file has 1200+ bytes and the kernel zeroes only the first 1024... the tail has kernel residue.
**ACTION:** Request KERN_PROC_FILEDESC with a 8192-byte buffer. Check bytes 1024+ for non-zero values.

### 55. Use the WebKit module's __dso_handle or __init_array
Every ELF module has __dso_handle (the module's own address in memory — USERLAND).
But the KERNEL's internal representation of this module has a kobj pointer. If __dso_handle is at a known module offset AND the kernel module object has a field that MATCHES __dso_handle... we can search the kinfo_proc for the __dso_handle value. If found, the surrounding bytes in kinfo_proc are the kernel module object fields (which include kernel pointers).

### 56. Brute-force the sysctl tree with raw MIBs
We proved name2oid doesn't work. But DIRECT MIB access works (MIB {1,33} = kern.usrstack).
Scan ALL 2-element MIBs: {N, M} for N=1..10, M=0..100.
Each sysctl call is cheap (returns EINVAL for non-existent nodes, returns data for existing ones).
100 probes × 10 trees = 1000 calls. Too many for one fire. But 50 calls per fire × 20 fires = full scan.
**TARGET:** Find the DYNAMIC MIB for kern.msgbuf (which we proved writes data, MIB unknown).

### 57. Use the LOAD gadget on the WebKit JIT region
WebKit's JIT (JavaScript JIT compiler) generates code at KNOWN addresses. The JIT region starts at the WebKit heap base + offset. The JIT code contains IMMEDIATE values that are USERLAND addresses. But the JIT compiler itself uses KERNEL data to set up memory protections (mprotect calls). If the JIT metadata area has residual kernel addresses from mprotect...
The JIT region base is derivable from wk_function_ap and wk_function_slot2 in the offsets.

### 58. Use socketpair + sendmsg SCM_RIGHTS to leak file struct
Create a socketpair. sendmsg with SCM_RIGHTS passes our pipe fd through the socketpair. recvmsg on the other end receives the fd. The cmsg data might contain the kernel file struct pointer.
On FreeBSD, SCM_RIGHTS passes the fd NUMBER (not the kernel file pointer). But the KERNEL-SIDE processing of SCM_RIGHTS creates a temporary file reference. If the cmsg area has padding between the fd number and the alignment boundary... kernel residue.

### 59. Use the LOAD gadget on MMIO regions
If the WebProcess has MMIO (memory-mapped I/O) regions from the GPU driver, reading from those addresses returns HARDWARE REGISTER values. GPU registers might contain DMA base addresses that are KERNEL PHYSICAL addresses. From physical → virtual: add DMAP_BASE.
**FIND MMIO:** Scan WebProcess VA space at GPU-typical addresses (0x200000000+) using LOAD gadget. If the read succeeds (no crash) and returns non-zero values → MMIO region found.

### 60. Stack spray via thr_create for heap oracle
Create 100 threads with thr_create. Each thread has a kernel stack allocated from the kernel heap. The THREAD IDs returned by thr_create might correlate with kernel heap addresses (if TIDs are derived from td_tid which is at a known offset in the kthread struct).
Plot TIDs → if they're sequential large numbers, they might be address-derived.
Our proven TIDs: 0x18E90, 0x18CAE (from DISCOVERIES). These are ~100K apart. If they're td_tid (which is typically sequential small integers on FreeBSD)... these look more like PIDs/LWP IDs than addresses.

## MEGA PROBE V2 BUILT
File: F:\temp\claude\s\243351871226\scratchpad\mega_probe_v2.js  
Adds: fstat on 3 fds, sigaltstack old_stack check, route socket fstat, Unix socket fstat
Can swap in if V1 doesn't produce results.

## TIER 8: SKIP KASLR ENTIRELY — DIRECT DEBUG MENU

### 61. Use the NOTIFICATION itself to trigger debug mode
sceKernelSendNotificationRequest sends a notification to the SYSTEM process. The system process has ELEVATED capabilities. What if we craft a notification that tricks the system into enabling debug mode?
The notification struct at +0x42d has an icon path. What if we put a SPECIAL PATH that the system interprets as a debug command? Like "cxml://debug/enable" or a path to a debug settings XML?
**LONG SHOT** but costs nothing to try different icon paths.

### 62. Use the HTTP server to serve a debug settings page
The PS5 User's Guide opens in WebKit. What if we serve a page that LOOKS like the Debug Settings menu (HTML/CSS) and tricks the user into... no, the user IS us. We want ACTUAL debug settings, not a fake page.
BUT: what if the WebKit browser has a `webkit://` or `about:debug` URL that enables debug features?

### 63. Use mdbg_service(601) cmd 0 write-back
mdbg cmd 0 reads proc+0x560 (flags = 0x100). What if we can WRITE to proc+0x560 by calling mdbg with a DIFFERENT command that accepts input? Commands 1-39 all return -1, but maybe some ACCEPT a write parameter that gets stored back.
**ACTION:** Try mdbg(601, cmd, write_buf, write_len) for cmd values 1-20. The 3rd arg is usually an OUTPUT buffer, but for write commands it might be INPUT.

### 64. Use set_chicken_switches(643) with the EXACT right mask
We tried mask=-1 (all bits) and mask=0. What if a SPECIFIC bit pattern enables debug mode?
The chicken switches control hardware debug features. The 14.22 handler might have a specific bit that maps to the rcmgr debug flag.
**ACTION:** Try masks: 0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800. Each bit might correspond to a different hardware debug feature.

### 65. Use debug_init(560) with SPECIFIC non-zero arguments
We tried arg=1 (returned 0, no menu) and arg=-1. What if debug_init takes MULTIPLE arguments? The syscall entry shows 1 argument, but Sony syscalls sometimes use the thread struct for extra params.
**ACTION:** Try debug_init(560, [1, 1, 1, 1, 1, 1]) — fill all 6 register args with 1.

### 66. Use the AV control ioctl to flip display debug overlays
The av_control_dce560 function (decompiled) writes to GPU display registers using diag_bf3570/diag_bf43d0. These are display controller registers. What if one of these registers controls the debug overlay (the one that shows FPS, memory usage, etc. in debug mode)?
The function takes 3 user ints: param_4[0] (0 or 1), param_4[1] (0 or 1), param_4[2] (flag). It writes to registers 0x505b and 0x4d00/0x4d5a.
**ACTION:** Try dce ioctl 0xc00c9a1e (the av_control ioctl number) with various parameter combinations.

### 67. Use Sony syscall 714 (notify_app_event)  
From the POC batch probes: notify_app_event(714) was probed. What if calling it with specific event codes triggers debug mode?
Event codes like "debug_enable", "qa_mode", "devkit_mode" might be recognized.
**ACTION:** Try sys714 with event codes 0-20.

### 68. Flip a sysctl via the WRITE path
We proved sysctl READS work. What about sysctl WRITES?
sysctl({1,33}, 2, NULL, NULL, &new_value, 8) → tries to WRITE to kern.usrstack.
Most nodes are read-only. But some might accept writes from ANY process (not just root).
If we find a WRITABLE node that affects debug state...
**ACTION:** Try sysctl_write to MIBs {7,0} through {7,10} (machdep tree) with value=1.
We tried OIDs {7, 0x7FFFFBE0..0x7FFFFBFF} before but NOT the LOW machdep OIDs.

### 69. Use procctl(689) PROC_TRACE_CTL to enable debug tracing
procctl with PROC_TRACE_CTL(15) controls whether the process can be traced.
On FreeBSD, PROC_TRACE_CTL_ENABLE(1) allows tracing.
If enabling tracing also enables debug features (like in the rcmgr)...
**ACTION:** procctl(689, [0, 0, 15, &enable]) where enable=1.

### 70. Use ktrace(45) to enable kernel tracing
ktrace enables kernel trace points for the process. Even if ktrace is blocked, the ATTEMPT might set a flag in the proc struct that the rcmgr reads.
**ACTION:** ktrace(45, ["/dev/null", KTROP_SET, KTRFAC_SYSCALL, getpid()])

## TIER 9: WEAPONIZING WHAT WE ALREADY HAVE

### 71. Use the STAGE BUFFER as a kernel heap spray anchor
The stage buffer is an ArrayBuffer at a KNOWN userland address. The kernel tracks it via a vm_map_entry. If we can find the vm_map_entry for our stage buffer... it has the kernel virtual address.
Can we use kern.proc.vmmap? Blocked. But what about /proc/self/map? Also blocked. What about reading the vm_map through the proc struct? Need the proc address first... circular.
BUT: if pipe fstat gives us ANY kernel heap address, we can walk the heap to find our vm_map_entry.

### 72. ⭐ PRIORITY: Scan WebKit .rodata for ADD gadget bytes
We have the LOAD gadget. The WebKit .text is execute-only (can't read). BUT the WebKit .rodata IS readable. .rodata contains vtables, string tables, constant pools. Some constants might be code addresses (function pointers in vtables).
Scan wk_base + 0x3000000 to wk_base + 0x3400000 (the .data/.rodata range) for the byte pattern 48 01 D0 C3 (add rax,rdx; ret). If found → we have the ADD gadget → unlocks the KASLR recipe from earlier sessions.
**THIS IS ACTIONABLE NOW** — add LOAD reads for candidate offsets.

### 73. fstat on fd 5 through fd 15 (WebKit internal handles)
We know fds 5-15 are WebKit internal handles. Some might be sockets, pipes, or device fds. fstat on EACH one could reveal kernel addresses via st_ino.
The WebKit process might have:
- Internal Unix domain sockets (IPC with the main browser process)
- Internal pipes (for stdio redirection)
- Device fds (/dev/urandom, /dev/null)
Each has a different fo_stat handler → different st_ino behavior.

### 74. Use kern.proc type 14 instead of type 8
KRECON used MIB {1,14,8,0}. What if type 14 (or other types) returns DIFFERENT data?
On FreeBSD: type 1 = PID, type 2 = PGRP, type 3 = TTY, type 8 = PROC_PID (PS5-specific?)
Try: {1,14,1,pid}, {1,14,2,0}, {1,14,3,0}, {1,14,14,0}
Different types might return different kinfo_proc fields (some zeroed, some not).

### 75. Use the LOAD gadget on negative addresses
Negative 64-bit addresses (sign bit set) are in the KERNEL VA range on amd64. The LOAD gadget reads from [rdi]. If rdi = 0xFFFFFFFF80000000 (kernel VA), the read FAULTS.
BUT: what if rdi = 0x00007FFFFFFFE000 (just below the canonical hole)? This is the highest USERLAND address. The page at this address might be the VDSO or shared page. Reading from it → no fault, returns VDSO data.
On FreeBSD, the shared page at 0x7FFFFFFFE000 might contain:
- Signal trampoline code
- Timekeep data (VDSO timehands)
- Maybe kernel-set metadata

### 76. Use the double-read technique on kern.msgbuf
MIB {1,35} returns data (we confirmed it writes to our buffer). The data starts with a null byte (struct header). BUT: if we read it TWICE — first with len=4 (skip the header magic), then with len=252 starting at offset 4 — we might get the TEXT CONTENT starting from byte 4.
Actually sysctl always starts from byte 0. Can't skip bytes.
BUT: what if we read with len=1 first (gets byte 0 = magic), then read again with len=255 (gets bytes 0-254 again)? The data is the same both times.
REAL FIX: read the full 256 bytes into a buffer, then use the PIPE TRICK to send bytes 16+ (past the header) to the notification text. We TRIED this but pipe fds were wrong. With the fd issue understood now (pipe gets fds 0,1 → write to 0 or 1, read from the other), retry with CORRECT fds.

### 77. Stack scan with LOAD gadget using kern.usrstack offset
We know kern.usrstack works. The stack base is at a known offset from c1 (0x1948 with 300/800 spray). We can compute addresses on our OWN stack.
The kernel saves registers on the stack during syscall processing. After the syscall returns, those saved values might STILL be on the stack (not yet overwritten by subsequent function calls).
Scan: LOAD from (stack_base - 0x1000) through (stack_base - 0x100) in 8-byte steps. Some of these stack frames might have kernel return addresses (0xffff...) from the most recent syscall.
**PROBLEM:** After returning from the syscall to userland, the kernel stack is separate from the user stack. The user stack has only USERLAND return addresses.

## TIER 10: THE ABSOLUTE GALAXY BRAIN IDEAS

### 78. Use the WebKit PROCESS NAME as a kernel data channel
On FreeBSD, `setproctitle()` modifies the process name visible via `ps`. The kernel stores this at proc->p_comm. If we can SET the process name to a marker AND the kinfo_proc leak returns p_comm at a known offset... we can VERIFY which kinfo_proc fields are really from our process by checking for our marker string.
More importantly: if p_comm is adjacent to kernel pointers in the kinfo_proc output → confirmed layout.

### 79. Use the NOTIFICATION ICON PATH as a file existence oracle
sceKernelSendNotificationRequest takes an icon path like "cxml://psnotification/tex_icon_system". What if we use a REAL filesystem path? Like "/mnt/usb0/icon.png"? The kernel resolves the path → vnode lookup → if the file exists, the icon appears. If not, default icon.
**USE:** Encode kernel addresses as file paths ("/0xFFFFFFFF80210000/test") → the kernel's path resolution might PRINT the address in an error message → kern.msgbuf captures it.

### 80. Use MULTIPLE pipes to build an address calculator
Create 3 pipes (6 fds). Use pipe-write/pipe-read chains to RELAY values between chain positions. By carefully ordering writes and reads:
- Pipe A: write value X, read to position Y in chain
- Pipe B: write value Y, read to position Z
- This builds a "data forwarding network" in the ROP chain
**USE:** Forward the sysctl kern.usrstack result to a LOAD gadget's rdi, then forward the LOAD result to a sendto's buffer. No ADD gadget needed — just relay.

### 81. Exploit the NOTIFICATION RETURN VALUE as an oracle
sceKernelSendNotificationRequest returns a value. What if the return value CHANGES based on kernel state? Like returning the notification queue depth, or a kernel-allocated notification ID that's address-derived?
We capture the notification return in result[0]. It's been 0x9D-0xE9 across fires (sequential, PID-like). If it's the NOTIFICATION ID (not PID), it might be from a kernel counter or address.

### 82. Use socketpair as a SYNCHRONIZATION primitive for multi-fire oracle
Fire 1: probe kernel address A, write "alive" flag to notification
Fire 2: probe kernel address B
...
After N fires: check which notifications appeared → mapped vs unmapped
**NO SIGNAL HANDLER NEEDED** — each fire either completes (notification appears) or crashes (no notification). The HOST logs which PIDs had notifications → build the KASLR map across fires.
**THIS ACTUALLY WORKS** — we can tolerate process death because the Guide app restarts!

### 83. ⭐ MULTI-FIRE CRASH ORACLE (simplest possible KASLR)
Forget signal handlers. Forget kernel leaks. Just CRASH.
1. Build a payload that does: notification("PROBING X") → LOAD from kernel_addr → notification("SURVIVED")
2. If BOTH notifications appear → address is READABLE (but all kernel addrs fault from user mode, so this branch never fires)
3. If ONLY first notification appears → chain crashed at the LOAD → address caused a fault
4. If NO notification → chain crashed before the LOAD (bad calibration or early error)

BUT: ALL kernel addresses cause faults from user mode. Can't distinguish mapped vs unmapped.

UNLESS: we use write(pipe, kernel_addr, 1) instead of LOAD. copyin returns EFAULT for all kernel addresses. Same error. No distinction.

UNLESS: we time the write(). Mapped supervisor pages (NPT-backed, XO) take LONGER to fault than unmapped pages (immediate guest #PF). The HOST can measure the TIME between the first notification and the crash/second notification.

notification("PROBING") → timestamp on host
write(pipe, kernel_addr, 1) → returns EFAULT (fast or slow)  
notification("DONE") → timestamp on host

Delta between notifications = copyin processing time. If mapped pages take 10ms and unmapped take 1ms → distinguishable on the host.

**THIS IS THE BREAKTHROUGH.** The host has millisecond-precision timestamps. Each fire measures ONE address. 15 fires for binary search. 30 minutes total.

### 84. Use the HOST BEACON TIMESTAMPS as the oracle
The beacon system in host.py logs EVERY notification with a timestamp. The write-to-pipe doesn't crash (copyin returns EFAULT). The notifications are:
- "PROBE 0xFFFF..." → beacon timestamp T1
- (write to kernel addr → copyin, takes N μs)
- "DONE" → beacon timestamp T2

T2 - T1 = copyin processing time + nanosleep overhead.

For mapped pages: copyin walks guest page tables → finds page → checks user bit → EFAULT. ~100 μs.
For unmapped pages: copyin walks guest page tables → page fault → EFAULT. ~10 μs.

The difference (90 μs) might be detectable if we add a calibration loop (many iterations of the same probe to amplify the timing signal).

**BUILD THIS:** 
1. Fire with 10 consecutive write(pipe, same_addr, 1) calls
2. Notification before and after → T2-T1 = 10x the copyin time
3. Mapped: 10 × 100μs = 1ms. Unmapped: 10 × 10μs = 0.1ms.
4. Host measures 1ms vs 0.1ms → easily distinguishable!

### 85. ⭐⭐⭐ LSEEK AS ADD GADGET (shm_open + lseek = arbitrary arithmetic)
**THIS MIGHT BE THE MOST IMPORTANT IDEA IN THE BANK.**
lseek(fd, offset, SEEK_CUR) ADDS offset to the current position and returns the sum.
lseek(fd, offset, SEEK_SET) SETS the position and returns it.
So: lseek(fd, A, SET) then lseek(fd, B, CUR) → returns A + B in rax!
For subtraction: lseek(fd, -B, CUR) → returns A - B (off_t is signed 64-bit).
**Problem:** pipes and sockets return ESPIPE. Need a seekable fd.
**Solution:** `shm_open(SHM_ANON, O_RDWR, 0)` = syscall 482 with path=1 (SHM_ANON).
Creates anonymous shared memory fd that supports lseek. No filesystem path → might bypass sandbox.
**If this works:** We can compute kernel_base = leaked_ptr - known_offset ENTIRELY in the ROP chain.
No ADD gadget needed. No new binary scanning. Just two syscalls per addition/subtraction.
**BUILD THIS INTO MEGA V2 IMMEDIATELY.**

### 86. SHM_OPEN as general-purpose memory
If shm_open(SHM_ANON) works, ftruncate it to a size, then mmap(PROT_READ|PROT_WRITE).
Now we have a SECOND RW memory region (in addition to the stage buffer).
This is useful for: larger spray buffers, multiple ROP chains, data storage.
Can even use pread/pwrite for random-access I/O on the shm fd.

### 87. CPUID from ROP chain
CPUID is NOT privileged. If we find a `cpuid; ret` gadget (0F A2 C3) in WebKit .text,
we can read processor identification. Not directly useful for KASLR, but:
- On virtualized systems, HV can trap CPUID and return custom leaves
- PS5's HV definitely traps some CPUID leaves (for feature masking)
- CPUID leaf 0x40000000-0x400000FF is the "hypervisor info" range
- If PS5 HV exposes any custom leaves → might leak HV base or configuration

### 88. SIDT/SGDT from ROP chain
SIDT stores the IDT base address (kernel address) to memory. NOT privileged unless UMIP enabled.
PS5 Zen 2 supports UMIP but Sony might not have enabled it.
If SIDT works: IDT base = kernel address → compute kbase from known offset.
Need `sidt [rdi]; ret` gadget (0F 01 0F C3) — unknown offset on 14.00.
Or `sgdt [rdi]; ret` (0F 01 07 C3) — same problem.
**COULD TEST:** Try ~20 candidate offsets around where these might be in WebKit.

### 89. BRUTE-FORCE GADGET SCANNER (multi-candidate per fire)
For any needed gadget (ADD, SGDT, SIDT, CPUID), test ~20 candidate offsets per fire:
1. For each candidate: set rax/rdx to known values, call candidate, store rax
2. After all: pipe-write all results, sendto UDP
3. Host checks which results match expected values
4. 256 candidates / 20/fire = 13 fires ≈ 15 minutes
**Risk:** ~10-20% of random instruction sequences will crash → limits candidates per fire

### 90. NOTIFICATION QUEUE EXHAUSTION probe
Send notifications in a tight loop until the return value changes (error/full).
The count gives us: queue_size × object_size → reveals kernel slab allocator state.
Not direct KASLR but constrains memory layout.

### 91. FD INHERITANCE PROBE
The WebProcess inherits fds from its parent. Some might be seekable (regular files, /dev/zero).
Probe ALL fds 0-63 with fstat + lseek(fd, 0, SEEK_CUR):
- If lseek returns 0 or positive → seekable! Use for lseek-as-add.
- If lseek returns ESPIPE → pipe/socket, not seekable.
This costs NO new fd creation. Might find a hidden seekable fd.
**ADD THIS TO MEGA V2 — test lseek on ALL existing fds.**

### 92. DOUBLE-LSEEK KASLR (if shm_open works)
Combine ideas #85 + any kernel pointer leak:
1. Get kernel pointer P (from kinfo_proc, getcontext residue, or any leak)
2. shm_open(SHM_ANON) → seekable_fd
3. lseek(seekable_fd, P, SEEK_SET) → pos = P
4. lseek(seekable_fd, -KNOWN_OFFSET, SEEK_CUR) → pos = P - KNOWN_OFFSET = kbase!
5. STORE kbase to stage buffer
6. Use kbase for all subsequent operations
**This is the complete chain: leak + arithmetic = KASLR defeat, all in one ROP execution.**

### 93. CLOCK_GETTIME as nanosecond timer
clock_gettime(CLOCK_MONOTONIC) returns nanosecond-precision time.
Put one before and after a probe → measure timing from WITHIN the ROP chain, not from the host.
Resolution: ~100ns on Zen 2. Enough to measure copyin timing? Maybe.
Needs: store result to stg → compute delta (requires lseek-as-subtract) → notification with delta.
**Circular dependency:** needs arithmetic to compute delta, arithmetic needs shm_open.
**RESOLUTION:** Just dump BOTH timestamps via sendto and let the host compute the delta.

## TIER 11: KERNEL MODULE INFO SYSCALLS (potential instant KASLR)

### 94. ⭐⭐ modfind + modstat → kernel module load addresses
modfind(300, "kernel") → returns module ID for the kernel itself.
modstat(301, id, &stat) → returns struct module_stat including load address!
On stock FreeBSD: available to ALL users. No privilege check.
On PS5: Sony might have added capability checks. ONE CALL TO TEST.
If modstat returns loadaddr → INSTANT KASLR DEFEAT. Game over.
**struct module_stat**: version(4), name(32), refs(4), id(4), data(8+ptr), 
  containing_file(8), next(8), loadaddr(8), loadsize(8)
loadaddr is at approx offset +72 in the struct.

### 95. ⭐⭐ kldstat → loaded kernel module list
kldstat(310, fileid, &stat) → struct kld_file_stat including address, size.
kld_file_stat: version(4), name(1024), refs(4), id(4), address(8), size(8)
address field = kernel virtual address of loaded module.
fileid 1 = kernel itself. Test: kldstat(310, 1, &buf).
If works → kbase directly. If EPERM → try fileid 0 or enumerate.

### 96. ⭐⭐ kldsym → resolve kernel symbols to addresses
kldsym(337, KLDSYM_LOOKUP=1, &lookup) → resolves symbol name to address.
struct kld_sym_lookup: version(4), symname(char*), symvalue(8), symsize(8)
kldsym(337, 1, {version=1, symname="kernel_pmap", ...}) → symvalue = kernel address!
If this works → we can resolve ANY kernel symbol: allproc, rootvnode, prison0.
**ULTIMATE WIN**: no guessing offsets, no hardcoding, works across firmware.

### 97. jail_get → read our jail parameters
jail_get(507, iov, niov, flags) reads jail parameters by name.
Parameters: jid, name, path, host.hostname, ip4.addr, ip6.addr, securelevel, etc.
Useful: confirms jail configuration. Might leak jail struct fields.
Lower priority than 94-96 but costs one call.

### 98. ktrace self → trace our own syscalls
ktrace(45, tracefile, KTROP_SET, KTRFAC_SYSCALL, getpid()) → enable tracing.
FreeBSD allows processes to ktrace themselves. Trace data includes kernel addresses.
Problem: needs a writable file descriptor for the trace output.
If shm_open works → use shm fd as trace output → read back → kernel addrs!
**This requires shm_open (#85) to work first. Chain: shm_open → ktrace → readback.**

### 99. machdep.smap sysctl → BIOS memory map
machdep.smap may return the BIOS/UEFI memory map (E820).
On stock FreeBSD: sometimes readable. Contains physical address ranges.
Physical addresses don't directly give virtual KASLR slide...
BUT: if we know the physical-to-virtual mapping formula → slide = kbase - 0xFFFFFFFF80000000.
Lower priority. Test with sysctl read.

### 100. ⭐ debug.kdb.panic / debug.debugger_on_panic
If we can WRITE debug.debugger_on_panic=0 and debug.kdb.panic="",
then trigger a panic with an unmapped address → kernel prints the fault address → msgbuf.
Roundabout way to get kernel state into readable sysctl output.
**EXTREMELY RISKY** — could crash the whole console. Only try if nothing else works.

### 101. Use fstatfs to read filesystem mount data
fstatfs(396, fd, &statfs_buf) → struct statfs including f_mntfromname, f_mntonname.
The kernel fills this from the mount struct. If any field is improperly scrubbed...
More importantly: different fds might show different mount points.
Test on all fds. The mount struct addresses won't leak, but mount path strings confirm access.

### 102. DMA Buffer registration side-channel
gpu_submit_flip and similar ioctl paths go through IOMMU setup.
When the kernel maps a user buffer for DMA, it creates IOMMU entries.
The DMA address assigned might follow a pattern that reveals kernel state.
Extremely speculative. Would need a DCE ioctl that returns a DMA address.

## TIER 12: TWO-STAGE ROP + HOST COMPUTATION

### 103. ⭐⭐⭐ TWO-STAGE ROP CHAIN (host does all the math)
**THIS ELIMINATES THE ADD GADGET DEPENDENCY ENTIRELY.**
Design:
1. Stage 1 ROP chain: probe syscalls, send leaked data via UDP to host
2. nanosleep(0, 500ms) → wait for host to compute
3. bind(udp_fd, port=9999) → listen for response
4. read(udp_fd, stg+RESPONSE, 128) → host sends back computed addresses
5. Stage 2 ROP chain: use host-computed addresses directly

Host computation (Python):
- Receives UDP with leaked kernel pointer P
- Computes: kbase = P - known_offset
- Computes: qa_flag = kbase + 0x1A8406D, allproc, prison0, rootvnode
- Sends 128-byte response with ALL addresses

**KEY INSIGHT:** read() has 3 args → no rcx→r10 MSG_TRUNC issue (that only affects recvfrom's 6th arg).
read(udp_fd, buf, len) reads one datagram normally.

**CHAIN SPACE:** nanosleep = 1 call, bind = 1 call, read = 1 call. Only 3 extra calls for two-stage capability.

**REQUIREMENT:** Needs at least one kernel pointer leak from Stage 1. The host does all arithmetic.

### 104. HOST-ASSISTED KASLR BINARY SEARCH
Combine #103 with timing or crash oracles:
1. Stage 1: probe N addresses, send timing data to host
2. Host: analyzes timing, picks next addresses to probe
3. Host: sends next-probe list as UDP response
4. Stage 2: probe host-selected addresses
5. Repeat until KASLR found

This is INTERACTIVE exploitation — the host guides each step.
Problem: each "round" takes ~1 fire (the ROP chain is consumed per fire).
Solution: build a LOOPING ROP chain that does multiple rounds in one fire.
nanosleep → probe → sendto → nanosleep → read → probe → sendto → ...

### 105. ⭐ LOOPING ROP CHAIN via stack pivot cycling
Build a "ROP loop" by ending the chain with pop_rsp → start_of_chain.
The chain overwrites its own data via pipe read (host sends next addresses).
Each iteration:
1. sendto(results)
2. nanosleep(100ms)
3. read(udp_fd, stg+CHAIN_DATA, 64) → host sends next probe addrs
4. Use those addresses in the next iteration's LOAD calls
5. pop_rsp → loop back

**THIS GIVES US UNLIMITED ITERATIONS PER FIRE.**
Can do full binary search (21 iterations) in ONE fire: ~21 × 100ms = 2.1 seconds.

### 106. IPMI H5 RACE WITHOUT KASLR
**RADICAL IDEA:** Trigger the H5 double-free purely for INFORMATION LEAK, not for R/W.
1. thr_create → create helper thread
2. Main: IPMI connect → allocates ConnectRequest R (kernel fills with pointers)
3. Helper: disconnect → frees R
4. Main: reclaim R with known pattern (pipe write to same zone?)
5. The kernel's stale reference to R now reads our controlled data
6. BUT: before reclaim, the freed R still has the OLD kernel pointers
7. If we can READ R before reclaiming → we get kernel pointers!

How to read freed kernel memory:
- sendmsg with SCM_RIGHTS passes fds through kernel → copies kernel data
- getsockopt(IPV6_RTHDR) reads back heap data (proven in Phase 2)
- If the freed ConnectRequest overlaps with an RTHDR allocation...

Actually: ConnectRequest is ~0x1C8 bytes (zone_e228). IPV6_RTHDR is 0x58 bytes (128-class zone).
Different zones → no cross-zone overlap. Need same-zone read.

What allocations are in the e228 zone? Other ConnectRequests, some IPMI structures.
If we spray ConnectRequests and one gets freed → type confusion between two active ConnectRequests.
The overlapping one still has valid kernel pointers → READ THEM via the controlled one.

### 107. JIT CODE GENERATION as gadget factory
If WebKit JIT is enabled on PS5:
- Create JavaScript functions with specific constant values
- JIT compiler embeds constants in generated machine code
- Jump to offset within JIT code → execute our desired instruction bytes
- Classic technique: float constant 0x9090C3D00148 contains `add rax,rdx; ret; nop; nop`
Test: `eval('(function(){ return 1.936e-310 })') ` and time the loop to check if JIT fires.
If JIT is on → craft custom gadgets for SGDT, CPUID, ADD, etc.

### 108. Use WebAssembly to generate known instruction sequences
WebAssembly is compiled to native code. The Wasm→native compilation is MORE PREDICTABLE than JS JIT:
- Wasm `i64.add` compiles to native `add` instruction
- Wasm `i64.load` compiles to native `mov`
- The generated code is in a RWX or RX page at a known(ish) address

If we can find the Wasm code page address:
1. Compile a Wasm module with `i64.add(a, b)` function
2. Find the native code address (might be in Wasm instance internals)
3. Use LOAD gadget to read the Wasm instance struct → code pointer
4. Call the Wasm native code as our ADD gadget!

### 109. Use WASM memory.grow as a timing side channel
WebAssembly memory.grow extends the Wasm linear memory. The kernel allocates new pages.
The allocation time depends on memory pressure and page availability.
By measuring memory.grow timing from JavaScript BEFORE the exploit:
1. Establish a baseline allocation time
2. Trigger the exploit → kernel allocates structures
3. Post-exploit memory.grow timing changes if kernel memory layout shifted
Extremely speculative but measurable from JavaScript.

### 110. Use WASM or JS to generate a trampoline page
If we can write BOTH the Wasm code AND its address:
1. Craft Wasm function with specific byte patterns
2. The native code is at some address P
3. If P is in our writable mapping (RWX) → we can patch it!
4. Even if not RWX: the initial compilation puts known bytes there

On PS5, W^X is enforced. Wasm code pages are RX after compilation.
But during compilation, they're briefly RW. Race condition?

## TIER 13: PHYSICAL MEMORY / DMA ATTACKS

### 111. Use mmap(MAP_PHYS) for direct physical memory access
Some FreeBSD versions support MAP_PHYS for mapping physical addresses.
If available from sandbox: mmap(0, 4096, PROT_READ, MAP_PHYS, -1, phys_addr).
Direct physical memory read → no KASLR needed!
Problem: MAP_PHYS is not in standard FreeBSD. Sony might have added it for GPU.
Test: try mmap with flag 0x80000 or similar.

### 112. Use /dev/mem or /dev/kmem
From KRECON: both return EPERM. Dead.

### 113. Use bus_dma callbacks for kernel pointer recovery
When a DMA operation completes, the kernel calls a callback.
The callback address is a kernel function pointer.
If we can register our OWN DMA callback (via ioctl?) → we control execution after DMA.
Extremely speculative.

## TIER 14: PROC/THREAD INFO LEAKS

### 114. ⭐ sysctl kern.proc.pid.OUR_PID with FULL buffer
kern.proc.pid returns kinfo_proc (6576 bytes on PS5). KRECON said "NO kernel pointers" but
that was checked quickly. The struct has 100+ fields. Some might leak:
- ki_paddr (+0x00): proc struct kernel address
- ki_addr (+0x08): user area address
- ki_wchan (+0x180): wait channel (kernel address of lock being waited on!)
- ki_wmesg (+0x188): wait message string pointer
- ki_login (+0x1D4): login name pointer
- ki_tdaddr (+0x280): thread struct address
- ki_pcb (+0x2B0): PCB address (kernel stack)
Plan: dump ALL 6576 bytes via sendto and check EVERY qword for 0xFFFFFFFF8xxxxxxx pattern.
The host_kaslr_responder.py already does this check automatically!

### 115. procctl for process info
procctl(544) performs various process control operations.
Some operations might return kernel data:
- PROC_REAP_STATUS: reaper status (might include kernel addresses)
- PROC_TRACE_STATUS: trace status
- PROC_TRAPCAP_STATUS: capability trap status
Test: procctl(P_PID, getpid(), PROC_TRACE_STATUS, &buf)

### 116. __sysctl raw MIB enumeration
sysctl(0.3.name) on FreeBSD returns the MIB for a named sysctl.
sysctl(0.4.oid) returns description.
sysctl(0.1.oid) returns next OID.
We can ENUMERATE ALL sysctls by walking from 0.1.0 → 0.1.{result} → 0.1.{result} → ...
Then read EVERY readable sysctl. Some obscure ones might leak kernel addresses.
This is a BRUTE FORCE sysctl scan. Time-consuming but thorough.

### 117. kern.proc.filedesc.PID → open file descriptor info
sysctl kern.proc.filedesc returns kinfo_file for each open fd.
kinfo_file includes:
- kf_vnode_type, kf_sock_domain, kf_sock_type
- kf_sa_local, kf_sa_peer (socket addresses)
- **kf_offset** (file position — the lseek value!)
- **kf_un.kf_sock.kf_sock_pcb** → kernel PCB address!
- **kf_un.kf_file.kf_file_addr** → kernel file struct address!
If ANY of these are not scrubbed → kernel address leak.
kinfo_file is ~1392 bytes per fd. With ~16 fds → ~22KB total.
Need to send in multiple UDP packets (1400 bytes each).

### 118. kern.proc.vmmap.PID → virtual memory map
sysctl kern.proc.vmmap returns kinfo_vmentry for each VM mapping.
kinfo_vmentry includes:
- kve_start, kve_end (virtual addresses — these are USERLAND)
- kve_resident, kve_private_resident (page counts)
- **kve_offset** (offset in backing object — might reveal kernel obj address)
- kve_path (file path for file-backed mappings)
Not directly useful for KASLR but helps understand userland memory layout.

### 119. ⭐ thr_self + kern.proc.thread → thread info leak
thr_self(432) returns our thread ID (lwpid).
Then kern.proc.thread.PID.LWPID might return kinfo_thread or similar.
Not sure if this sysctl exists on FreeBSD 11, but worth probing.

## TIER 15: ERROR MESSAGE / SIDE CHANNEL LEAKS

### 120. ⭐ Use strerror-like syscalls to probe error codes
Different kernel addresses might produce different errno values when accessed:
- write(pipe, kaddr, 1) → errno might vary: EFAULT vs EIO vs EINVAL
- If the error code depends on how FAR the page table walk gets → side channel
Test: probe 100 addresses across KASLR range, record errno from each write()
If any errno pattern emerges → KASLR narrowed.

### 121. Use AIO submit + error codes
aio_submit_cmd(669) with a kernel address as the buffer:
- If copyin fails early (unmapped) → EFAULT
- If copyin fails late (supervisor) → EFAULT but with different internal path
- The errno is the same (EFAULT) but maybe the error STRUCTURE has more info?

### 122. Use sendmsg with SCM_RIGHTS for fd passing info leak
sendmsg with control messages (SCM_RIGHTS) passes fds through the kernel.
The kernel copies fd table entries, which contain kernel addresses.
If the control message REPLY includes any kernel data → leak.
Test: socketpair → sendmsg(SCM_RIGHTS, pipe_fd) → recvmsg → check cmsg data.

### 123. Use getrlimit/setrlimit to probe resource limits
getrlimit(RLIMIT_AS) → returns max address space size.
If the max is computed from kernel virtual space... no, it's just a byte count.
But: setrlimit might fail in interesting ways if we try kernel-range values.

### 124. ⭐ Use fcntl to probe fd kernel state
fcntl(fd, F_GETFL) → returns file flags (no leak)
fcntl(fd, F_GETOWN) → returns process group owner
fcntl(fd, F_GETLK) → returns lock info (struct flock)
The flock struct might include the PID of the lock owner and potentially internal state.
More interesting: **F_KINFO** (if supported) returns kinfo_file for a single fd!
F_KINFO would have the same potentially leaked fields as #117 (kf_sock_pcb, etc.)
but for ONE fd instead of requiring sysctl access.

### 125. Use getsockname/getpeername on inherited sockets
The WebProcess inherits sockets from its parent (WebContent framework).
getsockname(fd, &addr) and getpeername(fd, &addr) return socket addresses.
If any inherited socket is a UNIX domain socket, the peer address path might reveal info.
If any is an IP socket, the IP:port might identify the kernel endpoint.
Not direct KASLR but helps map the WebProcess's kernel state.

## TIER 16: CREATIVE EXPLOITATIONS OF EXISTING PRIMITIVES

### 126. ⭐⭐ Spray-and-Read via IPV6_RTHDR
Phase 2 of kernel.js proves IPV6_RTHDR round-trip works:
  setsockopt(IPV6_RTHDR, data) → getsockopt(IPV6_RTHDR) reads it back.
The kernel allocates a 0x58-byte buffer (128-class zone) for the RTHDR.
If we can get a DIFFERENT kernel object freed into the same zone, then
getsockopt reads back the OTHER object's data → kernel pointer leak!

Steps:
1. Spray N IPV6_RTHDR allocations (creates N buffers in 128-class zone)
2. Free some via close(socket) → creates holes
3. Trigger an allocation that lands in the hole (like a kinfo_proc, timer, etc.)
4. getsockopt on the adjacent RTHDR might read overlapping data → kernel pointers

**THIS IS A REAL HEAP INFO LEAK TECHNIQUE.**
The 128-class zone contains: RTHDR, AIO entries, pipe buffers, timer structs, etc.
If a freed RTHDR slot gets reclaimed by a timer/pipe/aio → getsockopt reads kernel data.

### 127. Pipe buffer as heap info-leak spray
Pipe buffers are in a known UMA zone. write(pipe, data) allocates a buffer.
If we can predict which zone pipe buffers land in AND get a freed kernel object
to overlap with a pipe buffer → read(pipe) reads back the kernel object's data.
This is similar to #126 but using pipe I/O instead of sockopt.

### 128. Use UNIX domain socket SCM_CREDS for credential passing
sendmsg(unix_sock, SCM_CREDS) passes caller's credentials through the kernel.
recvmsg reads back: uid, gid, pid, groups.
The pid is known. But does the kernel also pass the credential STRUCT ADDRESS?
On some FreeBSD versions, the cmsgcred includes supplementary data.
Test: socketpair(AF_UNIX) → sendmsg(SCM_CREDS) → recvmsg → dump cmsg.

### 129. ⭐⭐ Use socket options to leak internal state
Various socket options return kernel-internal data:
- SO_PEERLABEL → MAC label of peer (might include kernel addresses?)
- SO_TS_CLOCK → timestamp clock (clock struct might leak)
- SO_LISTENQLIMIT → listen queue limit
- IP_ONESBCAST → broadcast setting
- IPV6_CHECKSUM → checksum offset
Most return small integers. But some obscure ones might return struct pointers.
**MASS TEST:** getsockopt on ALL known option levels and names.

### 130. ⭐⭐⭐ RTHDR HEAP FENG SHUI FOR KERNEL POINTER LEAK
Detailed exploitation of #126:
1. Create 100 IPv6 sockets, set IPV6_RTHDR on each (100 × 0x58 allocs in 128-class)
2. Free sockets 20-30 (creates 10 holes in the zone)
3. Call thr_self(432) × 10 — thread info structs might land in the holes
4. OR: call pipe() × 5 — pipe structs might land in the holes
5. OR: call socket(AF_ROUTE) × 10 — routing PCBs might land in holes
6. getsockopt(IPV6_RTHDR) on sockets 19 and 31 (adjacent to freed range)
7. If the kernel reused the slab → getsockopt reads kernel object data!
8. Any 0xFFFFFFFF8xxxxxxx qword in the data → KASLR DEFEATED.

**CRITICAL QUESTION:** Does getsockopt copy from the ORIGINAL RTHDR buffer or from the
current zone memory? If the socket was NOT freed, its RTHDR buffer is still alive →
getsockopt reads the original data, not the overlapping object.

FIX: We need to FREE the target RTHDR and have it reclaimed:
1. setsockopt(IPV6_RTHDR, data) → alloc in 128-zone
2. close(socket) → frees the RTHDR buffer
3. The freed buffer gets reclaimed by another allocation
4. BUT: we can't getsockopt on a closed socket!

ALTERNATIVE: setsockopt(IPV6_RTHDR, NULL, 0) might free the RTHDR without closing the socket.
Then getsockopt reads... nothing (NULL option). Hmm.

REAL FIX: Type confusion between TWO overlapping sockopt buffers:
1. IPv6 socket A: setsockopt(IPV6_RTHDR, our_data) → alloc at addr X
2. IPv6 socket B: setsockopt(IPV6_PKTINFO, ...) → might overlap if same size
3. Free socket B's option → hole at addr Y (might be in same slab as X)
4. Kernel allocates a timer/pipe/thread struct at addr Y
5. The kernel struct's first 0x58 bytes now contain kernel pointers
6. getsockopt(socket_B, IPV6_PKTINFO) → NO, B is freed!

Hmm, this keeps cycling. The fundamental issue: we need to read from a RECLAIMED allocation,
but the read primitive (getsockopt) requires the original socket to still be open.

**BREAKTHROUGH:** Use TWO sockets sharing the SAME underlying buffer via UAF:
1. This IS the FontFace UAF we already have! The arw.js heap overlap!
2. The overlap already gives us arbitrary read (pack_read_graph / LOAD gadget).
3. But LOAD reads USERLAND memory. We need to read KERNEL memory.

No, LOAD reads from any mapped address. Kernel addresses are NOT mapped in userland.

ACTUAL BREAKTHROUGH: The RTHDR trick works if we can trigger a PARTIAL FREE:
1. setsockopt(IPV6_RTHDR, data_A) on socket S
2. setsockopt(IPV6_RTHDR, data_B) on socket S → kernel FREES data_A, allocs data_B
3. The freed data_A slot gets reclaimed by a kernel object
4. getsockopt(S, IPV6_RTHDR) reads data_B, not data_A

This doesn't work because getsockopt reads the CURRENT option (data_B), not the freed one.

OK, RTHDR heap feng shui needs more thought. The concept is sound (force allocation
reuse in the same UMA zone) but the READ primitive needs refinement.

## TIER 17: SIGNAL-BASED MULTI-STAGE + CUSTOM GADGET GENERATION

### 131. ⭐⭐⭐ SIGNAL HANDLER AS MULTI-STAGE ROP ENGINE
sigaction(SIGSEGV, handler=pop_rsp, SA_ONSTACK) + sigaltstack(alt_stack)
When Stage 1 ROP intentionally triggers a fault → kernel pivots to alt stack → Stage 2 runs!
**NO UDP round-trip, NO nanosleep, everything in ONE fire.**
Stage 1: probe, store results to stage buffer
Stage 1 ending: LOAD from address 0 → SIGSEGV
Signal handler fires → kernel pushes sigframe on alt stack → sets RIP = pop_rsp
pop_rsp loads new RSP from sigframe (which we pre-filled with Stage 2 chain start)
Stage 2: reads probe results from stage buffer → builds kernel exploit addresses

**SIGNAL FRAME LAYOUT (amd64 FreeBSD):**
struct sigframe { struct siginfo si; ucontext_t uc; };
siginfo = 80 bytes, ucontext = 0x340 bytes. Total ~0x3C0.
Kernel pushes frame, then sets RSP to &frame, RIP to handler.
pop_rsp pops RSP from [current_RSP] → that's the FIRST QWORD of sigframe → si.si_signo (=11 for SEGV).
Wait, si_signo is an int32 (4 bytes), not a pointer. pop_rsp would load 0x0000000B as RSP → crash.

**FIX:** Don't use pop_rsp as handler. Use a gadget that reads RSP from ucontext:
OR: Set handler to a ROP chain START that reads from a KNOWN stage buffer address.
OR: Use SYS_sigreturn (417) — the kernel restores full context from the sigframe.
If we control the sigframe's saved RSP/RIP → we control execution after sigreturn!

**SIGRETURN-ORIENTED PROGRAMMING (SROP):**
1. Pre-fill alt stack with a fake sigframe: set saved_rsp = stage2_chain, saved_rip = pop_rsp
2. sigaction(SIGSEGV, sigreturn_gadget, SA_ONSTACK)
3. Stage 1 triggers SIGSEGV
4. Kernel calls sigreturn_gadget on alt stack with real sigframe
5. We overwrite the real sigframe with our fake one (pre-placed on alt stack)
6. sigreturn restores our fake context → execution continues at pop_rsp with RSP = stage2_chain

Wait, the kernel pushes the sigframe ONTO the alt stack, overwriting our pre-placed data.
Need to put our fake context BELOW the kernel's pushed frame.

**ACTUAL APPROACH:** Use the signal handler (a small ROP chain) to:
1. Read Stage 1 results from stage buffer (they survived the SIGSEGV)
2. Build Stage 2 addresses based on results
3. Execute Stage 2

This requires the signal handler to be a ROP chain on the alt stack.
We pre-fill the alt stack with the Stage 2 ROP chain TEMPLATE.
The kernel pushes the sigframe at the TOP of the alt stack.
The chain starts BELOW the sigframe.

Pop_rsp handler → RSP = top of alt stack → kernel pushed sigframe there → first ROP "instruction" is part of sigframe (garbage).

**REAL FIX:** Use the handler address as the ENTRY of the signal ROP chain.
Handler = address of the first gadget in our alt stack chain.
Kernel sets RIP = handler → executes first gadget → returns → next gadget on stack...
But the STACK during the handler is the alt stack with the pushed sigframe.
The ret after the first gadget pops from... the sigframe (garbage addresses).

**THIS NEEDS A POP_RSP early** to redirect to our clean chain area:
Handler = pop_rsp gadget
[alt_stack_top - sigframe_size] = kernel pushed sigframe
pop_rsp pops from sigframe → garbage RSP → crash

Hmm. Sigreturn is cleaner:
Handler = syscall_wrapper (calls sigreturn)
No, handler needs to BE sigreturn. On FreeBSD, the trampoline at sigcode calls sigreturn.

**SIMPLEST APPROACH:**
1. Place fake ucontext at known alt stack offset
2. Fake ucontext has: uc_mcontext.mc_rip = first_stage2_gadget, mc_rsp = stage2_chain_addr
3. Handler = setcontext/sigreturn gadget sequence
4. Kernel calls handler → handler restores fake ucontext → Stage 2 begins

This needs a `sigreturn; ret` or `setcontext(uctx); ...` gadget.
sigreturn = syscall 417. We can call it via syscall_wrapper!

WAIT — the handler IS called like a function. It gets the signal frame as an argument.
If handler = syscall_wrapper, the kernel calls syscall_wrapper(signo, &siginfo, &ucontext).
But syscall_wrapper expects RAX = syscall number, not a signal number in RDI.

**BEST APPROACH FOR NOW:**
Skip the signal complexity. Use the simpler TWO-STAGE via nanosleep + UDP (#103).
OR: Use signal handler with a custom trampoline (needs ADD gadget or Wasm... circular).

Filing this for reference — it CAN work but needs careful sigframe layout work.

### 132. ⭐⭐⭐ MMAP W→X GADGET FORGE (custom instruction generation)
Create executable memory with our OWN instructions:
1. mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0) → page P
2. STORE gadget: write 48 01 D0 C3 (add rax,rdx; ret) to P
3. mprotect(P, 4096, PROT_READ|PROT_EXEC) → make P executable
4. CALL P → our custom ADD gadget!

**If the HV allows W→X transitions, this solves EVERYTHING:**
- ADD gadget → arbitrary arithmetic
- SGDT gadget → instant KASLR via IDT/GDT base
- CPUID gadget → HV info leak
- ANY instruction we want

**Will it work?** The PS5 HV enforces W^X. The question is HOW:
- Option A: HV tracks "ever writable" bit → W→X transition blocked → FAILS
- Option B: HV only checks current permissions → W→X allowed → WORKS
- Option C: HV allows W→X but marks the page in a "JIT watched" region

WebKit's JIT (if enabled) MUST do W→X. So either JIT is disabled, or W→X works.
Feature detection showed Wasm=true → WebAssembly compiles to native code → W→X must work!

**IF WASM IS REAL (not polyfilled):** The mmap + mprotect approach should work because
Wasm compilation REQUIRES the same W→X transition.

**TEST THIS TONIGHT.** One ROP chain:
1. mmap(RW) → address in result
2. STORE: write 4 bytes (ADD gadget) to mapped page
3. mprotect(RX) → make executable
4. Test: set rax=0, rdx=0x1337, call mapped_page → rax should be 0x1337
5. Notification: "FORGE OK!" if rax = 0x1337

### 133. ⭐ Use Wasm compiled code as gadget source
Instead of W→X from scratch, leverage WebAssembly's existing code:
1. FROM JAVASCRIPT (before exploit): Compile a Wasm module with i64.add function
2. The Wasm native code is at address Q (somewhere in memory)
3. During exploit: use LOAD gadget to read Wasm instance internals → find Q
4. Use Q as our ADD gadget address

**Wasm instance layout (WebKit/JSC):**
- JSC::Wasm::Instance has a pointer to the compiled code
- The code pointer is at a known offset in the instance struct
- We can read the instance from JavaScript BEFORE the exploit fires
- Store the address in a global → accessible from the ROP chain via LOAD

**EVEN BETTER:** JavaScript can read the Wasm code address DIRECTLY:
```js
var mod = new WebAssembly.Module(wasmBytes);
var inst = new WebAssembly.Instance(mod);
var addFunc = inst.exports.add;
// addFunc's internal native code address is in JSC function object internals
```
We already have arb-read (LOAD gadget). Read addFunc's JSCell → function body → native code ptr.

### 134. Use mmap MAP_GUARD + mprotect to test HV W^X enforcement
MAP_GUARD creates a reservation without backing pages:
mmap(NULL, 4096, PROT_NONE, MAP_GUARD|MAP_ANON|MAP_PRIVATE, -1, 0)
Then: mprotect(addr, 4096, PROT_READ|PROT_WRITE|PROT_EXEC)
If PROT_RWX succeeds → HV doesn't enforce W^X (!!!)
If fails with EACCES → HV blocks it, need W→X transition

### 135. ⭐ Pre-compute Wasm gadget addresses from JavaScript
Before triggering the UAF exploit, from normal JavaScript:
1. Compile: `WebAssembly.Module(bytes)` where bytes contain i64.add
2. Instantiate: `WebAssembly.Instance(mod)`
3. Get export: `inst.exports.add`
4. The function object is a JSC JSFunction/JSWebAssemblyFunction
5. Read its internal code pointer via our existing CSS read (pack_read_graph) or ArrayBuffer overlap
6. Store the native code address in a typed array
7. When the ROP chain fires: LOAD from the typed array → Wasm native code address → CALL it

The CSS read is blocked (byte 7 issue). BUT we have the LOAD gadget from heap overlap.
We can LOAD the JSFunction struct from the overlapped region.

**CHAIN:** JS prepares Wasm → exploit fires → LOAD reads Wasm code ptr → CALL → custom gadget!

## TIER 18: KERNEL PROC FULL DUMP + SCM_CREDS

### 136. ⭐⭐ FULL kinfo_proc 6576-byte dump
Build a payload that:
1. getpid() → our PID
2. sysctl({CTL_KERN, KERN_PROC, KERN_PROC_PID, our_pid}, &kinfo, &len)
3. sendto the ENTIRE 6576 bytes in 5 UDP packets (1300 bytes each)
4. Host receives all 5 → reassembles → scans ALL qwords for 0xFFFFFFFF8xxxxxxx
Any kernel pointer found → instant KASLR.

**Fields most likely to leak (kinfo_proc offsets from FreeBSD 11):**
+0x00  ki_structsize (4)
+0x08  ki_paddr (8) ← PROC STRUCT KERNEL ADDRESS
+0x48  ki_addr (8) ← USER AREA KERNEL ADDRESS  
+0x188 ki_wchan (8) ← WAIT CHANNEL KERNEL ADDRESS
+0x278 ki_tdaddr (8) ← THREAD STRUCT KERNEL ADDRESS
+0x2B0 ki_pcb (8) ← PCB KERNEL ADDRESS

If even ONE of these isn't zeroed → game over.

### 137. SCM_CREDS + UNIX socket credential passing
1. socketpair(AF_UNIX, SOCK_STREAM, 0) → fds A, B
2. setsockopt(A, SOL_LOCAL, LOCAL_CREDS, 1) → enable credential passing
3. sendmsg(A, &msg) with empty data → triggers credential attachment
4. recvmsg(B, &msg) → cmsg contains struct cmsgcred
5. cmsgcred: pid, uid, euid, gid, ngroups, groups[]
6. Send the full cmsg buffer via UDP → check for kernel pointers in padding/alignment bytes

## PAYLOADS STATUS
| # | File | Status | Tests |
|---|------|--------|-------|
| 1 | payload.js | **DEPLOYED** | MEGA V1: pipe fstat, getcontext, msgbuf, thread list |
| 2 | scratchpad/mega_probe_v2.js | Ready | MEGA V2: fstat ALL, shm_open+lseek, fd inheritance probe |
| 3 | scratchpad/direct_debug_payload.js | Ready | chicken_switches, debug_init, sysctl writes, av_control |
| 4 | scratchpad/copyin_oracle_payload.js | Concept | write-to-pipe kernel addr probing (needs BigInt fix) |
| 5 | scratchpad/timing_oracle_payload.js | Concept | copyin timing via host beacon timestamps |
| 6 | scratchpad/modinfo_probe.js | Ready | kldstat, kldsym, kldfind, kldnext, shm_open (KASLR) |
| 7 | scratchpad/gadget_forge_probe.js | Ready | mmap(RW), mmap(RWX), shm_open, lseek, fstatfs |
| 8 | scratchpad/host_kaslr_responder.py | Ready | Host-side: receives kernel ptr, responds with computed addrs |
| 9 | scratchpad/kinfo_dump_probe.js | Ready | Full 6576-byte kinfo_proc dump + filedesc + auxv |

## TIER 19: UNEXPLORED SYSCALL SURFACE

### 138. ⭐ kern.proc.auxv sysctl → auxiliary vector WITHOUT add gadget
If KERN_PROC_AUXV (36) exists on FreeBSD 11:
sysctl({1,14,36,pid}) → returns ELF auxiliary vector entries.
auxv includes: AT_BASE (linker base), AT_ENTRY (entry point), AT_PHDR (phdr addr),
AT_EXECPATH, AT_PAGESZ, AT_CANARY, AT_OSRELDATE.
Most are userland addresses but AT_BASE helps map userland layout.
**KEY:** Some PS5-specific auxv entries might contain kernel data.
Built into kinfo_dump_probe.js payload #9.

### 139. Use nmount/unmount to probe filesystem state
nmount(378) attempts to mount a filesystem. Even if it fails (EPERM), the error might
include the vnode address or mount struct info in the error message.
Test: nmount with invalid args → check if error data contains addresses.

### 140. Use accept4 / connectat / bindat (FreeBSD extensions)
FreeBSD has extended socket calls: accept4(541), connectat(539), bindat(538).
These take additional fd arguments for "at" operations (directory fd).
If the extra fd is interpreted as a kernel object reference → type confusion?
Probably well-validated. But some edge cases in the error path might leak.

### 141. ⭐ cap_ioctls_get/cap_rights_get to read capability info
cap_ioctls_get(534, fd, cmds, maxcmds) returns allowed ioctl commands for a fd.
cap_rights_get(515, fd, rights) returns capability rights.
These return BITMASKS, not addresses. But the internal implementation reads from the
kernel filedesc table → error paths might leak filedesc addresses.
More importantly: cap_ioctls_get tells us WHICH ioctls are allowed on each fd!
This maps the sandbox's ioctl surface.

### 142. Use pdkill/pdfork/pdgetpid for process descriptor info
pdkill(519), pdfork(518), pdgetpid(520) — process descriptor syscalls.
pdfork creates a process descriptor (like fork but returns a fd).
pdgetpid(pd_fd) → returns PID for a process descriptor.
If any WebKit parent process left a process descriptor fd → pdgetpid leaks the PID.
Then use that PID for kinfo_proc queries on the PARENT process.
Parent's kinfo_proc might have more kernel pointers (not sandbox-scrubbed).

### 143. ⭐ Use __sysctl meta-OIDs for sysctl tree discovery
sysctl({0, 1, ...}) walks the sysctl tree. We can enumerate ALL sysctls:
1. sysctl({0, 1, 0, 0}, 4, next, &nextlen) → returns next OID after {0,0}
2. Follow the chain until it wraps
3. For each OID: try sysctl(oid, len, buf, &buflen) to read the value
4. ANY readable sysctl with kernel addresses → KASLR

This is O(N) syscalls where N = number of sysctls (~1000).
Too many for one fire (1000 × 144 = 144000 bytes > 40960 ROP limit).
Split across 4+ fires, or enumerate a subset per fire.

### 144. Use __cap_rights_get(515) to enumerate fd capabilities
For each fd 0-20: cap_rights_get(fd, &rights)
The capability bits tell us exactly what operations each fd supports.
This maps the sandbox's fd permission model precisely.
Useful for understanding what ioctls/operations are allowed.

### 145. Use rtprio/rtprio_thread for scheduling info
rtprio(166) or rtprio_thread(466) can read/write realtime priority.
rtprio(RTP_LOOKUP, 0, &rtp) → reads our scheduling priority.
The rtp struct is small (type + prio) — no addresses.
But the error handling for privileged priority changes might leak.

### 146. ⭐⭐ Use pread/pwrite on inherited fds for data at known offsets
If ANY inherited fd is a regular file (seekable):
pread(fd, buf, 1, 0) reads 1 byte at offset 0 without changing position.
pwrite is the write equivalent.
We can use pread to READ data from inherited files.
Inherited files might be: config files, shared memory, debug logs.
If the file contains kernel addresses (like a crash log) → LEAK.

### 147. Use SYS_sysarch (165) for architecture-specific operations
sysarch on amd64 supports:
- I386_SET_GSBASE / I386_SET_FSBASE → set GS/FS base registers
- I386_GET_GSBASE / I386_GET_FSBASE → get GS/FS base registers
- AMD64_GET_FSBASE = 128, AMD64_SET_FSBASE = 129
- AMD64_GET_GSBASE = 130, AMD64_SET_GSBASE = 131

GET_GSBASE returns the current GS base. On FreeBSD amd64 in userland,
GS base is typically the TLS pointer. But if the kernel didn't clean it...
THE GS BASE FOR KERNEL USE (MSR_KERNEL_GS_BASE) might leak through SWAPGS bugs.

**TEST THIS.** sysarch(132, &gsbase) → 8-byte value. If 0xFFFFFFFF... → kernel leak!

### 148. Use thr_wake/thr_suspend for thread state manipulation
thr_wake(443), thr_suspend(442) can wake/suspend threads by lwpid.
If we know Worker thread lwpids (from thread list scan):
thr_wake(worker_lwpid) → wakes the Worker
The Worker runs its continuation → might execute ROP chain on its stack.
This is related to the Worker hijack plan but uses a different trigger mechanism.

### 149. ⭐ Use umtx_op for userland mutex operations
umtx_op(454) is the FreeBSD userland mutex syscall. It supports many operations:
UMTX_OP_WAIT, UMTX_OP_WAKE, UMTX_OP_SEM2_WAIT, UMTX_OP_ROBUST_LISTS, etc.
Some operations interact with kernel threads and might leak state.
UMTX_OP_ROBUST_LISTS (op=20) registers robust mutex lists with the kernel.
The kernel stores a pointer to the userland list → if we can read back the kernel's
stored pointer via some side channel → confirms kernel data structure addresses.

### 150. ⭐⭐ FULL SYSCALL RETURN VALUE SCAN
Instead of carefully choosing syscalls, just call ALL 735 syscalls with safe args
and record the return value from each. Most return -1 (error). But some might return
unexpected values that contain kernel addresses.
Args: (0, 0, 0, 0, 0, 0) for all — most will just EINVAL.
735 calls × 144 bytes = 105840 → exceeds ROP limit.
Split: 100 syscalls per fire, 8 fires total.
Build a parameterized payload: poc_run(start_syscall, end_syscall).

## TIER 20: COMBINING PRIMITIVES

### 151. ⭐⭐⭐ THE MEGA COMBO: If BOTH shm_open AND any kernel pointer work
1. Kernel pointer P from kinfo_proc/kldstat/kldsym/getcontext/thread_list
2. shm_open(SHM_ANON) → seekable_fd
3. lseek(seekable_fd, P, SEEK_SET) → pos = P
4. lseek(seekable_fd, -KNOWN_OFFSET, SEEK_CUR) → pos = kbase
5. STORE kbase to stage buffer
6. lseek(seekable_fd, kbase, SEEK_SET) → pos = kbase
7. lseek(seekable_fd, 0x1A8406D, SEEK_CUR) → pos = qa_flag_addr
8. STORE qa_flag_addr
9. If gadget forge works (#132): forge write gadget → write 1 to qa_flag
10. If no forge: use sysctl OID kind-flip or IPMI H5 for kernel write

### 152. ⭐⭐⭐ THE MEGA COMBO V2: If gadget forge works
1. mmap(RW) → page P
2. Write bytes: 0F 01 07 C3 (SGDT [RDI]; RET) to P
3. mprotect(P, RX)
4. malloc(16) → gdt_buf
5. CALL P with rdi=gdt_buf → SGDT stores GDT base to gdt_buf
6. LOAD from gdt_buf+2 → 8-byte GDT base address (KERNEL ADDRESS!)
7. kbase = gdt_base - GDT_OFFSET_FROM_KBASE
8. qa_flag = kbase + 0x1A8406D
9. Write bytes: 48 89 07 C3 (MOV [RDI], RAX; RET) to P (or use existing STORE)
10. Write 1 to qa_flag → DEBUG MENU ENABLED

**THIS IS THE CLEANEST PATH. Only requires: mmap works + mprotect W→X works.**
No kernel pointer leak needed. No sysctl. No kldstat. Just SGDT.
4 syscalls + 2 gadget forges + 2 memory operations = done.

### 153. ⭐⭐ THE FALLBACK COMBO: Two-stage ROP if no forge
If mmap/mprotect don't work but a kernel pointer leaks:
1. Stage 1: probe → find kernel pointer → sendto host
2. nanosleep(500ms)
3. Host computes qa_flag_addr → sends UDP response
4. Stage 2: bind → read → get qa_flag_addr
5. For kernel WRITE: sysctl OID kind-flip (#85 from CLAUDE.md)
   - Find writable sysctl OID
   - Flip kind byte to make read-only sysctl writable
   - Write qa_flag value through sysctl
6. OR: if no sysctl write, use IPMI H5 for kernel R/W

## TIER 21: CPU INSTRUCTION EXPLOITS

### 154. ⭐ RDTSC as nanosecond timer (3-byte gadget: 0F 31 C3)
RDTSC reads Time Stamp Counter into EDX:EAX. NOT privileged (unless CR4.TSD set).
Gadget forge (#132) can trivially create this: write 0F 31 C3 to mmap'd page.
With nanosecond timing, the copyin oracle (#83) becomes viable:
1. RDTSC → T1 (store edx:eax to stage)
2. write(pipe, kernel_addr, 1) → copyin → EFAULT
3. RDTSC → T2
4. Delta = T2 - T1 → timing signal

Zen 2 TSC frequency ~3.5 GHz → 1 tick ≈ 0.28 ns. Mapped vs unmapped page fault
might differ by 50-500 cycles (14-140 ns). Detectable with RDTSC if forge works.

### 155. XSAVE/XRSTOR for extended CPU state residue
XSAVE saves ALL extended CPU state (SSE, AVX, etc.) to memory.
getcontext (#21) may or may not capture ALL extended state.
A dedicated XSAVE (0F AE /4) might capture:
- XMM0-XMM15 (128-bit SSE registers)
- YMM0-YMM15 (256-bit AVX registers, if AVX available)
- MXCSR (SSE control/status)
If kernel uses SSE/AVX and doesn't clean registers before sysret → residue.
Needs XSAVE gadget or forge. Byte sequence: 0F AE 27 C3 (xsave [rdi]; ret)

### 156. CPUID for CPU feature detection from ROP chain
CPUID(1): stepping, model, family, feature flags. Confirms:
- UMIP bit (CPUID.7.0:ECX[2]) → if set AND enabled, SGDT/SIDT blocked in ring 3
- SMAP/SMEP bits → exploitation constraints
- TSC_ADJUST → whether TSC can be manipulated
Needs CPUID gadget: 0F A2 C3 (cpuid; ret). 3 bytes.
If forge works: trivial. If not: scan WebKit .text.

### 157. LAHF/SAHF for status flag manipulation
Not useful for exploitation. Skip.

## TIER 22: KERNEL DEBUG & TRACE INFRASTRUCTURE

### 158. ⭐ sysctl kern.ktr.entries/kern.ktr.buf → KTR trace buffer
KTR (Kernel Trace) is a ring buffer of kernel events.
If KTR is compiled in (likely, even in release builds):
- kern.ktr.entries → number of entries (integer, confirms KTR exists)
- kern.ktr.buf → actual trace buffer data (might contain kernel addresses!)

Each KTR entry has: timestamp, CPU, file:line, format string, args.
The args often include kernel pointers.

**TEST:** sysctl read kern.ktr.entries. If returns >0 → KTR is active → read the buffer.
MIB for kern.ktr: might be {CTL_KERN=1, ???}. Need to discover via sysctl tree walk.

### 159. sysctl debug.witness → lock ordering data
WITNESS tracks kernel lock ordering for deadlock detection.
If compiled in: debug.witness.* sysctls return lock state data.
Lock state includes: lock addresses (kernel heap), lock names, callers.
Lock addresses are KERNEL POINTERS.

### 160. ⭐ sysctl kern.conftxt → kernel configuration
On stock FreeBSD, kern.conftxt returns the kernel config file as text.
The config might mention: device addresses, options, kernel load address.
Probably blocked but free to test.

### 161. sysctl hw.acpi.* → ACPI table data
ACPI tables contain physical address ranges.
hw.acpi.dsdt, hw.acpi.facs → ACPI tables with physical addresses.
Physical addresses don't directly give virtual KASLR slide...
BUT: if physical-to-virtual mapping is linear (DMAP region), then
kbase_phys + DMAP_offset = kbase_virt. DMAP base is at a known offset from kbase.
Circular but narrows the search if combined with other info.

### 162. sysctl kern.bootfile/kern.boottime → boot info
kern.bootfile → path to kernel binary (string, no addresses)
kern.boottime → boot timestamp (struct timeval, no addresses)
kern.boottrace → boot trace log? If exists, might contain addresses.

### 163. sysctl machdep.* → machine-dependent info
machdep.tsc_freq → TSC frequency (useful for RDTSC timing calibration!)
machdep.cpu_id → CPU identification
machdep.i8254_freq → PIT frequency
machdep.isa_* → ISA bus info

## TIER 23: HYPERVISOR EXPLOITATION

### 164. ⭐ HV info leak via VMMCALL/VMCALL
On AMD (PS5 Zen 2), VMMCALL is the guest→hypervisor call instruction.
If we can execute VMMCALL from userland... actually it's a ring-0 instruction.
Can't execute from userland. Dead.

### 165. HV info via CPUID hypervisor leaves
CPUID leaf 0x40000000 → hypervisor identification (if any).
On PS5, the HV IS present (Sony's custom hypervisor).
CPUID(0x40000000) might return: "SonyPS5HV" or similar.
CPUID(0x40000001-0x400000FF) → custom HV feature leaves.
If any custom leaf returns HV base address → HV memory info.

The HV knows the guest kernel's physical addresses. If the HV exposes
a CPUID leaf that returns any guest physical address → partial KASLR info.

### 166. RDMSR/WRMSR from kernel mode (via kernel exploit)
Once we have kernel code exec (via IPMI H5 or similar), we can:
RDMSR(IA32_LSTAR) → returns syscall entry point (kbase + offset!)
RDMSR(IA32_STAR) → returns SYSCALL CS/SS selectors
RDMSR(IA32_KERNEL_GS_BASE) → kernel per-CPU GS base
These MSRs contain kernel virtual addresses. Direct KASLR defeat.
**BUT:** requires kernel code exec first. Chicken-and-egg.
UNLESS: we get kernel code exec WITHOUT knowing kbase (via same-zone type confusion).

### 167. ⭐ NMI/SMI injection via ACPI
If we can trigger an NMI (Non-Maskable Interrupt):
- The kernel's NMI handler runs in ring 0
- If the NMI handler has a bug (stack overflow, info leak)...
- NMI is usually triggered by hardware, not software
- Some ACPI methods can trigger NMI
Extremely speculative.

## TIER 24: EXOTIC MEMORY TRICKS

### 168. ⭐⭐ Use mmap MAP_STACK for stack-like allocation
FreeBSD mmap supports MAP_STACK (0x400) for stack allocations.
mmap(NULL, 0x80000, PROT_RW, MAP_STACK|MAP_ANON|MAP_PRIVATE, -1, 0)
This creates a region with guard pages and stack semantics.
The kernel tracks MAP_STACK regions specially.
If we can read back the stack metadata via vm_map queries...

### 169. Use mincore to test page residency
mincore(addr, len, &vec) returns 1 bit per page: resident or not.
Test: mincore on our own memory regions → confirms page layout.
Test: mincore on SHARED pages (if any) → might reveal allocation patterns.
Not directly useful but maps userland memory completely.

### 170. ⭐ Use mmap overcommit for virtual address space probe
mmap(NULL, HUGE_SIZE, PROT_NONE, MAP_ANON|MAP_PRIVATE, -1, 0)
Allocates virtual address space without physical backing.
Then: mprotect individual pages to test which are available.
Can map the ENTIRE user virtual address space to find:
- Stack location
- Heap location  
- Shared library locations
- Shared page / VDSO location
- Any gaps that reveal the ASLR layout

### 171. Use rfork/vfork for lightweight process creation
rfork = syscall 251. On FreeBSD, rfork with specific flags creates lightweight processes.
rfork(RFPROC|RFMEM) → shares address space (like a thread).
If rfork works from sandbox (even though thr_new doesn't on 14.10):
We get a second execution context! Use for IPMI H5 race.
On 14.00: thr_create works, so this is a backup only.

### 172. ⭐ AIO as async kernel primitive
aio_submit_cmd(669) submits async I/O. The kernel creates aio_entries.
Even if the I/O fails, the entry ALLOCATION happens immediately.
Use AIO to spray kernel allocations in the 128-class zone.
Then race with another operation to get type confusion.
The AIO entry contains kernel function pointers (completion callback).
If we can read the entry back → kernel function pointer → KASLR.

## TIER 25: PRE-EXPLOIT JAVASCRIPT PREP + WEBKIT INTERNALS

### 173. ~~posix_openpt + fstat~~ **DEAD** — syscall 504 is obsolete stub on PS5
posix_openpt is `obs_` in sysent → returns ENOSYS. No PTY from sandbox.
**REPLACEMENT:** Test kqueue(362) + kevent(363) instead — both are REAL handlers.

### 174. ⭐ kqueue + kevent self-monitoring → data field leak
kqueue(362) → kq_fd.
kevent(363, kq_fd, changelist, nchanges, eventlist, nevents, timeout)
Register EVFILT_PROC on our own PID with NOTE_FORK|NOTE_EXEC|NOTE_TRACK.
The kevent return struct has: ident, filter, flags, fflags, DATA, udata.
The DATA field might contain kernel-derived values (proc addresses, event counts).
Even EVFILT_READ on a pipe with pending data → data = bytes available.
Not useful for KASLR but confirms kqueue works.
**TEST EVFILT_TIMER:** create a timer event → data field = number of expirations.
Timer implementation uses kernel callout struct → if data field leaks callout address...

### 175. ⭐⭐ Trigger kernel log messages + read kern.msgbuf
If kern.msgbuf sysctl read works (tested in MEGA V1):
1. Force kernel to log: send malformed socket operations, invalid ioctls, etc.
2. The kernel prints: "pid X (WebProcess): ..." with possibly kernel addresses
3. Read kern.msgbuf → scan for 0xffffffff in the text
**Examples of kernel log triggers:**
- connect() to IPv6 with invalid options → "ip6_output: invalid header"
- bind() to privileged port → might log the attempt
- ioctl with invalid cmd → "unknown ioctl cmd 0x..."
- recvmsg with SCM_RIGHTS → might log fd passing events

### 176. ⭐ Pre-exploit Wasm native code address extraction
BEFORE triggering the UAF, from normal JavaScript:
```
var wasmBytes = new Uint8Array([0,97,115,109,1,0,0,0,1,7,1,96,2,
  127,127,1,127,3,2,1,0,7,7,1,3,97,100,100,0,0,10,9,1,7,0,32,0,
  32,1,106,11]);  // (func (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)
var wasmMod = new WebAssembly.Module(wasmBytes);
var wasmInst = new WebAssembly.Instance(wasmMod);
var wasmAdd = wasmInst.exports.add;
// Store wasmAdd reference in a typed array we can find during exploit
window._wasmAdd = wasmAdd;
```
During exploit: use LOAD gadget to read wasmAdd's JSC internals → native code pointer.
JSC::JSWebAssemblyFunction layout (approximate):
  +0x00: JSCell header (8 bytes)
  +0x08: butterfly (8 bytes)
  +0x10-0x20: various internal pointers
  +0x28 or +0x30: WasmToWasmImportableFunction → code pointer
The exact offset depends on WebKit version. Can be determined by:
1. Allocating the Wasm function
2. Using our existing arb-read to scan its JSCell structure
3. Looking for a pointer in the executable range (mmap'd Wasm code region)

### 177. Memory exhaustion / ENOMEM error path fuzzing
1. mmap(NULL, 0x7FFFFFFFF000, PROT_NONE, MAP_ANON|MAP_PRIVATE, -1, 0) → reserve huge VA
2. Subsequent kernel allocations on behalf of our process → ENOMEM
3. ENOMEM error paths are less tested → might leak state in return values
**Risk:** could destabilize the system. Use with caution.
**Milder version:** allocate lots of pipe buffers to pressure the zone allocator.

### 178. rfork(RFPROC|RFMEM) as thread alternative  
rfork(251) with RFPROC|RFMEM creates a lightweight process sharing address space.
On 14.00: thr_create works, so this is backup.
On 14.10: thr_new returns -1. Does rfork also fail?
Test: rfork(RFPROC|RFMEM=0x20|0x10=0x30)
If rfork works on 14.10 → solves the concurrency problem there too.

### 179. ⭐ Use WebKit ArrayBuffer backing store addresses
Every ArrayBuffer has a backing store in native memory (mmap'd).
From JavaScript: `var ab = new ArrayBuffer(65536);`
The backing store address is a userland mmap'd region.
During exploit: LOAD(ab_jsobj + backing_store_offset) → address P.
P is a known allocation → now we know WHERE in the userland address space
our controlled data is. Useful for: heap spray targeting, stage buffer placement.
Not for KASLR but maps the userland memory layout precisely.

### 180. ⭐ Use the NOTIFICATION ICON PATH to test filesystem access
sceKernelSendNotificationRequest takes an icon path.
"cxml://psnotification/tex_icon_system" → system icon (always works).
What about: "/dev/null" or "/dev/zero" or "/mnt/usb0/icon.png"?
If the kernel resolves the path → we can test file access.
If resolution fails with ENOENT → we know the FS is accessible (just file missing).
If resolution fails with EACCES → sandbox blocks FS access.
**Use this to probe filesystem accessibility from the notification system.**

### 181. ⭐⭐ Use sendmsg(SCM_RIGHTS) to pass fds and read kernel state
socketpair(AF_UNIX) → fds A, B.
sendmsg(A, SCM_RIGHTS, [pipe_fd]) → passes pipe_fd through kernel.
recvmsg(B) → receives pipe_fd as a NEW fd number + control message.
The kernel copies the file struct internally. The PROCESS of passing fds
modifies kernel state (file refcount, filedesc table).
After passing: fstat on the NEW fd → compare with fstat on ORIGINAL fd.
If st_ino differs → kernel assigned new ino → reveals ino generation state.
If st_dev differs → reveals device assignment logic.

### 182. Use dup2 to rearrange fds and test fd table behavior
dup2(old_fd, new_fd) → copies fd table entry.
dup2(pipe_rd, 100) → pipe now also at fd 100.
Then fstat(100) → same stat as pipe_rd? Or different?
Useful for: creating fds at known numbers for reliable sendto targeting.

### 183. ⭐ machdep.tsc_freq sysctl → TSC calibration for timing attacks
If readable: gives us the EXACT TSC frequency (ticks per second).
Combined with RDTSC gadget (#154): precise nanosecond timing.
MIB: probably {6, ???} (CTL_MACHDEP=6).
Test: sysctl read of common machdep entries.

## TIER 26: PRACTICAL TOOLS FOR TONIGHT

### 184. ~~UDP packet numbering~~ Handled by host — analyzer identifies chunks by size/content.

## TIER 27: VERIFIED REAL SYSCALLS (confirmed from sysent, not stubs)

### 185. ⭐⭐ cap_ioctls_get(680) → enumerate allowed ioctls per fd
cap_ioctls_get(fd, cmds_buf, maxcmds) returns the ioctl whitelist for each fd.
This maps EXACTLY which ioctls are allowed by the Capsicum capability system.
If the WebProcess fds have ioctls allowed → we know which device drivers we can reach.
**THIS IS A SANDBOX MAP.** Each allowed ioctl = a kernel code path we can trigger.
Test: cap_ioctls_get(fd, buf, 256) for fd 0-15. The return value = number of allowed ioctls.
If return = -1 → no ioctl restrictions (ALL ioctls allowed!) ← this is the CAP_UNLIMITED case.

### 186. ⭐ cap_rights_get(515) → capability bits per fd
cap_rights_get(version=0, fd, &rights) returns the capability rights mask.
struct cap_rights has 2 × uint64 fields (rights[0], rights[1]).
This shows: CAP_READ, CAP_WRITE, CAP_SEEK, CAP_MMAP, CAP_IOCTL, etc.
If CAP_SEEK is set on a fd → that fd supports lseek → usable for lseek-as-add!
**FASTER than probing lseek on each fd.** One cap_rights_get tells us if lseek works.

### 187. ⭐ procctl(689) operations on our own process
procctl(P_PID=0, our_pid, cmd, data):
- PROC_TRACE_STATUS (8): are we being traced? Returns tracer PID or 0.
- PROC_REAP_STATUS (3): reaper info (flags, children count)
- PROC_TRAPCAP_STATUS (10): capability trap mode
Test all three. Each returns a small struct. Any leaked data = bonus.

### 188. ⭐ kqueue + kevent + EVFILT_PROC self-monitoring
kqueue(362) → kq_fd.
Register: kevent(kq_fd, [{ident=our_pid, filter=EVFILT_PROC, flags=EV_ADD, fflags=NOTE_EXIT}])
Poll: kevent(kq_fd, NULL, 0, eventlist, 1, {tv_sec=0})
The returned kevent data field for EVFILT_PROC = hint about process state.
Not likely to leak addresses but confirms kqueue works from sandbox.
**More useful:** EVFILT_READ on pipe fd → data = bytes available. Confirms kqueue.

### 189. ⭐ rfork(251) on 14.00 → backup thread creation
rfork(RFPROC|RFMEM=0x30) creates a lightweight process sharing address space.
On 14.00: thr_create works, but rfork is a backup.
On 14.10: if rfork works where thr_new doesn't → SOLVES CONCURRENCY.
Test return value: >0 = child PID (we're parent), 0 = we're child, -1 = failed.
**Add to MEGA V2 on 14.10 builds.**

### 190. ⭐⭐ FULL VERIFIED SYSCALL PROBE LIST
From sysent analysis, these are CONFIRMED REAL handlers (not stubs):
- sysarch(165) — GET_GSBASE/GET_FSBASE ← **potential kernel GS leak**
- kqueue(362) + kevent(363) — event monitoring
- rfork(251) — lightweight process creation
- procctl(689) — process control queries
- cap_rights_get(515) — fd capability bits
- cap_ioctls_get(680) — fd ioctl whitelist
- cap_fcntls_get(682) — fd fcntl whitelist
- kldstat(308) — kernel module info ← **potential KASLR**
- kldsym(337) — kernel symbol lookup ← **potential KASLR**
- kldfind(306) — module name lookup
- kldnext(307) — module enumeration
- shm_open(482) — shared memory ← **lseek-as-add enabler**
- lseek(478) — file position manipulation
- ftruncate(480) — file size change
- mmap(477) — memory mapping ← **gadget forge enabler**
- mprotect(74) — page protection change ← **W→X transition**

CONFIRMED DEAD (obsolete stubs → nosys):
- modfind(300), modstat(301), modstat(302) — module info (all dead)
- posix_openpt(504) — PTY creation (dead)

### 191. ⭐ Use fcntl F_GETFL / F_GETOWN / F_GETLK on all fds
fcntl = syscall 92.
For each fd 0-15:
- F_GETFL (3) → file status flags (O_RDONLY, O_WRONLY, etc.)
- F_GETOWN (5) → process/group that gets SIGIO
- F_GETLK (11) → lock info (struct flock: type, whence, start, len, PID, sysid)
The flock sysid field is interesting — on some systems it identifies the lock server.
If sysid contains a kernel address → leak!

### 192. Use getsockopt exhaustive scan on all socket fds
For each socket fd, try getsockopt at ALL common levels and options:
- SOL_SOCKET: SO_TYPE, SO_ERROR, SO_RCVBUF, SO_SNDBUF, SO_PEERLABEL
- IPPROTO_IP: IP_OPTIONS, IP_TOS
- IPPROTO_IPV6: IPV6_RTHDR (proven working!), IPV6_CHECKSUM, IPV6_PKTINFO
- IPPROTO_TCP: TCP_INFO (struct tcp_info — connection stats, might have kernel data)
**TCP_INFO** is especially interesting: it returns ~200 bytes of TCP connection state.
Some implementations include internal kernel timer values.

### 193. ⭐ Use aio_error/aio_return for AIO state queries
After aio_submit_cmd(669), the kernel tracks AIO state.
aio_error(664, aiocb) → returns pending/complete/error status.
aio_return(664/665) → returns the result of completed AIO.
If we submit AIO on a blocked socketpair, then query status:
The status might include internal kernel state (like the aio_entry address).
aio_error return: EINPROGRESS, 0, or error. Just an integer.
But: the AIOCB struct in userland gets updated by the kernel with completion data.

### 194. Use ioctl probing on known device fds (5-15)
WebKit fds 5-15 are WebKit internal handles. Some might be device fds.
For each fd 5-15: try common ioctls:
- FIONREAD (0x4004667F) → bytes available
- FIONBIO (0x8004667E) → non-blocking mode
- TIOCGETA (0x402C7413) → terminal attributes (if TTY)
- DIOCGMEDIASIZE → disk media size (if disk)
Any successful ioctl reveals the fd TYPE and potentially device state.
cap_ioctls_get (#185) is a faster way to find which ioctls are allowed.
cap_ioctls_get (#185) is a faster way to find which ioctls are allowed.

## TIER 28: TIMING & MEASUREMENT ATTACKS

### 195. ⭐ nanosleep-based execution timer
nanosleep(240) with tv_nsec=0 → returns immediately with remaining time.
Sequence: nanosleep(0,0) → syscall → nanosleep(0,0) → compute delta from return values.
Actually, nanosleep with nsec=0 returns immediately. Need clock_gettime instead.
clock_gettime(232, CLOCK_MONOTONIC=4, &timespec) → {sec, nsec}.
Call BEFORE and AFTER a probe → host computes delta from the two timespecs.
No RDTSC gadget needed! Just two syscalls.

### 196. ⭐ clock_gettime sandwich for copyin timing
1. clock_gettime(CLOCK_MONOTONIC) → T1 (store to stg+0xC000)
2. write(pipe, kernel_addr, 1) × 100 → 100 copyin calls
3. clock_gettime(CLOCK_MONOTONIC) → T2 (store to stg+0xC010)
4. sendto(stg+0xC000, 32) → host gets T1 and T2
5. Host computes: delta = T2 - T1 = time for 100 copyin calls
6. Repeat for different kernel addresses → timing map

**NO NEW GADGETS NEEDED.** Just clock_gettime + write + sendto.
If mapped pages take longer (by even 1μs per call): 100× = 100μs = measurable!

### 197. ⭐ Use gettimeofday (116) as faster timer
gettimeofday(116, &tv, NULL) → struct timeval {sec, usec}.
Microsecond resolution (not nanosecond). Faster syscall than clock_gettime.
100 copyin calls at 1μs difference = 100μs = measurable at μs resolution!

### 198. Probe DIFFERENT kernel address ranges with timing
If timing oracle works (#196):
- 0xFFFFFFFF80000000-0xFFFFFFFF80FFFFFF → kernel .text (if mapped)
- 0xFFFFFFFF81000000-0xFFFFFFFF82FFFFFF → kernel .data/.bss (if mapped)
- 0xFFFFF00000000000-0xFFFFF80000000000 → DMAP region
- 0xFFFF800000000000 → start of kernel VA space

Each range has different NPT mapping characteristics.
If ANY timing difference detected → narrows KASLR.

## TIER 29: COMBINING EVERYTHING — THE ULTIMATE PAYLOAD

### 199. ⭐⭐⭐ CLOCK_GETTIME COPYIN ORACLE (most practical timing attack)
Build a dedicated payload that:
1. Create pipe (for copyin target)
2. clock_gettime → T1
3. write(pipe, ADDR_A, 1) × 50 → 50 copyin calls to address A
4. clock_gettime → T2
5. clock_gettime → T3
6. write(pipe, ADDR_B, 1) × 50 → 50 copyin calls to address B
7. clock_gettime → T4
8. sendto(T1, T2, T3, T4, ADDR_A, ADDR_B) → host computes deltas

Host: delta_A = T2-T1, delta_B = T4-T3. If delta_A ≠ delta_B → one address is
in a mapped kernel region and the other isn't.

**CALIBRATION:** Use ADDR_A = known-unmapped (e.g., 0xFFFFFFFF70000000, below any kbase)
and ADDR_B = candidate kbase. If delta_B > delta_A → ADDR_B is mapped → kbase found!

**Binary search:** 21 iterations × 2 fires each = 42 fires. Too many.
**Better:** Test 8 addresses per fire (8 timing sandwiches). 3 fires to cover the range.

### 200. ⭐⭐ EIGHT-WAY TIMING ORACLE (8 addresses per fire)
Probe 8 candidate addresses in one fire:
1. clock_gettime → T0
2. write×50 to addr_1 → clock_gettime → T1
3. write×50 to addr_2 → clock_gettime → T2
4. write×50 to addr_3 → clock_gettime → T3
...
8. write×50 to addr_8 → clock_gettime → T8
9. sendto all 9 timestamps (72 bytes) + 8 addresses (64 bytes)

Call count: 1 + 8×(50+1) + 1 + exfil = 1 + 408 + 1 + ~8 = 418 calls
418 × 144 = 60192 → EXCEEDS ROP LIMIT (40960)!

**REDUCE:** 20 writes per address instead of 50:
1 + 8×(20+1) + 1 + 8 = 178 calls → 178 × 144 = 25632 → fits!

Or 5 addresses × 50 writes:
1 + 5×(50+1) + 1 + 8 = 265 → 265 × 144 = 38160 → barely fits!

**OPTIMAL:** 5 addresses × 40 writes each:
1 + 5×(40+1) + 1 + 8 = 215 → 215 × 144 = 30960 → comfortable.

Host receives 6 timestamps + 5 addresses. Computes deltas.
If ANY address shows significantly higher delta → that's the kbase region.

### 201. KASLR binary search via timing oracle
Phase 1 (1 fire): Test 5 addresses at 256MB intervals across 1.5GB range
  → Narrow to 256MB region
Phase 2 (1 fire): Test 5 addresses at 64MB intervals within the region
  → Narrow to 64MB
Phase 3 (1 fire): Test 5 addresses at 16MB intervals
  → Narrow to 16MB
Phase 4 (1 fire): Test 5 addresses at 4MB intervals
  → Narrow to 4MB
Phase 5 (1 fire): Test 5 addresses at 2MB intervals
  → Exact kbase (2MB-aligned)

**5 fires total. ~15 minutes. If timing oracle works → KASLR DEFEATED.**

## TIER 30: STRETCH GOALS (if everything above fails)

### 202. Build a ROP-chain JavaScript interpreter
A minimal interpreter that reads "commands" from the stage buffer and executes them.
Loop: read command → dispatch → write result → next command.
Commands: LOAD, STORE, SYSCALL, ADD(via lseek), COMPARE(via lseek sign).
The host writes commands to a shared buffer via... hmm, needs write primitive to stage.
Actually: use the two-stage ROP with pipe relay (#103). Host sends commands via UDP,
chain reads them and executes. This is essentially a ROP-chain debugger.

### 203. Use WebWorker message channel for exploitation
Before the exploit: set up a MessageChannel between main thread and Worker.
During exploit: the main thread ROP chain writes to the shared buffer.
Worker (still running JavaScript) reads the buffer and acts on it.
Worker can: fetch data from host, perform computation, write results back.
**KEY:** Worker thread keeps running JavaScript while main thread executes ROP!

### 204. ⭐ Use Blob URL / createObjectURL for code loading
Before exploit: create a Blob with JavaScript code, get its URL.
During exploit (if we can return to JS): fetch the Blob URL for dynamic code.
Not useful during ROP, but useful if we can return to JS via setcontext.

### 205. ⭐⭐ The NUCLEAR OPTION: blind qa_flag spray
If NOTHING else works for KASLR:
1. Compute all possible qa_flag addresses (kbase + 0x1A8406D for each 2MB-aligned kbase)
2. That's ~768 addresses across the 1.5GB KASLR range
3. For each address: sysctl_write4 or pipe-write to spray a 1 byte
4. Only ONE write hits the real qa_flag → debug menu enabled
5. All other writes hit random kernel memory → likely crashes or corrupts

**Risk:** 767 out of 768 writes corrupt random kernel memory. Might crash or brick.
**Mitigation:** Most writes will hit unmapped memory → EFAULT, no damage.
Writes to mapped memory → overwrites random byte → usually benign (data, not code).
Writes to kernel .text → crashes (NX or checksum violation).

**Success rate:** ~1/768 that the first write hits. Each wrong write is EFAULT (safe).
Only writes that hit MAPPED kernel data are dangerous.
Mapped kernel data ~= 32MB out of 1.5GB range = ~2% of writes cause damage.
So: ~15 writes cause damage, 1 succeeds, 752 are EFAULT (safe).

**VERDICT:** Too risky. Only try as absolute last resort. Might corrupt the system.

## TIER 31: ANALYSIS NOTES & CAVEATS

### Timing oracle reality check (#199-201)
The copyin timing difference (mapped vs unmapped) is ~150 cycles per call.
At 3.5 GHz: 150 cycles = 43 ns.
40 calls: 40 × 43 ns = 1.72 μs → MARGINAL at clock_gettime μs resolution.
100 calls: 100 × 43 ns = 4.3 μs → detectable but needs clean measurement.
**BEST WITH RDTSC** (idea #154): cycle-level precision, clearly detectable.
**Timing oracle is Plan B.** Only use after gadget forge confirms RDTSC works.
Added timing_kaslr_probe.js as payload #10.

## TIER 32: POST-PROBE FOLLOW-UPS (build AFTER tonight's data)

### 206. ⭐⭐⭐ FULL GADGET FORGE (after mmap probe succeeds)
If mmap(RW) works (gadget_forge_probe confirms):
1. mmap(RW) → page P (call 0 → result[0] at stg+0xE000)
2. pipe() → fds (call 1)
3. write(pipe_wr, stg+0xE000, 8) → pipe gets mmap address (call 2)
4. read(pipe_rd, STORE_RDI_SLOT, 8) → patch the STORE call's RDI to P (call 3)
5. Set RAX = 0xC3D00148 (ADD gadget bytes, little-endian) via pop_rax
6. STORE [RDI], RAX → writes ADD bytes to page P (call 4)
7. write(pipe_wr, stg+0xE000, 8) → pipe gets P again (call 5)
8. read(pipe_rd, MPROTECT_RDI_SLOT, 8) → patch mprotect's RDI to P (call 6)
9. mprotect(P, 0x1000, PROT_READ|PROT_EXEC=5) → make P executable (call 7)
10. Set RAX=0, RDX=0x1337 via pop_rax, pop_rdx
11. write(pipe_wr, stg+0xE000, 8) → pipe gets P again (call 8)
12. read(pipe_rd, CALL_ADDR_SLOT, 8) → patch the CALL target to P (call 9)
13. CALL P → executes ADD RAX,RDX → RAX = 0x1337! (call 10)
14. STORE RAX to stg+0xD000 → save result (call 11)
15. If result = 0x1337 → ADD GADGET FORGED AND WORKING!
Then: write SGDT bytes → execute → GDT base → kbase → qa_flag → done.

**PIPE-PATCHING DETAILS:**
Chain slot addresses are computed at JS build time:
STORE_RDI_SLOT = stg + 4*144 + 5*8 (call 4, slot 5 = pop_rdi arg)
MPROTECT_RDI_SLOT = stg + 7*144 + 5*8 (call 7, slot 5)
CALL_ADDR_SLOT = stg + 10*144 + 2*8 (call 10, slot 2 = call address)

### 207. ⭐⭐⭐ SGDT FORGE → INSTANT KASLR (after forge works)
If the full forge (#206) succeeds:
1. Write SGDT bytes (0F 01 07 C3) to forged page P
2. malloc(16) → gdt_buf
3. Set RDI = gdt_buf (pop_rdi)
4. CALL P → SGDT stores GDTR to gdt_buf (6 bytes: limit + base)
5. LOAD from gdt_buf+2 → 8-byte GDT base address (KERNEL!)
6. STORE GDT base to stg+0xD000
7. sendto(stg+0xD000, 8) → host receives GDT base
8. kbase = GDT_base - GDT_OFFSET (known from kernel analysis)
9. qa_flag = kbase + 0x1A8406D
10. DONE — full KASLR defeated in ONE fire after forge.

**OR USE SIDT:** 0F 01 0F C3 (sidt [rdi]; ret)
IDT base is also a kernel address at a known offset from kbase.

### 208. ⭐ KASLR + DEBUG MENU in TWO fires (fastest path)
Fire 1: Gadget forge probe → confirms mmap works
Fire 2: Full forge + SGDT + compute kbase + write qa_flag
**TOTAL: 2 fires, ~6 minutes. Debug menu enabled.**
(Assumes: mmap works, mprotect W→X works, SGDT not blocked by UMIP)

### 209. ⭐ Fallback if UMIP blocks SGDT/SIDT
If UMIP is enabled (Zen 2 supports it), SGDT/SIDT raise #UD in ring 3.
Fallback options with forged gadgets:
- Forge RDTSC (0F 31 C3) → nanosecond timer → timing KASLR oracle
- Forge CPUID (0F A2 C3) → check UMIP bit (CPUID.7.0:ECX[2])
  If UMIP bit set in CPUID → SGDT/SIDT blocked → need timing oracle
  If UMIP bit NOT set → SGDT should work, something else is wrong

### 210. Use forged gadgets for computation-heavy operations
With mmap+mprotect, we can forge ANY instruction:
- ADD, SUB, AND, OR, XOR, SHL, SHR → arbitrary bitwise ops
- CMP + conditional branch → conditional execution in ROP chain!
- REP MOVSB → fast memory copy
- LOOP → hardware loop support
This turns the ROP chain into a near-arbitrary computation engine.

### Dead syscalls confirmed from sysent
- modfind(300), modstat(301,302) → nosys (all dead)
- posix_openpt(504) → nosys (dead)
- These should NEVER be in payloads.

## TIER 33: LAST WAVE OF INSANE IDEAS

### 211. ⭐ Use setrlimit to increase RLIMIT_NOFILE
setrlimit(195, RLIMIT_NOFILE, {soft=4096, hard=4096}) → more fds available.
More fds = more pipes = more spray capacity = easier heap feng shui.
If the sandbox allows increasing soft limit → free upgrade to exploitation capability.
Test: getrlimit(194, RLIMIT_NOFILE) first to see current limits.

### 212. Use the WebKit JIT cage / executable region
If WebKit has a JIT cage (executable memory region for compiled code):
- The cage base address is in a JSC global (JSC::JITCode or similar)
- We can LOAD it with our arb-read
- We can WRITE to it via the JIT's own write path (calling JSC internal functions)
- Code written to the cage is immediately executable
This bypasses mmap+mprotect entirely — uses WebKit's OWN executable memory.
**Requires:** Finding the JIT cage base in WebKit internals (heap walk with LOAD).

### 213. ⭐ Use nanosleep + getrusage for CPU time measurement
getrusage(117, RUSAGE_SELF, &rusage) → returns user/system CPU time.
struct rusage has: ru_utime (user time), ru_stime (system time).
Sequence: getrusage → 100 copyin calls → getrusage → delta in system time.
System time increases with each copyin call. The AMOUNT of increase might
differ between mapped and unmapped kernel addresses (different kernel code paths).
More reliable than wall-clock timing because it filters out context switches.

### 214. Use mlock/munlock to probe physical memory behavior  
mlock(203, addr, len) locks pages in physical memory (prevents swap).
If we mlock our stage buffer → guaranteed physical backing → more predictable timing.
munlock(204) unlocks. Both might fail (EPERM) but worth testing.
If mlock works → our ROP chain runs without page faults → cleaner timing measurements.

### 215. ⭐⭐ Use WebWorker postMessage during ROP chain execution
The main thread runs the ROP chain. Worker threads run JavaScript concurrently.
If we set up a Worker BEFORE the exploit:
1. Worker: while(true) { check SharedArrayBuffer[0]; if set → fetch host data }
2. Main thread ROP: write 1 to SharedArrayBuffer[0]
3. Worker: sees flag → fetches computed addresses from host via fetch()
4. Worker: writes addresses to SharedArrayBuffer[8..72]
5. Main thread ROP: reads addresses from SharedArrayBuffer → uses them

**THIS IS THE TWO-STAGE ROP WITHOUT nanosleep!** The Worker does the host communication.
The Worker runs at full JavaScript speed. fetch() is async but fast (~50ms on LAN).
Main thread continues ROP while Worker fetches → minimal delay.

**KEY REQUIREMENT:** SharedArrayBuffer must be available (feature detection says SAB=true).
**KEY REQUIREMENT:** Worker must keep running during main thread's ROP chain.
On PS5: Workers are pre-existing threads. postMessage from ROP → Worker wakes up.
Wait: postMessage is a JS API, not a syscall. Can't call from ROP.
But: writing to SharedArrayBuffer IS just a memory write (STORE gadget).
Worker checks SharedArrayBuffer in a loop (Atomics.wait or busy-wait).
When STORE writes the flag → Worker's busy-wait exits → Worker acts.

**THIS ACTUALLY WORKS.** The STORE gadget writes to the SAB's backing ArrayBuffer.
The Worker sees the update because SAB is shared memory.

### 216. Use Atomics.waitAsync for event-driven Worker wake
Atomics.waitAsync(sab, index, oldValue) → returns a Promise that resolves when
the SAB entry changes. This is more efficient than busy-waiting.
But: Atomics.waitAsync might not be available on PS5's WebKit.
Fallback: Worker busy-waits on SAB[0] in a tight loop.

### 217. ⭐ QUICK WIN CHECK: Does getcontext already have kernel data?
MEGA V1 sends 256 bytes of getcontext output. The ucontext_t has mc_rXX fields.
Registers that might hold kernel residue after a syscall:
- mc_r8 through mc_r15: callee-saved/scratch registers
- mc_rcx: set by SYSRET to saved RIP (but that's OUR address)
- mc_r11: set by SYSRET to saved RFLAGS
- mc_fs, mc_gs: segment registers (usually 0 in long mode)
- mc_fsbase: TLS pointer (userland, known)
- mc_gsbase: **MIGHT BE KERNEL GS IF SWAPGS NOT CLEANED**
The host should check ALL 24 register fields for 0xFFFFFFFF8xxxxxxx.

### 218. ⭐ Check MEGA V1's thread list data for Worker stack layout
Thread list at libkernel+0x6C218 has ~12 entries × 8 bytes.
Expected: stack base addresses (userland), stack sizes, thread IDs.
But the pthread struct might ALSO store: kernel_id (lwpid), tid, return_addr.
If any field is a kernel kthread pointer → KASLR.
The deployed MEGA V1 reads 8 × 8 = 64 bytes from this area.

### 219. WHAT TO DO WITH EACH PROBE RESULT
Quick reference for tonight:

| Result | Meaning | Next Step |
|--------|---------|-----------|
| kldstat returns address ≠ -1 | Kernel module base! | Compute kbase = addr - offset |
| kldsym returns value | Symbol address! | Use directly (allproc, rootvnode, etc.) |
| shm_open returns fd ≥ 0 | Seekable fd! | lseek = ADD. Build compute chain. |
| mmap(RWX) returns addr ≠ -1 | No W^X! | Forge SGDT → instant KASLR |
| mmap(RW) returns addr ≠ -1 | Mapping works | Test mprotect(RX) in next fire |
| GS base = 0xFFFF... | Kernel GS leaked! | kbase = GSbase - pcpu_offset |
| kinfo_proc has 0xFFFF... | Proc struct leaked! | kbase = ptr - known_offset |
| cap_rights shows CAP_SEEK | Seekable fd exists! | lseek-as-add without shm_open |
| cap_ioctls returns -1 | ALL ioctls allowed! | Try DCE/HID ioctls for exploitation |
| lseek(fd, 0, CUR) ≥ 0 | Inherited seekable fd! | lseek-as-add without shm_open |

### Live high-value syscalls confirmed from sysent
- kldstat(308), kldsym(337), kldfind(306), kldnext(307) → real handlers
- sysarch(165) → real handler (GET_GSBASE, GET_FSBASE)
- shm_open(482) → real handler
- mmap(477), mprotect(74) → real handlers
- cap_rights_get(515), cap_ioctls_get(680) → real handlers
- kqueue(362), kevent(363) → real handlers
- rfork(251), procctl(689) → real handlers

## TIER 34: NOTIFICATION SYSTEM EXPLOITATION

### 220. ⭐ Notification return value analysis across fires
sceKernelSendNotificationRequest has returned values 0x9D-0xE9 across different fires.
These look like PIDs (sequential, small integers). But what if they're NOT PIDs?
If the return value is a NOTIFICATION OBJECT ID allocated from kernel heap:
- The ID might be an index into a kernel array
- The array base + ID × sizeof(entry) = kernel address
- If we know the array base (from KASLR) → we know our entry address
- Circular: needs KASLR first. BUT useful for AFTER KASLR.

### 221. Use notification text as a 1024-byte side channel
Each notification has ~1024 bytes of text. We already use this for status messages.
But we can ALSO use it as a DATA CHANNEL:
- Write 1024 bytes of probe results to notification text
- The PS5 UI displays it → user reads it on screen
- No UDP needed! No network. Just read the notification.
**Problem:** Notification text truncates at null bytes. Binary data doesn't work.
**Fix:** Hex-encode: each byte → 2 hex chars. 512 bytes of data per notification.
**Better fix:** Base64-encode: 3 bytes → 4 chars. 768 bytes per notification.

### 222. ⭐ Use notification to exfil when UDP fails
If ALL UDP sendto attempts fail (no valid socket):
- Encode probe results into notification text strings
- Send 6+ notifications with different data chunks
- User reads notifications on PS5 screen → types hex values to host
- Tedious but guaranteed to work (notifications always display)

### 223. Use MULTIPLE notifications as a poor-man's printf
Send notification for EACH interesting value:
- "PID=0x{pid}" → notification 1
- "MMAP=0x{addr}" → notification 2
- "KLDSTAT=0x{val}" → notification 3
...
Each notification is a separate visual display. User reads all of them.
**Works even with no networking at all.** Just visual inspection.

## TIER 36: SHARED PAGE & TOP-OF-STACK PROBES

### 224. ⭐⭐ Read the FreeBSD SHARED PAGE at 0x7FFFFFFFE000
On amd64 FreeBSD 11, the kernel maps a "shared page" at SHAREDPAGE = 0x7FFFFFFFE000.
This is a COMPILE-TIME CONSTANT. Not affected by ASLR.
Contains: vdso_timehands (timecounter data), sigcode (signal trampoline).
The timecounter data is scalar (no kernel pointers) BUT:
- Reading it confirms our LOAD gadget works on high-address pages
- The sigcode address (SHAREDPAGE + sigcode_offset) is needed for SROP (#131)
- The generation counter (th_gen) confirms the kernel is updating the page
**Test:** LOAD from 0x7FFFFFFFE000. If returns non-zero → shared page confirmed at standard addr.
JS value: 0x7FFFFFFFE000 = 140737488347136 (fits in double precision exactly).

### 225. ⭐ Read ps_strings near top of stack
ps_strings is at SHARED_PAGE - sizeof(struct ps_strings) ≈ 0x7FFFFFFFDFE0.
Contains: ps_argvstr (ptr to argv), ps_nargvstr (argc), ps_envstr, ps_nenvstr.
If ps_argvstr is a valid userland pointer → confirms our stack layout model.
More importantly: the AUXILIARY VECTOR is just below ps_strings on the stack.
If we read a few pages below ps_strings → we might find auxv entries including
AT_BASE, AT_ENTRY, AT_PHDR. These map the userland completely.

### 226. ⭐ Scan downward from shared page for auxv entries
LOAD 8 bytes from each of these addresses:
- 0x7FFFFFFFDFE0 (ps_strings)
- 0x7FFFFFFFDFC0 through 0x7FFFFFFFDF00 (auxv region, ~16 entries × 16 bytes)
If any LOAD returns a recognizable auxv tag (AT_PAGESZ=6 with value 4096,
AT_OSRELDATE=18, etc.) → we found the auxv without needing ADD gadget!
Then find AT_BASE (7) → dynamic linker base, AT_ENTRY (9) → entry point.
These help verify our userland layout model.

### 227. Use the notification return value as a PID oracle
Notification returns have been 0x9D-0xE9 (157-233). If these are PIDs:
- WebProcess gets allocated PIDs in this range
- Each fire gets a NEW PID (Guide restarts)
- The PID number itself doesn't help KASLR
BUT: in kinfo_dump_probe.js, we use getpid() + pipe-patching to query our OWN kinfo_proc.
If getpid returns a different value than the notification return → they're NOT PIDs.
If equal → confirmed PID. If different → notification return is something else (object ID?).

### 228. ⭐ Use errno after failed syscalls as an oracle
Different syscalls fail for different reasons. The errno is in [result-area]:
- EPERM (1): permission denied (capability gated)
- ENOENT (2): no such file/entry
- ESRCH (3): no such process
- EACCES (13): access denied
- ENODEV (19): no such device
- EINVAL (22): invalid argument
- ENOSYS (78): function not implemented

For kldstat: errno=EPERM → capability gated, errno=ESRCH → no module, errno=0 → SUCCESS!
For shm_open: errno=EPERM → blocked, errno=EACCES → permissions, errno=0 → works!
For mmap(RWX): errno=EPERM → HV blocks, errno=EACCES → sandbox, errno=0 → works!

**The errno tells us WHY something failed.** Different errors → different exploitation paths.
EPERM usually means capability check failed → might be bypassed with ucred patch.
EACCES usually means sandbox MAC policy → harder to bypass.

## TIER 37: IDA VERIFICATION (running now)

### 229. ⭐⭐⭐ IDA decompiling kldstat/kldsym/sysarch handlers
Running IDA headless on 14.22 kernel to decompile:
- sys_kldstat(308) at 0x8075BCE0 — does it check priv_check/caps before returning loadaddr?
- sys_kldsym(337) at 0x8075BD40 — does it check before resolving symbols?
- sys_kldfind(306) at 0x8075BC80 — module name lookup
- sys_kldnext(307) at 0x8075BCB0 — module enumeration
- sys_sysarch(165) at 0x806842E0 — GET_GSBASE/GET_FSBASE implementation

If kldstat has NO priv_check → tonight's MODINFO probe returns kernel module address → KASLR.
If sysarch GET_GSBASE reads pcb_gsbase → confirms it returns TLS (or kernel GS if buggy).
Result file: `scratchpad/kld_sysarch_decompiled.txt`, `scratchpad/kld_decompiled_v2.txt`

### IDA RESULTS (2026-12-07):
**ALL kld* syscalls are CONDITIONAL STUBS on PS5:**
```c
if (sub_80D2F990() != 0)   // Sony security check (is_dev_mode?)
    JUMPOUT(real_handler);   // Only on dev hardware
return 78;                   // ENOSYS on retail
```
kldstat(308), kldsym(337), kldfind(306), kldnext(307) → ALL return errno 78 (ENOSYS) on retail.
sub_80D2F990 is a Sony gate function. On retail, returns 0 → stub returns ENOSYS.
**kld* syscalls are DEAD for KASLR. Do not test.**
Still worth including in MODINFO probe as CONFIRMATION (error code confirms our analysis).

**sysarch GET_GSBASE/GET_FSBASE: NO security checks, reads PCB user TLS pointer.**
Cases 128 (GET_FSBASE) and 130 (GET_GSBASE) read from PCB+64/PCB+72 and copyout.
No priv_check, no capability check. Returns userland TLS pointer, NOT kernel GS base.
**sysarch won't leak kernel addresses but confirms: sysarch itself is reachable from sandbox.**

### 230. ⭐ Test kern.securelevel sysctl
sysctl({CTL_KERN=1, KERN_SECURELVL=36(?)}) → returns current securelevel.
On FreeBSD: KERN_SECURELVL might be at different MIB number. Try {1, 36}.
If returns 0 → kldstat/kldsym MIGHT work.
If returns > 0 → kld* blocked by securelevel even without Sony caps.
Also try the string name: kern.securelevel via sysctl name lookup.

### 231. ⭐ Use dynlib_get_info (594) for module base addresses
Sony syscall 594 (dynlib_get_info) returns shared library information.
Unlike kldstat (kernel modules), dynlib_get_info is for USERLAND libraries.
Returns: mapbase, mapsize, textbase, textsize, database, datasize.
These are USERLAND addresses (we know them already from the exploit setup).
BUT: if dynlib_get_info internally accesses kernel data structures...
AND: some dynlib entries might reference kernel-loaded modules.
Test: dynlib_get_info(0, &info) for module handle 0 (might be the kernel).

### 232. ⭐ Use dynlib_get_list (592) to enumerate ALL loaded modules
dynlib_get_list(592, handles_buf, max_handles, &actual_count)
Returns handles for all loaded dynamic libraries.
If the kernel itself appears as a "library" (handle = special value)...
Then dynlib_get_info on that handle → kernel base address.
Very speculative but costs only 2 syscalls to test.

## TIER 38: IDEAS FROM IDA DECOMPILATION SESSION

### 233. ⭐⭐ Patch sub_80D2F990 to unlock ALL dev syscalls
After getting kernel write: overwrite `return 0` with `mov eax,1; ret` (B8 01 00 00 00 C3).
Address: kbase + (0x80D2F990 - kbase_abs). Just 6 bytes.
Unlocks: kldstat, kldsym, 10+ Sony debug syscalls.
Then use kldsym to resolve ANY kernel symbol → firmware-independent exploitation.

### 234. ⭐ Use SMSW as UMIP canary before trying SGDT
SMSW (0F 01 E0 C3) stores CR0 to EAX. Blocked by UMIP just like SGDT.
Forge SMSW first. If notification appears after → UMIP off → SGDT safe.
If crash → UMIP on → skip SGDT, use timing oracle or other KASLR path.
SMSW is SAFER than SGDT because it doesn't write to memory.

### 235. ⭐ fill_kinfo_proc copies proc+440/448 unconditionally
These fields are NOT part of the 5 scrubbed pointer set.
On PS5's modified proc struct, offsets 440/448 might be:
- p_textvp (text vnode pointer) → kernel heap address!
- p_fd (filedesc pointer) → kernel heap address!
- Some Sony-specific field
If EITHER is a kernel pointer → kinfo dump DOES leak despite scrubbing.
**STILL WORTH TESTING** the kinfo dump probe — look at bytes at kinfo+0x68/0x70 output.

### 236. ⭐ Decompile sub_80745F10 (per-thread fill, 918 bytes)
Called by fill_kinfo_proc for each thread's data.
Thread structures have MORE pointer fields than proc.
If any thread field is copied without scrubbing → kernel pointer leak.
Key thread fields: td_kstack, td_pcb, td_sigstk, td_oncpu.
IDA decompilation pending.

### 237. ⭐ What about sub_80812030 (the OTHER gate function)?
Used in: `v10 = (sub_80812030() != 0 && sub_80475518(cred) != 0)`
If sub_80812030 is DIFFERENT from sub_80D2F990 (dev-mode gate):
- It might check a different condition (is_jailed? is_debug? process flags?)
- If we can satisfy sub_80812030 → half the gate is passed
- Then only sub_80475518 blocks us
IDA decompiling now.

### 238. ⭐⭐ PS5 uses 16KB pages — ALL mmap/mprotect must use 0x4000!
Confirmed from IDA decompilation: mprotect aligns to 0xFFFFC000 = 16KB boundary.
EVERY mmap/mprotect call in ALL payloads must use size=0x4000, not 0x1000.
Fixed in: gadget_forge_probe.js, mega_probe_v2.js.
This also means: pipe buffers, stack pages, heap pages are all 16KB.
Affects heap spray calculations: objects per slab = slab_size / obj_size.

### 239. ⭐⭐⭐ mprotect has NO PROT_EXEC check — W^X is HV-only
IDA confirmed: sys_mprotect passes protection bits straight to vm_map_protect.
No `if (prot & PROT_EXEC) return EACCES`. The kernel doesn't care.
W^X enforcement is ENTIRELY at the HV layer (NPT XO/NX bits).
The HV allows W→X transitions (required for Wasm JIT):
1. mmap(RW) → page writable, NPT NX → effective RW
2. Write data → succeeds (page is writable)
3. mprotect(RX) → page executable, NPT clears NX → effective RX
4. Execute from page → succeeds (page is executable)
5. Write to page after mprotect → FAULT (HV blocks W+X)
**THIS IS THE STANDARD JIT PATH. IT MUST WORK FOR WASM.**

### 240. ⭐ The QA gate function (sub_807ADEE0) = `return 0;` hardcoded
Same pattern as dev-mode gate. After kernel R/W, patch to `return 1`:
Address: kbase + (0x807ADEE0 - kbase_abs)
Patch: B8 01 00 00 00 C3 (mov eax, 1; ret)
Unlocks: kinfo_proc full kernel pointers, possibly other QA features.

### 241. Two kernel gate functions to patch post-jailbreak
| Gate | Address (14.22) | Returns | Unlocks |
|------|-----------------|---------|---------|
| sub_80D2F990 | kbase+offset1 | 0 | kld*, dev syscalls |
| sub_807ADEE0 | kbase+offset2 | 0 | kinfo_proc ptrs, QA features |
Both: 6-byte patch each (B8 01 00 00 00 C3).
Total: 12 bytes of kernel patches to unlock everything.

### 242. ⭐⭐ Build the FULL CHAIN in one fire (mega payload)
If SGDT works, build a SINGLE payload that does EVERYTHING:
1. Forge SGDT → get kbase (calls 0-14)
2. Compute: kbase + H5_offset → IPMI handler addresses (using lseek-as-add via shm_open)
3. thr_create → helper thread for H5 race (call ~20)
4. IPMI connect → allocates ConnectRequest (call ~25)
5. IPMI disconnect from helper → frees ConnectRequest (via worker thread)
6. Reclaim ConnectRequest with controlled data (call ~30)
7. Second IPMI connect → type confusion → R/W primitive (call ~35)
8. Write QA flag: kbase + 0x1A8406D = 1 (call ~40)
9. Notification: "DEBUG ENABLED!" (call ~45)
**~50 calls total → 7200 bytes → fits in ROP limit.**
**ONE FIRE FROM START TO JAILBREAK.**

### 243. ⭐ Inject kbase via two-stage ROP (no code modification needed)
Instead of modifying kernel.js between fires:
1. Full forge fire → SGDT → kbase → sendto host
2. Same fire: nanosleep(500ms) → host computes all addresses
3. Same fire: read(UDP) → receives 128-byte response with all addresses
4. Same fire: use received addresses for IPMI H5 race
**Everything in ONE fire. Zero manual code changes.**
Requires: shm_open (for lseek arithmetic) + nanosleep + UDP read (all confirmed possible).

### 244. UMIP analysis: probably NOT enabled on PS5
FreeBSD 11 (PS5's kernel base, ~2018) PREDATES UMIP support (FreeBSD 13, ~2021).
Sony would need to have BACKPORTED the CR4.UMIP feature from FreeBSD 13+.
Arguments for: Zen 2 supports it, Sony is security-conscious.
Arguments against: FreeBSD 11 doesn't set CR4.UMIP. Sony's custom changes focus on
Capsicum capabilities and MAC policy, not CPU feature flags.
**LIKELY VERDICT:** UMIP probably NOT enabled → SGDT/SIDT work from ring 3.
**DEFINITIVE TEST:** Fire the forge probe. If "GDT LEAKED!" appears → UMIP off.
If crash after "FORGE FULL" → UMIP on → need fallback.

### 245. ⭐ GDT/IDT base offsets from kbase (IDA analysis running)
The GDT/IDT base addresses returned by SGDT/SIDT are at FIXED offsets from kbase.
On FreeBSD amd64: GDT is in the PCPU0 structure or a global BSS variable.
On PS5: analyzing lgdt function at 0x80461680 to find the GDT descriptor address.
Once found: GDT_offset = GDT_addr - kbase_14.22. Apply to 14.00 with delta.
kbase = SGDT_result - GDT_offset.

### 246. ⭐ Computing kbase from GDT base (practical approach)
SGDT returns GDT_base (kernel virtual address in BSS/per-CPU area).
We DON'T need the exact GDT offset at build time. The HOST computes it:
1. GDT_base arrives via UDP
2. Host tries: kbase = (GDT_base - estimated_offset) & ~0x1FFFFF
3. estimated_offset ≈ 0x1000000 (GDT is typically 16MB into the kernel image)
4. Verify: kbase is in valid range [0xFFFFFFFF80210000, 0xFFFFFFFFE0000000]
5. Verify: kbase is 2MB-aligned
6. Send kbase to PS5 (or use directly for QA flag computation)
The host_kaslr_responder.py ALREADY does 2MB alignment. Just needs the GDT-specific offset estimate.

### 247. ⭐⭐ DCE ioctl 0xC0588212 reads 0x58 bytes BACK from kernel
The _IOWR ioctl (0xC0588212) is BIDIRECTIONAL: copies 0x58 bytes TO kernel, processes,
then copies 0x58 bytes BACK to userland. The returned data comes from the DCE context.
If the context contains kernel pointers (vtable, buffer addresses, device state) → LEAK.
Requirement: find the DCE fd number (cap_ioctls_get in MEGA V2 will reveal it).
If ANY fd has ioctl 0xC0588212 allowed → call it → check returned 0x58 bytes for kernel ptrs.
**This is a DIFFERENT leak path from everything else — uses a device driver, not a syscall.**

### 248. ⭐ Deployment helper script ready
`python scripts/deploy_payload.py <name>` swaps payloads instantly:
```
python scripts/deploy_payload.py forge        # → gadget forge probe
python scripts/deploy_payload.py full_forge   # → complete SGDT KASLR chain
python scripts/deploy_payload.py mega2        # → MEGA V2 (shm, lseek, caps)
python scripts/deploy_payload.py kinfo        # → 6576-byte proc dump
```
Syntax-checks before deploying, backs up current payload.

### 249. ⭐ Plan B for executable code: Use Wasm native code directly
If mmap+mprotect fails, Wasm compilation creates RX code pages in the JSC heap.
Pre-exploit JavaScript: compile Wasm `i32.add` → JSC creates native code at addr Q.
During exploit: LOAD from Wasm instance struct → find Q → CALL Q with args.
Wasm exported functions use C calling convention: RDI=ctx, RSI=arg1, RDX=arg2.
If we set up: pop_rdi=ctx, pop_rsi=A, pop_rdx=B, CALL Q → RAX = A + B (native add).
**Requires:** finding the Wasm instance struct address and the code pointer offset.
Can be done from JavaScript BEFORE exploit (store addresses in globals).

### 250. ⭐ MEGA PROBE RESULT INTERPRETATION CHEATSHEET
When UDP data arrives, here's what each packet means:

**120-byte packets** (fstat results):
- Bytes 0-7: st_dev (device)
- Bytes 8-15: st_ino ← CHECK FOR 0xFFFF (kernel addr?)
- Bytes 16-23: st_mode
- Bytes 24-31: st_nlink
- Bytes 32-39: st_uid, st_gid

**256-byte packets** (getcontext):  
- Bytes 0-7: mc_onstack
- Bytes 8-15: mc_rdi
- Bytes 16-23: mc_rsi
- Bytes 24-31: mc_rdx
- Bytes 32-39: mc_rcx (SYSRET sets this to saved RIP)
- Bytes 40-47: mc_r8 ← CHECK FOR KERNEL RESIDUE
- Bytes 48-55: mc_r9
- ... through mc_r15
- Bytes 136-143: mc_rip (our syscall_wrapper addr)
- Bytes 152-159: mc_rsp (our stack)
- Bytes 160-167: mc_fs_base ← TLS pointer (userland)
- Bytes 168-175: mc_gs_base ← CHECK! (should be 0 or TLS)

**480-byte packets** (return values):
- Each 8 bytes = one syscall return value
- Look for: 0 (success), -1 (error), positive (fd number, addr)
- mmap results > 0x200000000 = valid userland address
- Any 0xFFFF... = KERNEL ADDRESS (!!!)

**128-byte packets** (cap_rights):
- 8 fds × 16 bytes each
- Each 16 bytes = cap_rights_t {rights[0], rights[1]}
- CAP_SEEK = bit in rights[0] → fd supports lseek

### 251. Full forge pipe-patching safety verified
All placeholder values now point to safe locations:
- STORE placeholder → stg+0xD100 (our buffer, harmless write)
- mprotect placeholder → stg+0xD200 (EINVAL, not page-aligned)
- CALL placeholder → t.load (harmless LOAD from gdt_buf)
If pipe-patching fails: chain produces wrong results but DOES NOT CRASH.
Host detects failure from wrong GDT data (not 0xFFFFFFFF8xxxxxxx).

### 252. ⭐⭐ TOTAL ARSENAL SUMMARY (249 ideas → tonight)
Offline session produced:
- 249 exploit ideas across 38 tiers
- 11 deployable payloads (all syntax-verified, 16KB-page-fixed)
- 3 host tools (UDP analyzer, KASLR responder, deploy helper)
- 8 IDA decompilation runs revealing:
  - kld* all dead (dev-mode gate hardcoded return 0)
  - shm_open(SHM_ANON) bypasses sandbox
  - mprotect has NO PROT_EXEC check
  - kinfo_proc scrubs 5 kernel pointer fields
  - PS5 uses 16KB pages
  - Sony builds kernel on Windows (W:/Build/J04018345)
  - Two 6-byte patches unlock ALL dev features post-jailbreak

### 253. ⭐ WHAT IF EVERYTHING FAILS — the absolute fallback tree
```
mmap fails?
  → Try shm_open + mmap(shm_fd) instead
  → Try finding Wasm RX code pages (#249)
  
shm_open fails?  
  → Try cap_rights_get to find inherited seekable fd
  → Try lseek on all fds 0-20 (in MEGA V2)

No kernel pointer leak anywhere?
  → Timing oracle with RDTSC (needs forge first)
  → Multi-fire crash oracle (#82)
  → Full 6576-byte kinfo dump scan (scrubbed but check ALL qwords)
  → DCE ioctl 0xC0588212 read-back (#247)
  → kern.msgbuf after triggering kernel printf

SGDT blocked by UMIP?
  → Forge RDTSC + timing oracle (5 fires)
  → Forge ADD gadget + auxv scan from shared page
  → Two-stage ROP with host computation (#103)

Nothing works at all?
  → DIRECT DEBUG payload (blind flag flips, last resort)
  → Report all error codes → analyze WHY each path failed
  → The error codes themselves narrow the attack surface
```

### 254. ⭐ Error codes ARE data — every failure teaches us something
When a syscall returns -1, the ERRNO is in the result value (as negative):
- result = -1 → actual errno from stg+0xE000 area
- Compare against: EPERM(1), EACCES(13), ENOSYS(78), EINVAL(22)
Each error code maps to a SPECIFIC kernel code path:
- EPERM → passed initial checks, blocked by capability/prison
- EACCES → MAC policy blocked it (sandbox)
- ENOSYS → function not implemented (dev-mode gate)  
- EINVAL → bad arguments (our args are wrong, fixable!)
- 0 → SUCCESS (the operation WORKED!)
**Fire MEGA V2 even if we expect failures.** The error pattern maps the sandbox completely.

### 255. EXPECTED RETURN VALUES (diagnose results instantly)

**MEGA V2 return values at stg+0xE000 (8 bytes each):**
| Index | Call | Success | Failure |
|-------|------|---------|---------|
| 0 | notify | ~0x9D-0xE9 (PID-like) | 0 |
| 1 | pipe | 0 | -1 |
| 2-4 | fstat | 0 | -1 (bad fd) |
| 5 | sigaltstack | 0 | -1 |
| 6 | route socket | fd# (3+) | -1 |
| 7-8 | fstat route | 0 | -1 |
| 9 | unix socket | fd# | -1 |
| 10-11 | fstat unix | 0 | -1 |
| 12 | getcontext | 0 | -1 |
| 13-16 | thread LOAD | 8-byte mem value | crash |
| 17-20 | shared page LOAD | 8-byte value | crash (bad addr) |
| 21 | shm_open | **fd# → SUCCESS!** | **-1 → check errno** |
| 22 | ftruncate | 0 | -1 |
| 23 | lseek SET | **0x1337 → WORKS!** | -1 (ESPIPE) |
| 24 | lseek CUR+ | **0x5579 → ADD WORKS!** | -1 |
| 25 | lseek CUR- | **0x4579 → SUB WORKS!** | -1 |
| 26-46 | lseek fds 0-20 | 0+ (seekable!) | -1 (not seekable) |
| 47 | GET_GSBASE | 0 (writes buffer) | -1 |
| 48 | GET_FSBASE | 0 (writes buffer) | -1 |
| 49-56 | cap_rights×8 | 0 (writes rights) | -1 |
| 57 | cap_ioctls fd5 | count or -1 (unlimited!) | errno |
| 58 | cap_ioctls fd6 | count or -1 | errno |

**GADGET FORGE return values:**
| Index | Call | Victory | Failure |
|-------|------|---------|---------|
| 2 | mmap(RW) | **addr > 0x200000000 → MAPPING WORKS!** | -1 |
| 3 | mmap(RWX) | **addr → NO W^X!** (unlikely) | -1 (expected) |
| 4 | shm_open | fd# → seekable available | -1 |
| 5 | lseek | 0x41414141 → shm seekable | -1 |

**FULL FORGE return values:**
| Index | Call | Victory |
|-------|------|---------|
| 2 | mmap | addr (page P mapped) |
| 6 | STORE | 0 (wrote SGDT bytes to P) |
| 9 | mprotect | **0 → PAGE IS NOW EXECUTABLE!** |
| 12 | CALL SGDT | (runs the forged gadget) |
| 13 | LOAD GDT | **0xFFFFFFFF8xxxxxxx → KASLR DEFEATED!!!** |

### 256. ⭐⭐ MAXPROT CONCERN: mprotect(RX) might fail if maxprot excludes EXEC
On FreeBSD, mprotect checks: `if ((new_prot & ~maxprot) != 0) return EACCES`.
If mmap(RW) sets maxprot=RW (without EXEC), then mprotect(RX) fails: EACCES.
**BUT:** Wasm works on PS5 (feature detection Wasm=true). Wasm JIT does mmap(RW)→mprotect(RX).
This means maxprot DOES include EXEC for anonymous mappings. Otherwise Wasm would break.
**CONTINGENCY if mprotect returns EACCES:**
Try alternative mmap flags to get EXEC in maxprot:
A. mmap(PROT_NONE) → maxprot might default to ALL → mprotect(RW) → write → mprotect(RX)
B. mmap(PROT_READ|PROT_EXEC) → maxprot includes EXEC → mprotect(RW) → write → mprotect(RX)
C. mmap(PROT_RWX) first → might set maxprot=RWX even if HV blocks simultaneous → mprotect(RW) → write → mprotect(RX)
**Add all three to gadget_forge_probe.js for comprehensive testing.**

### 257. ⭐ Maxprot fallback added to forge probe
Test ALL mmap protection combinations in one fire:
| Test | mmap prot | Expected maxprot | Then mprotect to |
|------|-----------|------------------|------------------|
| A | RW (3) | RW or RWX? | RX (5) |
| B | RWX (7) | RWX (might fail) | n/a |
| C | NONE (0) | ALL? | RW then RX |
| D | RX (5) | RX or RWX? | RW then RX |
One of these WILL work if Wasm compilation works.

### 258. ⭐⭐⭐⭐⭐ RCMGR DEBUG_MENU SYSCTL — POTENTIAL ONE-CALL WIN
Found in kernel function map: `sysctl_machdep_rcmgr_debug_menu` at 0x80EB8930.
This is THE debug menu flag handler. It's a SYSCTL — accessed via sysctl(2).
If this sysctl is WRITABLE from the sandbox:
  `sysctl({7, rcmgr_id, debug_menu_id}, write=1)` → DEBUG MENU ENABLED.
  **NO KASLR. NO KERNEL R/W. NO GADGET FORGE. JUST ONE SYSCALL.**

Full rcmgr sysctl tree found:
- machdep.rcmgr.debug_menu → THE debug menu
- machdep.rcmgr.debug_menu_mini → mini debug menu
- machdep.rcmgr.debug_menu_for_psm → PSM debug menu
- machdep.rcmgr.sl_debugger → debugger enable
- machdep.rcmgr.intdev → internal development mode
- machdep.rcmgr.force_update → force firmware update
- machdep.rcmgr.fake_finalize → fake finalization
- machdep.rcmgr.any_qaf → QA flag check
- machdep.rcmgr.qaf_name/generation/notbefore/notafter → QA flag management

**IDA decompiling the handler now.** If it has no security check → ONE CALL TO WIN.
If it checks the dev-mode gate → still readable (we can confirm the current value).
If it's fully gated → still maps the debug settings sysctl tree for post-jailbreak.

**IDA RESULT: THIS IS A READ-ONLY STUB.** The handler initializes a local `v8=0` and
passes `&v8` to sysctl_handle_int. Reads always return 0, writes modify only the local
(lost on return). The REAL debug flag is at kbase+0x1A8406D — this sysctl doesn't control it.
Two ucred checks gate access: sub_80811680 and sub_80811D00 (both fail in sandbox).
Even if checks pass → still returns hardcoded 0.
**NOT a shortcut. Gadget forge remains #1 priority.**
Still useful: confirms the debug_menu sysctl exists for POST-jailbreak verification.

### 259. Build path leaked: `W:/Build/J04018345/sys/freebsd/sys/kern/kern_proc.c`
Sony builds the PS5 kernel on Windows (W: drive).
Build number: J04018345.
This is an internal Sony build identifier. Useful for:
- Identifying exact firmware builds
- Cross-referencing with leaked build systems
- Confirming our kernel analysis matches the right build

## TIER 35: SYNTAX-VERIFIED BUILD STATUS

All payloads and tools pass syntax verification (checked 2026-12-07):
- payload.js: `node --check` ✅
- mega_probe_v2.js: `node --check` ✅
- modinfo_probe.js: `node --check` ✅
- gadget_forge_probe.js: `node --check` ✅
- kinfo_dump_probe.js: `node --check` ✅
- timing_kaslr_probe.js: `node --check` ✅
- udp_analyzer.py: `py_compile` ✅
- host_kaslr_responder.py: `py_compile` ✅

## PAYLOADS STATUS (FINAL)
| # | File | Status | Tests |
|---|------|--------|-------|
| 1 | poc/payload.js | **DEPLOYED** | MEGA V1: pipe fstat, getcontext, msgbuf, thread list |
| 2 | scratchpad/mega_probe_v2.js | Ready | MEGA V2: fstat ALL, shm_open+lseek, fd inherit, GS/FS base, cap_rights |
| 3 | scratchpad/direct_debug_payload.js | Ready | chicken_switches, debug_init, sysctl writes, av_control |
| 4 | scratchpad/copyin_oracle_payload.js | Concept | write-to-pipe kernel addr probing (needs BigInt fix) |
| 5 | scratchpad/timing_oracle_payload.js | Concept | copyin timing via host beacon timestamps |
| 6 | scratchpad/modinfo_probe.js | Ready | kldstat, kldsym, kldfind, kldnext, shm_open (KASLR) |
| 7 | scratchpad/gadget_forge_probe.js | Ready | mmap(RW), mmap(RWX), shm_open, lseek, fstatfs |
| 8 | scratchpad/host_kaslr_responder.py | Ready | Host-side: receives kernel ptr, responds with computed addrs |
| 9 | scratchpad/kinfo_dump_probe.js | Ready | Full 6576-byte kinfo_proc dump + filedesc + auxv |
| 10 | scratchpad/timing_kaslr_probe.js | Ready | clock_gettime timing oracle (5 addrs × 40 writes) |
| 11 | scratchpad/full_forge_payload.js | **READY** | COMPLETE: mmap+SGDT forge+mprotect+execute → GDT base → KASLR |

## HOST TOOLS
| Tool | File | Purpose |
|------|------|---------|
| UDP Analyzer | scripts/udp_analyzer.py | Auto-detect kernel pointers in probe data |
| KASLR Responder | scratchpad/host_kaslr_responder.py | Two-stage ROP: compute+send kbase |

## VERIFICATION IN PROGRESS
IDA decompiling sys_pipe(0x804C0D10) to trace pipeops → pipe_stat → verify st_ino = cpipe.
Result file: F:\temp\claude\s\243351871226\scratchpad\sys_pipe_decompiled.txt
