# Insane KASLR/Kernel-Pointer Ideas — 2026-12-07

## DEPLOYED (ready for testing tonight)

### 1. libkernel thread list scan (LOAD gadget, no syscall)
- Thread list at `libkernel_web + 0x6C218` (from CLAUDE.md worker hijack)
- Read 16 qwords (128 bytes) with the LOAD gadget
- If Sony's libkernel stores `kthread*` alongside each thread entry → kernel heap pointer
- Thread entries known to contain: stack_base, stack_size (0x80000 for Workers)
- **WHY IT MIGHT WORK:** libkernel maintains its own thread table. Sony may cache the kernel thread pointer from thr_create's return for internal use. This pointer never needs to be "leaked" — it's already in our process's mapped memory.

### 2. WebKit GOT scan (LOAD gadget)
- Read 8 entries from GOT area near wk_errno_got (0x3352200)
- Looking for ANY resolved address in 0xffff... range
- **WHY:** Some GOT entries might resolve to kernel-side trampolines

### 3. sys649 member codes 1, 7, 8
- dynlib_get_obj_member reads 8 bytes from module struct offsets
- Member 7 (offset 0x78) and member 8 (offset 0x168) are the least-tested
- **WHY:** Module structs in kernel memory might have kernel heap pointers (vnode ref, kernel linker state) at these offsets

## NOT YET DEPLOYED (need to build)

### 4. Signal handler via sigaltstack + pop_rsp pivot
- sigaction(SIGSEGV, pop_rsp_gadget, SA_ONSTACK | SA_SIGINFO)
- sigaltstack → controlled buffer filled with ROP chain
- When SIGSEGV fires: handler = pop_rsp → RSP from signal stack → lands in our chain
- Our chain: read si_code → store it → thr_exit
- **CHALLENGE:** Need to know sigframe size on PS5 to place chain correctly
- **FIX:** Fill ENTIRE alt stack with repeated `pop rdi; ret; thr_exit_chain` pattern

### 5. Stack frame residue via getcontext(421)
- getcontext saves full machine context
- mc_trapno, mc_err, mc_addr fields might contain kernel state from previous faults
- If a previous operation touched kernel state → residue in these fields
- **TEST:** Call getcontext after a failed syscall that touches kernel objects

### 6. Physical DMA via GPU command buffer (requires dce ungated ioctls)
- dce ioctl 0x80288208 writes display buffer references
- If we can craft a display descriptor that points to kernel physical memory
- The GPU processes it → DMA read/write to arbitrary physical addresses
- **REQUIRES:** Understanding the display buffer descriptor format (type 6/7/0x51)
- **BONUS:** mja00's friend already has DMEM R/W — same angle, different entry

### 7. Pipe buffer address oracle via timing
- Create many pipes → kernel allocates pipe buffers from UMA zone
- Write patterns to pipes → data in kernel heap
- Measure timing of pipe operations → cache side channel
- **PROBABILITY:** Very low from ROP chain (no precise timing)

### 8. UMTX (user mutex) subsystem bugs
- _umtx_op(454) is a standard FreeBSD syscall, NO Sony capability checks
- Complex subsystem with many operations (WAIT, WAKE, LOCK, CV_WAIT, SEM_WAIT)
- Historical source of PS5 exploits (1.xx-5.50)
- Specific 14.00 bugs unknown — needs fuzzing or decompilation
- **ACTION:** Decompile _umtx_op handler from 14.22 kernel, diff against known patches

## KEY INSIGHT
The best leak might not be a "leak" at all — it might be data that's ALREADY in our process's memory space (libkernel globals, TLS, GOT entries) that we just haven't thought to read. The LOAD gadget reads ANY userland address. We should scan ALL writable data sections of loaded modules for high-byte values.
