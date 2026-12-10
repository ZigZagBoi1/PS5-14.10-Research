# Thread Creation Alternatives for Kernel Races (PS5 14.xx)

**Problem**: The kernel exploit (IPMI H5 double-free, P9-2 AIO race) requires concurrent
threads. The current plan uses `thr_new(455)` with `longjmp` as the thread entry point to
pivot into a ROP chain on the new thread's stack. The dependency chain is:
`longjmp address → GOT read → CSS property read (pack_read_graph) → BLOCKED`.

This document evaluates alternatives, ranked by feasibility.

---

## Approach 1: native_call to Read the GOT Entry Directly ★★★★★ (BEST)

**Feasibility: HIGH — this should work TODAY on 14.10 with zero new code.**

The Galberik 14.10 chain already resolves `libkernel_base` by reading GOT entries via the
CSS property read (pack_read_graph → decode_css_string). The `resolve_kernel()` function
in boot.js reads `wk_errno_got` and `wk_strerror_got` to derive bases.

BUT: once code-exec fires (native_call works), we have **arbitrary function calls**. We
don't need the CSS read to leak GOT entries — we can call a function that returns the value
at a known address.

**Method**: Use native_call to call a function that reads memory and returns it in rax.
The existing ROP chain already has `store_rax` (at offset 0x385af). We need a "read qword
at address" gadget sequence:

```
pop rdi; ret       → address to read
mov rax, [rdi]; ret → load the qword
```

From the 14.10 offsets:
- `pop_rdi` = module + 0x288b2
- `store_rax` = module + 0x385af (mov [rdi], rax; ret)

We need `mov rax, [rdi]; ret` or equivalent. This is the **load gadget**.

Alternatively, since `native_call` can call arbitrary addresses with controlled rdi:
- Call `memcpy(stage_buf_addr, got_entry_addr, 8)` via native_call
- Then read the result from the stage buffer

Since we already have `native_context.targets.syscall_wrapper` (libkernel_base + lk_close + 7),
we know `libkernel_base`. From the 14.00 bench data (STATE.md), longjmp is at GOT slot 663.
On the Galberik 14.10 chain, the GOT base is at `module + wk_errno_got` area.

**The key insight**: resolve_kernel() in boot.js ALREADY reads the GOT before native_call
is available (it uses pack_read_graph). But if we can restructure boot.js to defer the
longjmp resolution until AFTER native_call is established, we can use native_call to read
the longjmp GOT slot.

**Concrete plan**:
1. After resolve_kernel() completes and native_call works (getpid proven), identify the
   longjmp GOT slot offset. On 14.00 it's slot 663 at VP+0x1046a8+663*8. The 14.10 GOT
   layout may differ — but the errno_got (0x3352240) and strerror_got (0x3352260) offsets
   are known. If we know longjmp's GOT RVA for 14.10, we can read it directly.
2. Use `native_call(memcpy_or_equivalent, [stage_dest, got_longjmp_addr, 8])` to copy the
   GOT entry to our readable stage buffer.
3. Read the result from stage_view.

**Prerequisite**: Know the longjmp GOT slot RVA on 14.10. This can be derived from NID
matching (the same method used on 14.00: sha1(name+salt)[:8] bswap64 → b64[:11]).

**On 14.00**: This is proven — GOT slot 663 = longjmp. The GOT labeling method is
boot-stable and was verified across multiple boots.

---

## Approach 2: thr_new with a Direct Gadget as start_func ★★★★

**Feasibility: HIGH — simpler than longjmp, needs one ROP gadget.**

FreeBSD `thr_new` calls `start_func(arg)` where:
- `start_func` is a function pointer (rip)
- `arg` is passed in rdi
- The thread has its own stack (from thr_param)

We don't need longjmp. We can point `start_func` at a **stack pivot gadget** that reads
rsp from [rdi+offset]:

```
start_func = "mov rsp, [rdi+0x38]; pop rdi; ret"   (or similar)
arg = pointer to our fake context (M)
M+0x38 = address of our ROP chain on the mmap'd stack
```

The thread starts, pivots rsp to our chain, and executes it.

From the 14.00 bench (STATE.md line 892): the pivot gadget is at `memcpy_rel - 0x1aae2`
(`mov rsp,[rdi+0x38]; pop rdi; ret`). But this is from the Artemis libc dump whose offsets
DON'T transfer to 14.00/14.10 native (see CORRECTION at line 2619).

**However**: on the Galberik 14.10 chain, we have known WebKit gadgets (pop_rdi, pop_rsp,
etc. from offsets/14.10.js). The `pop_rsp` gadget (0xa1488) IS a stack pivot:

```
start_func = pop_rsp_gadget    // module + 0xa1488: pop rsp; ret
arg = (doesn't matter, start_func pops rsp from [rsp])
```

Wait — `pop rsp; ret` reads the NEW rsp from the current stack, not from rdi. So the thread
starts with rsp pointing at the thr_param-provided stack. We need our chain at the TOP of
that stack:

```
thr_param.stack_base = mmap'd region
thr_param.stack_size = 0x4000
// Thread starts: rsp = stack_base + stack_size (top of stack)
// start_func = pop_rsp; ret
// CPU does: pop rsp → rsp = [old_rsp] = first qword at stack top
// Then ret → rip = [new_rsp]
```

So we write our ROP chain starting at the top of the allocated stack, with the first qword
being the address of the chain body. This works IF we can write to the mmap'd region.

**The chicken-and-egg problem** (noted in kernel.js): we mmap a stack but can't write to it
from JS. Solutions:
- Use `native_call(memcpy, [mmap_addr, stage_chain_addr, chain_len])` to copy the chain
  from the stage buffer to the mmap'd stack. This works because memcpy is callable (we have
  libkernel_base, and memcpy is a libc import).
- Actually, we don't even know the memcpy address on 14.10 yet. But we know the syscall
  wrapper. Use `kern_syscall(SYS_write, ...)` — no, write() writes to an fd, not memory.
- Use `kern_syscall(SYS.mmap, ...)` with MAP_FIXED to map the stage buffer's backing
  pages at a known address? Too complex.

**Better**: just use the **stage buffer itself** as the stack. The stage buffer is a known
writable region (stage.backing, up to STAGE_SIZE = 0x20000). Allocate the ROP chain in an
unused region of the stage buffer (e.g., ROP_H = 0x4000, up to ROP_LIMIT = 0x5800). Then:

```
thr_param.stack_base = stage.backing + 0x10000  // unused region
thr_param.stack_size = 0x4000
// Pre-write the chain there via stage_write64
```

Wait — the stage buffer IS writable from JS (via stage_view/stage_write64). So we can write
the ROP chain directly there, then point thr_new's stack at it.

**But**: the stage buffer is an ArrayBuffer backing store. Using it as a thread stack means
two threads writing to it simultaneously (the main thread's ROP and the new thread's
execution). This could corrupt state. Use a dedicated region (mmap) instead, and copy via
native_call(memcpy).

**Prerequisite**: Need `memcpy` or equivalent address. On 14.10: strerror_ptr is resolved
from the GOT (wk_strerror_got = 0x3352260). We know libc_strerror. If we can derive
libc_base from strerror, we can compute memcpy. OR just use the stage buffer as the stack
(risky but workable for a one-shot syscall).

---

## Approach 3: SROP (Sigreturn-Oriented Programming) ★★★★

**Feasibility: HIGH on 14.00, MEDIUM on 14.10 (needs sigreturn sysno verification).**

From STATE.md (line 810-834): SROP is documented as the CLEANEST route. The plan:

```
Chain: pop rax;ret → rax = SYS_sigreturn (417?)
       pivot rsp onto a forged ucontext/sigcontext
       jump the trampoline (libkernel wrapper + 7 = mov r10,rcx; syscall)
       → kernel restores ALL registers from the user sigcontext
       → full register control in ONE shot (including r8/r9)
```

FreeBSD amd64 ucontext layout (from STATE.md line 2687):
```
uc_mcontext @ +0x10
  +0x18 rdi, +0x20 rsi, +0x28 rdx, +0x48 rax, +0x60 r10
  +0xA0 rip, +0xB8 rsp
  cs=0x43, ss=0x3b, rflags=0x202
```

**For thread creation**: instead of calling thr_new from a ROP chain, use SROP to set ALL
registers, then execute thr_new directly with the kernel restoring the full arg set.

**On the Galberik 14.10 chain**: we have:
- `pop_rax` (0x3c71e) — set rax = 417 (sigreturn sysno)
- `syscall_wrapper` = libkernel_base + lk_close + 7 = the trampoline
- The stage buffer for writing the fake sigcontext

The chain: `pop_rax; 417; trampoline` with rsp pointing at the fake sigcontext.

**Unknown**: Is sigreturn actually sysno 417 on 14.10? STATE.md says it's the FreeBSD/Orbis
convention but was UNVERIFIED by sysent extraction (the sysent table was past the dump
extent). It needs live validation: call it; if wrong sysno → ENOSYS, if right → EINVAL
(bad sigcontext) or success.

**Key advantage**: SROP gives ALL registers in one shot, including r8/r9 which the gadget
table lacks (no pop r8/r9 on 13.00; assumed same on 14.xx). This matters for >=5-arg
syscalls like mmap.

---

## Approach 4: Compute longjmp from WebKit Module Base ★★★

**Feasibility: MEDIUM — requires knowing longjmp's import slot on 14.10.**

We already know the WebKit module base (`module` = client_address_point - wk_client_ap).
The GOT is at a known offset within the module. On 14.00, longjmp is GOT slot 663.

If the 14.10 WebKit binary imports longjmp at the same NID, the slot index may differ
(import order changes between builds) but the NID is stable. We need:
1. The 14.10 GOT base offset (like 14.00's VP+0x1046a8)
2. longjmp's slot index in 14.10's import table

These can be derived from a 14.10 WebKit dump or by scanning the GOT for a known pattern
(longjmp resolves to a libkernel/libc address in a known range).

**Without offline data**: brute-read all GOT entries (like 14.00's p1130 GOT dump) to find
the longjmp entry by cross-referencing with known module bases.

---

## Approach 5: pthread_create Instead of thr_new ★★★

**Feasibility: MEDIUM — cleaner API but higher overhead.**

From STATE.md (line 2590): `pthread_create` is at GOT slot 455 on 14.00. It's a libc
function (not a raw syscall) with signature:
```c
int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*start_routine)(void*), void *arg);
```

**Advantage**: pthread_create handles stack allocation, TLS setup, and thread registration
automatically. We just need start_routine and arg.

**On the Galberik chain**: we'd need to resolve pthread_create's address from the GOT.
The errno_got and strerror_got are known; if pthread_create is imported by WebKit on 14.10,
its GOT entry is readable.

**Problem**: pthread_create is a COMPLEX libc function. It internally calls thr_new, sets up
TLS, allocates stack via mmap, etc. If the libc version on 14.10 differs from what we
expect, the internal setup could fail. thr_new is simpler and more predictable.

---

## Approach 6: Avoid Threads Entirely — Single-Thread Race via Signals ★★

**Feasibility: LOW — signal delivery in sandbox is uncertain.**

Instead of two threads racing, use `sigaction` to register a signal handler, then trigger
the signal mid-syscall to create a "race" between the syscall and the handler.

**Problem**: Requires sigaction to work in the sandbox (untested on 14.10), AND the signal
to interrupt the right syscall at the right time. Much harder to control than threads.

---

## Approach 7: Use the 14.00 Bench's Proven Infrastructure ★★★★★

**Feasibility: HIGHEST on 14.00 (proven); N/A on 14.10.**

On 14.00, the bench has:
- Labeled GOT with ALL import slots (1237 entries)
- setjmp = GOT slot 668, longjmp = GOT slot 663
- libc_base = GOT[1231](memcpy) - 0x5ad80
- libkernel_base = GOT[14](getpid) - 0xf890
- Worker stack leak + arb R/W
- Message-return hijack trigger (p1159 PROVEN)
- Base B = VPcap - 0x1710B78 (CONFIRMED)

The 14.00 path doesn't need thr_new at all — it uses:
1. Worker stack overwrite (arb-write to worker saved RA)
2. postMessage trigger (message-return hijack)
3. ROP chain with GOT-anchored gadgets

This is a DIFFERENT architecture than the 14.10 Galberik chain's approach. On 14.00, we
already have a proven trigger mechanism that doesn't require thread creation.

**For kernel races on 14.00**: still need threads. But the syscall primitive is closer
(one gadget brute-force away on 14.00 vs the entire CSS read + GOT resolution on 14.10).

---

## Recommendation: Priority Order

| # | Approach | Effort | Prerequisites |
|---|----------|--------|--------------|
| 1 | **native_call GOT read** (Approach 1) | Low | longjmp GOT RVA on 14.10 |
| 2 | **SROP** (Approach 3) | Medium | Verify sigreturn sysno 417 |
| 3 | **Direct gadget as start_func** (Approach 2) | Medium | memcpy addr or stage-as-stack |
| 4 | **14.00 bench infrastructure** (Approach 7) | Low | PS5 on 14.00 firmware |
| 5 | **pthread_create** (Approach 5) | Medium | GOT slot for pthread_create |
| 6 | **GOT slot brute-read** (Approach 4) | High | Multiple boot cycles |
| 7 | **Signal-based** (Approach 6) | Very High | sigaction + timing |

### For immediate 14.00 development (Ziggy updating PS5):
Use **Approach 7** (the proven 14.00 bench infrastructure). The message-return hijack is
confirmed. The only blocker is the pop_rdi gadget offset (the brute-force grind in p1145).
Once that's found, the full syscall ROP chain closes immediately.

### For 14.10 (after CSS read fix):
Use **Approach 1** (native_call GOT read). Once native_call works, read the longjmp GOT
entry, then proceed with the existing kernel_create_thread() code.

### For 14.10 (before CSS read fix):
The CSS read blocks ALL approaches that need an address leak. The only path forward is
fixing pack_read_graph (the CSSValue ClassType byte 0x00→0x44 fix) or finding an
alternative memory read primitive.

---

## Implementation Notes

### native_call memcpy trick (Approach 1)
```javascript
// After resolve_kernel() establishes native_call:
// Read a GOT entry by copying it to our stage buffer
function read_got_entry(module, got_rva) {
    const got_addr = module + got_rva;
    const dest = RESULT_OFF + 0x400; // unused stage region
    // We need a "copy 8 bytes" function. Options:
    // a) If we know memcpy addr: native_call(memcpy, [stage.backing + dest, got_addr, 8])
    // b) Use a ROP chain with mov rax,[rdi];ret + store_rax
    // c) Use kern_syscall with a syscall that copies memory (e.g., writev to a pipe)
    
    // Simplest: build a custom ROP sequence via build_call_sequence
    // that does: pop rdi → got_addr; mov rax,[rdi]; pop rdi → stage+dest; mov [rdi],rax
}
```

### SROP sigcontext layout
```javascript
// FreeBSD amd64 mcontext (from STATE.md):
function build_sigcontext(stage_off, regs) {
    // uc_mcontext starts at sigcontext + 0x10
    const mc = stage_off + 0x10;
    write64(mc + 0x18, regs.rdi);
    write64(mc + 0x20, regs.rsi);
    write64(mc + 0x28, regs.rdx);
    write64(mc + 0x30, regs.rcx);
    write64(mc + 0x38, regs.r8);
    write64(mc + 0x40, regs.r9);
    write64(mc + 0x48, regs.rax);
    write64(mc + 0x60, regs.r10);  // mov r10,rcx in trampoline
    write64(mc + 0xA0, regs.rip);
    write64(mc + 0xB8, regs.rsp);
    write32(mc + 0x88, 0x43);       // cs
    write32(mc + 0xC0, 0x3b);       // ss  
    write64(mc + 0x90, 0x202);      // rflags
    write32(mc + 0x80, 0x10000);    // mc_flags (MCF_SIGCTXT)
}
```
