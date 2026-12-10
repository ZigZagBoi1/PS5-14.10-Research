# PS5 kernel 14.22 — callee review, eleventh pass

Source: `V14.22/PS5_kernel_1422.elf`, link base `0xffffffff80210000`. LOCAL ONLY.
Static code review only. Nothing was run on a console. No trigger code and no
exploitability assessment is given, by instruction; each finding stops at the bug class.

Claim labels: **read** = I read the decompiled code (and the disassembly where stated);
**inferred** = deduced from context, not read.

Decompiled for this pass: 64 functions in `decomp_callees_p11/` (symbol files
`symbols_p11.txt`, `symbols_p11_2.txt`, `symbols_p11_3.txt`). Displacement and xref scans
were done with `scripts/xr.py` plus a small disp32 scanner; the scanner only finds
direct `[reg + disp32]` accesses and rip-relative references, not bulk copies or
pointer-table references. Every "no other writer" below has that limit.

Scope: the seven work-list items left open by passes 9, 10a and 10b.

## 1. Summary

| ID | Item | Result | Class | Status |
|---|---|---|---|---|
| P11-1 | 6 (714) | `vfs_stat_handler` (on `app_post_suspend`) copies a string of up to 0x5000 bytes to offset 0x8e of a 0x5000-byte allocation; the size test comes after the copy | Heap buffer overflow, up to 0x8e bytes (bounds check after use) | read (disassembly); whether the string can get that long is inferred |
| P11-2 | 6 (714) | The `cpumode` handlers assert on event order and 714 is the only code that fires these two lists, with no credential or state check | Reachable kernel assertion; missing authorization (strengthens P9-4) | read |
| P11-3 | 5 (595/597) | P10a-2 is not closed by the "validated when applied" argument: `R_X86_64_RELATIVE` entries get their "applied" bit without their symbol index ever being checked | Out-of-bounds read, index from module file data | read (decompile + disassembly); whether such a module can be loaded is inferred |
| P11-4 | 3 (725) | The range `[proc+0x5a0, proc+0x5a8)` is the libkernel text range for every dynamically linked process, so the unbounded frame walk of P10b-2 is live; the same loop is in 477, 548, 572 and 628 | Unbounded kernel loop driven by user memory (extends P10b-2) | read |
| P11-5 | 3 (572/628) | The return address found by that walk (user stack memory) is used as "caller is a system library" | Decision based on user-controlled data | read as far as the test; consequences only partly read |
| P11-6 | 7 (615/733) | No writer of an out-of-range container byte found; three more consumers index global tables with the same unchecked signed byte, one of them writing | Missing bounds check (hardening) | read; invariant still not proven |
| — | 1 (643) | Each bit characterised (section 2.1). The bits change the caller's own direct-memory multi-mapping policy only | Missing authorization on a policy switch; not a memory-safety defect | read |
| — | 2 (675) | The three stores change one branch and nothing else on this image | Authorization gap only; no behavioural effect found | read |
| — | 4 (711) | App record is not used after its ID lock is dropped; page/object pointers kept across the map unlock are referenced | Not a defect (as far as read) | read; two points undetermined |

## 2. Work-list items

### 2.1 Item 1 — `set_chicken_switches` (643): what each bit does

Readers of `proc+0xa34` (**read**, disp32 scan of the text segment): exactly two,
`0xffffffff805d430c` in `0xffffffff805d42e0` and `0xffffffff805d48e4` in
`0xffffffff805d4340`. Writers: syscall 643 (`or`), and a clear to 0 at
`0xffffffff80edf6a1` in `0xffffffff80edf270`, which is the fork path (it copies parent
fields into the child `param_3`, then `bzero(param_3 + 0x3f,0x3a8)` and
`*(undefined4 *)((long)param_3 + 0xa34) = 0`). So the mask is not inherited by a child;
no clear on exec was found (**inferred**: it survives exec).

The credential test the bits stand in for, `0xffffffff80811c30` (**read**, whole function):

```
80811c34: test byte [rdi + 0x6f], 0x20
80811c3a: test byte [rdi + 0x82], 0x80     ; returns 1 only if both bits are set
```

Mode selection, `0xffffffff805d42e0(td, map)` (**read**, whole function):

```c
  uVar3 = 1;
  if (-1 < *(char *)(param_2 + 0x244)) {                  /* map flag bit 7 clear */
    iVar2 = FUN_ffffffff80811c30(*(undefined8 *)(param_1 + 0x140));
    if (((iVar2 == 0) && (uVar1 = *(uint *)(*(long *)(param_1 + 8) + 0xa34), (uVar1 & 1) == 0)) &&
       (uVar3 = 2, (uVar1 & 2) == 0)) {
      uVar3 = (int)(uVar1 << 0x1d) >> 0x1f & 3;            /* bit 2 -> 3, else 0 */
    }
  }
```

Priority is bit 0, then bit 1, then bit 2; bits 3–31 have no reader. Mode 4 is never
returned (its switch arm is the "mulitimap check : not implemented yet" assertion).

What the modes mean. Both consumers implement one policy, the "multi-map check": is a
second virtual mapping of the same direct-memory pages allowed when GPU access
(protection bits 0x10 / 0x20) is involved. The message printed in the lenient mode is
"[Warning] In the next SDK, Multiple mappings to the same physical memory that include
GPU access shall not be allowed. Multiple mappings by the CPU and IOMMU shall be allowed."

(a) dmem mapping core `0xffffffff805d4340` (reached from `mmap_dmem` 628 and the other
dmem map calls), lines 189–329 of `dmem_map_core_5d4340.c` (**read**):

```c
      if (*(char *)(param_2 + 0x244) < '\0') { ... goto LAB_ffffffff805d4abb; }
      iVar11 = FUN_ffffffff80811c30(*(undefined8 *)(param_1 + 0x140));
      lVar15 = *(long *)(param_1 + 8);
      if ((iVar11 != 0) || (uVar5 = *(uint *)(lVar15 + 0xa34), (uVar5 & 1) != 0))
      goto LAB_ffffffff805d4abb;                           /* lenient path */
      uVar27 = 2;
      if ((uVar5 & 2) == 0) { uVar27 = (int)(uVar5 << 0x1d) >> 0x1f & 3; }
      ...
      local_3c = uVar27;
      cVar9 = FUN_ffffffff8070a6f0(uVar17,&local_58,&LAB_ffffffff804754e0);
      ...
      if (cVar9 != '\0') goto LAB_ffffffff805d4b54;        /* proceed with the mapping */
      printf("[KERNEL] multiple VA mappings are detected. va:[%lx,%lx)\n",param_6,uVar24);
      iVar11 = 0x10;                                       /* EBUSY */
```

  Lenient path `LAB_ffffffff805d4abb`: only if `proc+0x588 & 0x20` is set, the check is run
  with mode 3; on failure the warning above is printed, the bit `proc+0x588 & 0x20` is
  cleared, and the mapping **continues**. If that bit is clear no check is made at all.

  The iterator `0xffffffff8070a6f0` → `0xffffffff8070a710` (**read**, disassembly) walks
  the records of existing mappings overlapping the page range and returns 0 as soon as
  the callback returns 0. The callback `0xffffffff805d9720` (thunk `…4754e0`) switches on
  the mode word (**read**, disassembly, table at `0xffffffff817478c4`):

| Mode | Callback result for each existing overlapping mapping |
|---|---|
| 0 | always "conflict" (`805d979d: xor eax,eax`) |
| 1 | always "ok" (`805d9793: mov al,1`) |
| 2 | ok if the new protection has no GPU bit; otherwise conflict if the other map has an overlapping dmem entry with GPU-write, or GPU-read when the new mapping asks GPU-write (`0xffffffff804d3df0` with mask `0x20 | (prot & 0x20) >> 1`) |
| 3 | conflict if the new protection has a GPU bit; otherwise conflict if an overlapping dmem entry has any GPU bit (mask 0x30) |

(b) protection-change routine `0xffffffff804d4170` (`vm_map_protect`-like; call at
`0xffffffff804d467a`, reached only when the new protection has a GPU bit and the entry
has flag 0x100000 on a dmem object), lines 177–258 of `vm_map_4d4170.c` (**read**):
mode 0 → no check; mode 1 → if `proc+0x588 & 0x20`, check with callback
`0xffffffff804de270` (which returns 0 unconditionally), print the warning, clear the bit,
continue; mode 2 → check with `0xffffffff804de280` (conflict if an overlapping entry with
flag `+0x62 & 0x10` has protection bits matching `0x20 | (prot & 0x20) >> 1`), failure
returns 2; mode 3 → check with `0xffffffff804de270`, i.e. always fails if any overlapping
record exists, returns 2.

Per bit, for a caller without the credential (**read**):

| Mask state | `mmap_dmem`-family mapping of pages already mapped | Adding GPU protection to a dmem mapping |
|---|---|---|
| none (default) | refused with EBUSY for any existing overlapping mapping (mode 0) | no check (mode 0) |
| bit 0 | allowed; at most one warning, then no check (same path as a credential holder) | warning only, never an error |
| bit 1 (bit 0 clear) | allowed unless the mode-2 GPU rule is violated | refused only on the mode-2 GPU rule |
| bit 2 (bits 0,1 clear) | allowed if neither side has GPU access (mode 3) | refused if any overlapping record exists |

Conclusion (**read**): the bits never grant access to memory the caller could not map
once; they relax (dmem path) or tighten (protect path) the rule against mapping the
caller's own direct memory more than once. Bit 0 gives an uncredentialed process exactly
the credential holder's behaviour for this rule. The name and the "In the next SDK"
message suggest a compatibility opt-out intended to be set by the process itself
(**inferred**); if so the missing gate in 643 is by design. Reported as: missing
authorization on a policy switch (P10a-4 stands, with its effect now bounded); not a
memory-safety defect. Suggested fix if the rule is meant to be enforced: gate 643 with
`0xffffffff80811c30` or accept only bits the SDK version of the process allows.

Not read: who sets `proc+0x588 & 0x20`; the other four callers of `0xffffffff80811c30`
(`…911d20`, `…c12cf0`, `…ddcd50`, `…e63080`) — none of them reads `proc+0xa34`.

### 2.2 Item 2 — `reserve_2mb_page` (675): readers of the three globals

All references are rip-relative and were enumerated with `xr.xi()` (**read**); no 8-byte
pointer to any of the three addresses exists in the file image.

- `0xffffffff81cd67a0` (mode word; syscall stores 1). Readers: `0xffffffff80593570` (6
  sites) and `0xffffffff80597f50` (4 sites), which test it against 0, 2 and 3
  (`(DAT & 0xfffffffe) == 2`, `!= 2`, `== 3`, `!= 0`) and pass it on to mapping calls.
  Its initial value in the image is 1 and the syscall is the only writer, so the store
  never changes it.
- `0xffffffff82fa0008` (counter; syscall stores 0). It lies above the end of the file-backed
  data segment (`0xffffffff82f71c28`), so it starts at 0. Other writers: `lock cmpxchg`
  at `0xffffffff804d1035` and `0xffffffff804d7480` (subtract `min(counter, size)`), and
  `lock xadd` in the give-back routine `0xffffffff804d79e0`. All four give-back call
  sites pass either the amount just taken or 0 (`804d134a`: `mov rdi, r12`, the taken
  amount; `804d7947`: `mov rdi,[rbp-0x60]`, the taken amount; `804d795c` and `804de25f`:
  `xor edi, edi`). A zero counter therefore stays zero; reader `0xffffffff804db920`
  just returns it.
- `0xffffffff82fa16f8` (limit; syscall stores −1; starts at 0, no other writer). Readers:

```
804d0fcf: cmp qword [limit], 0 ; jle -> feature off      (0xffffffff804d0eb0, signed)
804d741e: cmp qword [limit], 0 ; je  -> feature off      (0xffffffff804d6ff0, zero test)
804d55f0 / 804d7a30:  0 < limit  (signed) as a flag to 0xffffffff8066d510
804d79ef: cmp rax, [limit] ; ja -> assertion 0x7a        (unsigned upper bound in give-back)
```

What changes when the syscall is called (**read**): with limit = −1 the signed tests
stay false and the unsigned bound can never be exceeded; only the zero test at
`0xffffffff804d741e` flips. That branch then reads one byte of a per-container table
(`[0xffffffff8392d9a0 + container*0x8d0 + 0x8c8]`, container = signed byte `entry+0x14c`)
and takes `min(counter, 2MB-aligned size)` from a counter that is 0, i.e. takes nothing.

Conclusion: on this image the syscall has no effect on behaviour beyond enabling that
one table read. P10b-3 remains an authorization gap (no credential test on a write to
system-wide state) but the "non-atomic reset of a shared counter" part has no
consequence because the counter cannot be non-zero. Code-quality note: the two
enable tests disagree (`jle` vs `je`), which is why −1 enables one path and not the
other. **Inferred**: the feature is disabled in retail builds and the syscall is a
leftover. Fix as in P10b-3 (gate or remove).

### 2.3 Item 3 — `mmap2` (725): cores, flag translation, frame-chain range

**Range `[proc+0x5a0, proc+0x5a8)`** (**read**). The only writer of both fields on a
process is `0xffffffff80d4e770` (`preload_prx_modules`, called from the exec path
`0xffffffff808ef1c0`):

```c
    snprintf(__ptr,uVar12,"/%s/common/lib/%s.sprx",pcVar14,pcVar13);   /* libkernel / libkernel_web / libkernel_sys */
    lVar11 = ref_system_ex(puVar3,__ptr,puVar3[2],uVar15,0,&local_48);
    ...
      lVar11 = *(long *)(puVar3[3] + 0x50);
      lVar5 = *(long *)(lVar11 + 8);
      *(long *)(param_1 + 0x5a0) = lVar5;
      *(long *)(param_1 + 0x5a8) = lVar5 + *(long *)(lVar11 + 0x10);
```

So for every dynamically linked process the range is the first segment (base, base+size)
of its libkernel module; it is populated for ordinary processes. The other disp32 hits
on `+0x5a0/+0x5a8` are other structures (a 16-slot table initialiser at
`0xffffffff8074bf50`, a driver `mp4_set_m2_info`, per-thread counters).

**P11-4 (extends P10b-2).** With the range populated, the loop at
`0xffffffff80ce0000`–`…0049` keeps going while each return-address slot lies inside
libkernel's text and each next-frame slot is a readable user address; both are user
memory. The same unbounded loop exists in (**read**):
- body `0xffffffff80cdff60`, entered from `mmap` 477 (`0xffffffff80cdfef0`), `mmap2` 725
  (tail jump) and `batch_map` 548 (`0xffffffff80ce3940`, call at `…ce3d1e`);
- `virtual_query` 572 (`0xffffffff80ce2730`, loop at lines 64–73 of `mmap_sib_ce2730.c`);
- helper `0xffffffff80cdfe50`, called from `mmap_dmem` 628 (`0xffffffff80ce5020`) and three
  times from `0xffffffff805dac60` (not identified).

One sibling does have a cap, which shows the expected shape (**read**,
`0xffffffff80a1ccc0`, the "prefix restriction violation" backtrace printer):

```
80a1cd70: cmp r15d, 7
80a1cd74: ja  0xffffffff80a1cda7        ; stop after 8 frames
```

Untrusted input: saved `rbp` and the stack memory it points to. Missing check: iteration
cap / monotonic frame pointer. Bug class: unbounded loop in kernel context controlled by
user memory. Fix: apply the cap of `0xffffffff80a1ccc0` to all four copies (ideally one
shared helper).

**P11-5. Caller identity taken from the user stack** (**read**). The address returned by
the walk is used for more than naming the mapping:

```c
  /* virtual_query, 0xffffffff80ce2730 */
  bVar5 = uVar11 - 0x7f0000000 < 0x800000000 | (byte)(local_100 >> 0x10) & 1;
  if (bVar5 == 0) { bVar17 = 0x4ffffff < *(uint *)(*(long *)(param_1 + 8) + 0x5d4); }
  ...
      if (local_f8 == lVar2 || bVar5 != 0) {
  ...
            FUN_ffffffff80ce21f0(lVar2,local_f8,uVar13,puVar14,bVar17,bVar5);
  /* mmap_dmem, sys628 line 59 */
        lVar10 = func_0xffffffff80cdfe50(param_1);
        uVar11 = lVar10 - 0x7f0000000;
        if (((uVar11 < 0x800000000) || (uVar12 < 0x40)) || ...
```

A return address in `[0x7f0000000, 0xff0000000)` is treated as "called from a system
library" and changes which entries `virtual_query` reports and which placement / flag rule
`mmap_dmem` applies. The value comes from memory the calling process can write.
Bug class: security-relevant decision based on user-controlled data. What exactly is
hidden or allowed by the two tests was read only as far as the lines above. Fix: derive
the caller class from the trap frame's `rip` checked against the kernel's own module
list, or drop the distinction.

**Flag translation in the body `0xffffffff80cdff60`** (**read**, all 211 lines; argument
slots: 0 addr, 1 len, 2 prot, 3 flags, 4 extra, 5 fd, 6 offset). No defect found:
- alignment byte (flags bits 24–31): stripped if it is 1 and `proc+0xc81 == 0`; otherwise
  `((int)flags >> 0x18) - 0x40U < 0xffffffce` rejects everything outside 14..63,
  including negative values;
- flag 0x200000 needs `0xffffffff80cf4720(0)` or `(2)`; 0x400 (stack) needs fd −1 and
  read+write; 0x1100 needs fd −1 and offset 0 (for the non-exempt process class);
  flags 0x10000, 0x100000 and (unless `proc+0xc81`) 0x40 are cleared; 0x80 without 0x10
  is dropped; `(flags & 3) == 3` and `extra > 3` are rejected; non-anonymous mappings
  need `extra == 0` and no 0x88000;
- protection: `prot >> 1 & 0x101 | prot & 0x3f7`, then bit 0x80 → 0x40;
- length: `(pageoff ^ 0xffffffffffffbfff) < len` rejects wrap before
  `len + 0x3fff + pageoff` is rounded; fixed address: alignment, `>= map min`, `CARRY8`,
  `<= map max`, and the 2 GB limit with flag 0x20;
- `snprintf(local_58,0x12,"anon:%012lx",uVar19)` is bounded by its size argument.

**Mapping cores.** `0xffffffff804d2d00` and `0xffffffff804d3570` are argument-shuffling
thunks (**read**, disassembly) for `0xffffffff804d28d0` (fixed address) and
`0xffffffff804d2e00` (search). Both were read whole; no defect found:
- `0xffffffff804d28d0`: `min <= start`, `start <= start+len`, `start+len <= max`
  before the lock; Sony high-address policy tests; optional delete of the old range
  (skipped with cow flag 0x40); insert through `0xffffffff804cf9c0`.
- `0xffffffff804d2e00`: alignment `1 << ((find >> 8) & 0x3f)`; the aligned address
  `(*addr & -align) + align` is not checked for wrap here, but every candidate goes to
  `0xffffffff804cf9c0`, which starts with
  `if (((param_4 < min) || (param_5 <= param_4)) || (max < param_5)) -> 1` (**read**),
  and a "no space" result loops back to `vm_map_findspace`. The ASLR branch takes its
  bounds from a constant table and page-aligns them.
- `0xffffffff80ce1a40` (already decompiled in pass 10b; read whole now): after a failed
  wiring it calls `vm_object_reference(obj)` and deletes the range. **Inferred** to be
  balanced: the entry's reference is dropped by the delete and the caller's by its error
  path (caller error paths not read).

### 2.4 Item 4 — `app_restore` (711): callees and record lifetime

Lifetime of the app record (**read**, `sys711_app_restore.c`):
- The record comes from `id_rlock` (`0xffffffff805a2ad0`, type 0x8010) at line 63 and the
  entry lock is released at exactly two places: the early-error label (line 76) and line
  591. Every use of the record (`+0x10` line 97, `+0xb8` line 112, `+0xa8` lines
  177–185) is before line 591. After line 185 the variable is reused for process
  pointers; after line 591 only nodes of the global list `0xffffffff83dedff0` are used,
  with both global sx locks (`…83dedfb0`, `…83dedfd0`) re-taken at lines 592–593.
- The only code that frees a 0x8010 record, `0xffffffff80c0c930` (**read**, whole), takes
  the entry exclusively first (`id_wlock`, then `id_delete`, `id_unlock`, `free`), and the
  exclusive lock waits for shared holders (pass 10a, `decomp_idtable/`). So the record
  cannot be freed while 711 holds it. **Not a defect.**
- The two global sx locks are dropped and re-taken several times in between, but nothing
  obtained under them before a drop is used after it, except the saved-app record
  (`app+0xa8`, also published in `0xffffffff83dee010`), which is not freed by
  `0xffffffff80c0c930`. Who frees that record was not established (**undetermined**).
- Page and object pointers kept across the map unlock (line 478) are referenced when
  collected: `0xffffffff8066a960(obj)` + `0xffffffff80db3670(page)` at lines 398–399 under
  the page lock, released by `0xffffffff80db3680` / `0xffffffff8066a990` at lines 531–540,
  and immediately if the array is already full (lines 420–428). Entries that were not
  referenced are stored as NULL and skipped (**read**).
- The callout armed at lines 124–127 gets the address of a stack variable; the only path
  past it reaches `0xffffffff80dc6330(…,1,0)` at line 589 before returning (**read**; that
  this is a draining stop is **inferred** from the argument).

Callees:
- `0xffffffff80c186a0` (**read** whole): loops `count` times with a `do … while (--n != 0)`;
  a zero count would wrap, but both call sites are guarded (`if (uStack_d0 != 0)`,
  `if (uStack_88 != 0)`). Each item is re-validated under the map lock (entry lookup,
  flags, object, page state) before `0xffffffff80912e90` is called. No defect.
- `0xffffffff80c13880` (**read** whole): indexes the owner table `0xffffffff83df40d8` and a
  per-record bitmap with `(addr - base) >> 21`, no bound, from fields of the saved-app
  record (kernel data, not syscall arguments). Hardening only.
- `0xffffffff8083bea0` (first 50 lines **read**): rejects NULL/zero arguments and objects
  whose type byte is not 7; allocates `count * 0x18` (count is a page count from the map).
- `0xffffffff80c133e0`, `0xffffffff80c10020`: skimmed only (strings and call lists);
  they take no syscall argument.

Open (**undetermined**): the per-app process list (`*saved` → `proc+0x120`) is walked at
lines 256–265, 277–562 and 570–583 with only `…83dedfd0` and the ID entry held; which lock
protects that linkage against process exit was not established.

### 2.5 Item 5 — symbol lookup `0xffffffff80d58f00` and P10a-2

`0xffffffff80d58f00` (`find_symdef`, **read** to line 110) validates the index twice:

```c
  lVar16 = *(long *)(param_3 + 0x148);
  if (*(uint *)(lVar16 + 0xf0) <= param_2) goto fail;
  ...
    if ((*(ulong *)(lVar16 + 0x30) <= param_2 * 0x18) || ...) goto fail;
```

and its per-call cache (`param_6`, `count(+0xf0) * 0x10` bytes, allocated in
`0xffffffff80d56f10`) is indexed only after the first test. No defect in the lookup.

**P11-3. The "applied" bit does not imply a validated index** (**read**). In the apply
routine `0xffffffff80d56f10` (`reloc_non_plt`), symbol-using types (1, 2, 6, 0x10, 0x11,
0x12, 0x15, 0x17) set the bit only inside `if (lVar10 != 0)` after `find_symdef`. Type 8
(`R_X86_64_RELATIVE`) sets it with no lookup:

```c
      case 8:
        local_50 = plVar18[2] + uVar4;
        ...
          iVar7 = copyout(&local_50,uVar19,8);
LAB_ffffffff80d57535:
          if (iVar7 == 0) goto LAB_ffffffff80d57606;      /* -> set bit, count++ */
```

The unload routine `0xffffffff80d51700` reads the index of **every** entry whose bit is
set, before looking at the relocation type (**read**, disassembly):

```
80d51923: bt  rcx, r15                    ; applied bit
80d51934: mov esi, [r14 + 0xc]            ; symbol index, any type
80d51938: test byte [rdi + 0x140], 0x40
80d5193f: jne 80d5196b
80d5196b: mov rdx, [rax + 0x28]           ; symbol table
80d5196f: lea rcx, [rsi + rsi*2]
80d51973: mov r8d, [rdx + rcx*8]          ; no bound
```

- Untrusted input: the high half of `r_info` in a `RELATIVE` entry of a loaded module
  (file content); the flag is set by syscall 597.
- Missing check: `index * 0x18 < symtab_size` in the flag-0x40 branch (or skip the
  symbol step for types that have no symbol).
- Bug class: out-of-bounds read relative to the module's symbol table; the value read is
  used as a string offset (bounded against the string table) and a type byte.
- **Inferred**: a linker-produced module has index 0 in `RELATIVE` entries, and modules
  are authenticated before loading; so this needs a module whose signed content has a
  non-zero index there. With the flag clear the same entry goes through `find_symdef`
  and is rejected safely.
- The PLT loop is different: only type 7 is handled and `0xffffffff80d59c80` sets the
  bit only after a successful `find_symdef`, so P10a-2's PLT half is hardening only.
- Fix: bound the index in the flag-0x40 branch of the non-PLT loop.

### 2.6 Item 6 — handlers on `app_post_suspend` / `app_pre_resume`

Registrations (**read**; all through `0xffffffff8094bac0(NULL, list, fn, name, arg, prio)`).
The other two references to the list names (`0xffffffff808b9a60`, `0xffffffff80bb3330`) are
deregistrations, so syscall 714 is the **only** code that fires either list, and it does
so with no credential test (P9-4) and no test of the app's state (**read**, 714 body:
lookup, two sx locks, then the handler loop; handlers are called as `fn(arg, app)`:
`80c0d9b0: mov rdi,[r12+0x18]; mov rsi,rbx; call r13`).

| List | Registered in | Handler | Name |
|---|---|---|---|
| post_suspend | `…804fd050` | `0xffffffff804fd090` | `lvd_sync_all` |
| post_suspend | `…807501a0` | `0xffffffff807505a0` | `svmd_stop_handler` |
| post_suspend | `…808b8560` | `0xffffffff808b91d0` | `wt_application_suspend_callback` |
| post_suspend | `…809060b0` | `0xffffffff80906810` | `cpumode_app_post_suspend` |
| post_suspend | `…80ae4b80` | `0xffffffff80ae4bb0` | `vfs_stat_handler` |
| post_suspend | `…80bb1ef0` | `0xffffffff80bb31a0` | `sceCodecKmdAppSuspend` |
| pre_resume | `…807501a0` | `0xffffffff80750600` | `svmd_start_handler` |
| pre_resume | `…808b8560` | `0xffffffff808b9070` | `wt_application_resume_callback` |
| pre_resume | `…809060b0` | `0xffffffff809069d0` | `cpumode_app_pre_resume` |
| pre_resume | `…80bb1ef0` | `0xffffffff80bb3200` | `sceCodecKmdAppResume` |

What each does when invoked at an arbitrary time (**read** unless noted):

- `lvd_sync_all`: takes the lvd sx lock and, for each device of certain types, sleeps
  (`"lvd_sync"`, timeout 0x4c ticks per wait) until every queue is drained. No app
  argument used. Effect of a spurious call: waits; no state change.
- `svmd_stop_handler` / `svmd_start_handler`: only if `app+0xb8 & 4`; set / clear the
  global `0xffffffff837ca1bc` under a mutex and `wakeup`. A spurious call stops or
  restarts that service's worker regardless of the real app state.
- `wt_application_suspend_callback` / `…resume_callback`: only if `app+0xa8` is set and a
  per-app setting allows; under a spin lock, clear / set the "active" byte of the current
  watch slot if the app matches it, and on resume otherwise **repoint the global current
  slot** (`0xffffffff824367e0`, slot index 0..2 from the app type) and rewrite
  `0xffffffff83b50268`. The slot index is bounded by construction (0, 1 or 2).
- `cpumode_app_post_suspend` / `cpumode_app_pre_resume`: see P11-2. For an app whose type
  word (`app+0x60`) is below `0x1000000` they call `cpumode_change(4)` /
  `cpumode_change(app+0xc8)`, i.e. a spurious event changes the system CPU mode.
- `vfs_stat_handler`: see P11-1.
- `sceCodecKmdAppSuspend` / `…Resume`: lock the codec softc and call
  `0xffffffff80a160e0` / `0xffffffff80a161b0` with the app id (callees **not read**).

**P11-1. `vfs_stat_handler` (`0xffffffff80ae4bb0`): copy before size check.**
For an app with `+0x50 < 0x20000` the handler walks the mount list, builds a statistics
string in a 0x5000-byte buffer with bounded `snprintf` calls, and wraps it in a record
(**read**, decompile lines 414–425 and disassembly):

```c
    pvVar10 = malloc(0x5000);
    strlcpy(pvVar10,"VirtualFileSystemStatistics",0x41);
    lVar8 = FUN_ffffffff8064dd10(__ptr_00,0x5000);            /* strnlen(text, 0x5000) */
    *(int *)((long)pvVar10 + 0x48) = (int)(lVar8 + 1);
    ...
    memcpy((long)pvVar10 + 0x8e,__ptr_00,lVar8 + 1);
    ...
    uVar20 = (ulong)*(uint *)((long)pvVar10 + 0x48) + 0x93 & 0xfffffffffffffffc;
    if (uVar20 < 0x5001) { FUN_ffffffff80787890(4,pvVar10,uVar20,4); }
```
```
80ae5a16: mov edi, 0x5000 ; ... call 0xffffffff80e34bd0     ; malloc
80ae5a3f: mov esi, 0x5000 ; mov rdi, r15 ; call 0xffffffff8064dd10
80ae5a4c: lea r14, [rax + 1]
80ae5a6d: lea rdi, [rbx + 0x8e]
80ae5a74: mov rsi, r15 ; mov rdx, r14
80ae5a7a: call 0xffffffff80460ce0                           ; memcpy
80ae5a90: cmp rdx, 0x5000 ; ja -> skip send                 ; check is after the copy
```

- Untrusted input: indirectly, the number of mounted file systems (capped at 70 rows of
  0xe8 bytes and 20 rows of 0x80 bytes), their type and path strings, and their I/O
  counters, which are formatted as `"%lu,"` / `"\"%s\","` lists into 42 fields of up to
  0x180f bytes each. The event itself can be raised by any caller of 714.
- Missing check: `len + 1 <= 0x5000 - 0x8e` before the `memcpy`. The source can be up to
  0x4fff characters; the destination has room for 0x4f72 bytes.
- Bug class: heap buffer overflow (write of up to 0x8e bytes past a 0x5000-byte
  allocation); bounds check performed after use.
- **Inferred**, not established: that the formatted text can exceed 0x4f71 characters on
  a real system (it depends on the number of mounts and the digit counts of the counters).
- Fix: build the text directly at `record + 0x8e` with size `0x5000 - 0x8e`, or test the
  length before copying.
- Also **read** in this handler, no defect: both row tables grow with `realloc` before a
  row is appended; the per-field element copies (`strlcpy(dst + i*size, src, size)` into
  `size * count`) and the choice of string vs numeric buffer are consistent (indices
  0–9, 24, 25 are strings in both the allocation mask `0x30003ff` and the fill tests);
  append positions use `strnlen` and the remaining size.

**P11-2. `cpumode` handlers assert on event order** (`0xffffffff80906810`,
`0xffffffff809069d0`, **read**). For an app whose type word is `0x2000100`:

```c
  /* post_suspend */
    if (DAT_ffffffff8243bb30 == 0) { ... maybe_panic(0x3b,"pre_resume : cmc is already stopped"); }
    DAT_ffffffff8243bb30 = 0;
  /* pre_resume */
  if (DAT_ffffffff8243bb30 == 0) {
    if (DAT_ffffffff8243bb34 != 1) { DAT_ffffffff8243bb30 = 1; ... return; }
    ... pcVar4 = "pre_resume : cpu15 is already CMC mode";
  } else { ... pcVar4 = "pre_resume : cmc is already running"; }
  maybe_panic(uVar5,pcVar4);
```

- Untrusted input: the event number and app id given to 714; 714 does not check that the
  event fits the app's current state.
- Missing check: (a) the credential test of P9-4; (b) a state test in 714 or tolerant
  handlers (return instead of asserting).
- Bug class: reachable kernel assertion (two consecutive events of the same kind for the
  `0x2000100` app); missing authorization.
- Not established: which app has type `0x2000100`, and whether a per-process syscall
  filter blocks 714 before dispatch.
- Fix: gate 714 like its siblings (`…0010` / `…07`) and make it reject events that do not
  match the app's recorded state.

### 2.7 Item 7 — container byte at map-entry `+0x14c` (P9-3)

Writers of the entry byte (**read**, disp32 scan for byte stores at `+0x14c`):
- `0xffffffff804d021f` in the insert routine `0xffffffff804cf9c0`, value chosen at lines
  52–75 of `map_insert_4cf9c0.c`:
  - no object (or a type-2 object whose `+0x150` is 8 or 9): `proc+0x5c0` as is, or 10 when
    it is 0 and cow flag 0x200000 is set; for kernel-flagged maps 0 or 10 from a cow flag;
  - object of type 7 with table flag: the object's byte `+0x150`;
  - other objects: `0xffffffff8066e170(obj, pindex, 0)` = the object's byte `+0x150`, or
    for type 7 `0xffffffff8083d3f0`, which returns that byte or a dword from
    `[0xffffffff8392d9a0 + byte*0x8d0 + 0x8b8]` (table contents not traced);
- `0xffffffff805d4de9` in the dmem core: low byte of `proc+0x5c0`;
- `0xffffffff804dd7ec` in `0xffffffff804dd620`: copy from another entry.
  (`0xffffffff807dd600` / `0xffffffff807df580` fill a different structure with one byte
  value across `+0x13f..+0x150`; not map entries.)

Sources of those values (**read**):
- `proc+0x5c0`: direct stores are 0 (`…80744934`, `…80925f30`, `…8092eb9d`, `…80930114`) and
  the 0/1 written by `set_vm_container` (`…80ce4050`, `…80ce40af`, after
  `priv_check(0x2ad)`). The `0xffffffff` store at `0xffffffff8074c131` is in
  `0xffffffff8074bf50`, which initialises a different object (a table of 0x28-byte
  slots from `+0x460`), not a process.
- object `+0x150`: set at allocation in `0xffffffff8066a460` from an argument. Its three
  wrappers are called with constants 0, 9 and 10, with another entry's `+0x14c`, another
  object's `+0x150`, `proc+0x5c0`, or a register passed down from 14 further call sites
  (**not traced**); and at `0xffffffff80a1d6ca` from the low byte of `proc+0x5c0` after a
  credential test.

Conclusion: no writer was found that can store a value outside 0..10, and the value −1
that pass 9 worried about is not written to a process by any direct store. The invariant
is still not proven (14 untraced register-passed sites, the `+0x8b8` table, bulk copies),
so P9-3 stays "missing bounds check, hardening unless the invariant breaks".

**P11-6. More unchecked users of the same byte** (**read**, disassembly). Besides the
stack array in `0xffffffff80ce47a0`, the signed byte indexes global tables with no range
test in:

```
804de0ee: movsx rax, byte [rdi + 0x14c] ; imul rax, 0x8d0 ; cmp byte [rax + 0x8392d9a0 + 0x8c8], 1
804de117: movsx eax, byte [rdi + 0x14c] ; (5..7 -> -4, 10 -> 0)
804de159: shl rax, 6 ; ... mov rdx,[rax+rcx+8] ; sub rdx,rbx ; mov [rax+rcx+8],rdx   ; table 0xffffffff82f98ac0, WRITE
804d7428: movsx rcx, byte [r12 + 0x14c] ; imul rcx, 0x8d0 ; cmp byte [rcx+rdx+0x8c8], 0
```

(`0xffffffff804de0a0`, twice; `0xffffffff804d6ff0`; and the same pattern in
`0xffffffff804d0eb0`.) The second index of the accounting table is the byte `+0x14f`,
tested only for sign. Bug class: missing bounds check on a table index (accounting
read-modify-write under mutex `0xffffffff82f98ab8`). Fix: validate the container once,
where the byte is stored (`0xffffffff804d021f`, `0xffffffff805d4de9`), and assert the range
in the consumers.

## 3. Not reviewed / limits

- Item 1: who sets `proc+0x588 & 0x20`; the mapping-record structure walked by
  `0xffffffff8070a710` beyond its control flow; `0xffffffff80709990` / `…709aa0`.
- Item 2: `0xffffffff8066d510` (receives the `0 < limit` flag, always 0 here);
  `0xffffffff80593570` / `0xffffffff80597f50` beyond the lines that read the mode word.
- Item 3: `0xffffffff804d2b10` (stack-mapping insert), `0xffffffff80ce6500` (file-backed
  path) and the callers' error paths after a wiring failure; `0xffffffff805dac60` (third
  user of the frame walk) not identified; what `virtual_query` / `mmap_dmem` do with the
  "system caller" result beyond the tests quoted.
- Item 4: `0xffffffff80c10020` and `0xffffffff80c133e0` only skimmed; `0xffffffff8083bea0`
  past its argument checks; lifetime of the saved-app record and of the per-app process
  list; the handlers on the lists fired inside 711 (`…814b5cb0`, `…81587656`).
- Item 5: `find_symdef` after line 110 (version matching and the search itself);
  `0xffffffff80d56f10` cases other than the bit-setting logic; whether module
  authentication constrains `r_info` (inferred, not read).
- Item 6: `0xffffffff80a160e0` / `0xffffffff80a161b0` (codec), `cpumode_change`,
  `0xffffffff80906ab0`, the lvd queue layout; `vfs_stat_handler` lines 60–280 were read
  for buffer growth only, not for mount-list locking.
- Item 7: the 14 register-passed container arguments of `0xffffffff8066a8b0`, the table
  at `0xffffffff8392d9a0` (`+0x8b8`, `+0x8c8` fields) and its initialisation.
- Any per-process syscall filter before dispatch, as in earlier passes.
- Disassembly cross-checks were made for: items 1 and 2 (all quoted sites), the frame
  walk and its capped sibling, the two map-core thunks, P11-1, P11-3, P11-6 and the 714
  handler call. Items 3 (flag translation), 4 and the handler descriptions in 2.6 rest on
  decompiler output.
