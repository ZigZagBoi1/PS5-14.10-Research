# PS5 kernel 14.22 — Sony syscall review, ninth pass

Source: `V14.22/PS5_kernel_1422.elf`, link base `0xffffffff80210000`. LOCAL ONLY.
Static code review only. Nothing was run on a console. No trigger code and no
exploitability assessment is given, by instruction; each finding stops at the bug class.

Claim labels: **read** = I read the decompiled code (and the disassembly where stated);
**inferred** = deduced from context, not read.

Decompiled sources: `decomp_sony/` (existing), plus 14 helpers decompiled for this pass in
`decomp_syscalls_new/` (symbols file `decomp_syscalls_new/symbols_pass9.txt`).

Scope: handlers not covered by passes 1–8 or by `bugs/_general/KERNEL-REVIEW-six-handlers.md`.
About 75 further handlers were looked at; depth per handler is in section 3.

## 1. Summary, most serious first

| ID | Syscall | Defect | Class | Gate at entry | Status |
|---|---|---|---|---|---|
| P9-1 | 625 `opmc_set_hw` (and 626 `opmc_get_hw`) | No credential check; user values written to system-wide performance-counter MSRs, one path with no masking at all | Missing authorization; unvalidated value to `wrmsr` | **none** (confirmed in disassembly) | read |
| P9-2 | 669 `aio_submit_cmd` | Error path after the group ID is published re-looks the ID up, does not check for NULL, and tears down whatever it gets | Race / NULL dereference / teardown of an object not re-validated | none | read (NULL check absence confirmed in disassembly); concurrent removal inferred |
| P9-3 | 615 / 733 `get_resident_fmem_count(2)` | Per-map-entry container byte used as a signed index into a 0xb0-byte stack array with no range check | Out-of-bounds stack write if the byte is outside 0..10 | none for own process; credential test for another pid | read; whether an out-of-range byte can occur is inferred |
| P9-4 | 714 `notify_app_event` | No credential check; any caller holding a valid app ID can fire the `app_pre_resume` / `app_post_suspend` kernel event handlers | Missing authorization | **none** (call list checked in disassembly) | read |
| P9-5 | 604 `dl_get_metadata` | Pointer and length read under the dynlib lock, lock released, then `copyout` from the pointer | Use after unlock (possible use-after-free read) | system-class / `…06` / `…07` auth ID | read; buffer lifetime inferred |
| P9-6 | 642 `get_map_statistics` | Copies out `low32(vm_object pointer) XOR low32(address of a kernel global)`; also `copyout` while holding the target's map lock | Kernel address information exposure; lock held across user copy | caps bit 62 | read (XOR confirmed in disassembly) |
| P9-7 | 592 / 659 / 672 `dynlib_get_list*` | Fill loop guard is `index <= count` on a `count * 4` buffer | Off-by-one guard; depends on list-length invariant | none (672: debug-mode test) | read; hardening |
| P9-8 | 611 / 627 / 667 | `uiomove`/`copyout` to user memory while holding `allproc_lock` shared | Lock held across user copy | caps bit 62 | read; hardening |

Also closes an open item from the eighth pass (N1): `aio_submit_cmd` fills every request
slot before it publishes the group with `id_set` (section 2, P9-2, "what is correct").

## 2. Findings

### P9-1. `opmc_set_hw` (625) writes MSRs with no privilege check

- Function: `sys625_opmc_set_hw` `0xffffffff8080c3f0`; helper `0xffffffff8080d390`.
  Sibling `sys626_opmc_get_hw` `0xffffffff8080d430` reads the same MSRs.
- Untrusted input: command `arg0` (1..0x17), selector `arg1` (+0x08), counter index `arg2`
  (+0x10), 64-bit value `arg3` (+0x18).
- Entry (**read, disassembly**): the function saves registers, bounds the command to 0x17
  and jumps through the table at `0xffffffff8195a6e0`. The only calls in the first 0xd40
  bytes (cases 0xd–0x14) are thread lock/unlock (`…6d0770`, `…6d03f0`), CPU binding
  (`…808c3b10`, `…808c3bb0`), CPU model (`…808e6c20`) and three opmc helpers. There is no
  call to any `ucred_*`, auth-ID or `priv_check` routine. Compare `opmc_enable` (563),
  `opmc_set_ctl` (565), `opmc_set_ctr` (566): those require auth ID `0x4800000000010003`
  (`0xffffffff80475518`) plus `0xffffffff80811f80` before touching another process, and
  otherwise only touch the caller's own per-thread state.

```
8080c401: mov ecx, [rsi]         ; command
8080c403: dec ecx
8080c405: cmp ecx, 0x16
8080c408: ja  …8080caf7
8080c40e: lea rdx, [rip+…]       ; -> 0xffffffff8195a6e0
8080c415: mov ebx, [rsi+0x10]    ; counter index
8080c41d: movsxd rcx, [rdx+rcx*4]
8080c424: jmp rcx
```

- Case 0x10 (**read, decompile + disassembly**): the value is written unmasked.

```c
  case 0x10:
    uVar11 = param_2[2];
    if (uVar18 - 6 < 0xfffffff9 || uVar11 - 4 < 0xfffffffd) { return 0x16; }
    uVar9 = *(ulong *)(param_2 + 6);
    ...
      if (uVar18 == 0xffffffff) {
        wrmsr(0xc0010231,uVar8 << 0x20 | uVar10);   /* … 0xc001023b, six MSRs */
      else {
        wrmsr(uVar18 * 2 + -0x3ffefdcf,uVar9);      /* 0xc0010231 + 2*index */
```
```
8080ca49: lea ecx, [rbx + rbx - 0x3ffefdcf]
8080ca50: mov eax, r14d
8080ca53: shr rdx, 0x20
8080ca57: wrmsr
```

- Case 0xd writes `0xc0010230 + 2*index` (index < 6) with the user value after
  `(value & 0xf0fff0ff7f0000) == 0`. Case 0x11 writes `0xc0010240 + 2*index` /
  `0xc0010188 + 2*index` after `(value & 0xe7fffff0ffff0000) == 0`. Case 0x14 calls
  `0xffffffff8080d390`, which writes `0xc0010241 + 2*index` / `0xc0010189 + 2*index` (or all
  of them for index −1) with the raw 64-bit value (**read**). Cases 0xe/0xf set/clear the
  enable bit of all six `0xc001023x` control MSRs. Case 0x17 reprograms 16 further units
  through `0xffffffff80b8fc90` under a mutex (callee not read).
- `opmc_get_hw` 626 (**read**): no credential call in its body either (call list from
  disassembly: `copyout`, `…8080c3b0`, `…8080d740`, `…808e6c20`, `…80b8f780`); case 5 returns
  `rdmsr(0xc0010241 + 2*index)` / `rdmsr(0xc0010189 + 2*index)` to the caller.
- Missing checks: (a) a capability / auth-ID check at entry, as the per-process opmc calls
  have for foreign targets; these MSRs are per-package or per-core-complex state, not
  per-thread state of the caller; (b) masking of reserved bits on the counter-value writes
  (cases 0x10 and 0x14); `wrmsr` is used directly, not a fault-tolerant variant.
- Bug class: missing authorization on global hardware state; unvalidated value passed to
  a privileged instruction.
- Fix: gate both syscalls like the foreign-process branch of 563–566 (or `priv_check`);
  mask counter values to the implemented width; use the fault-safe MSR accessor.
- Not established (**inferred**): which MSR families these are on this SoC (the ranges match
  AMD L3 / northbridge performance counters); whether a per-process syscall filter blocks
  625/626 before dispatch.

### P9-2. `aio_submit_cmd` (669): unchecked re-lookup on the error path after publication

- Function: `sys669_aio_submit_cmd` `0xffffffff805bae10`.
- Untrusted input: the result-ID pointer (`arg4`, `uStack_78`), plus timing from a second
  thread of the same process.
- Sequence (**read**): the handler allocates the ID (`id_alloc`), builds the group, then
  publishes and unlocks it, and only afterwards copies the ID(s) to the caller:

```c
            func_0xffffffff805a29d0(CONCAT44(uStack_6c,uStack_70),0x160,plStack_b8,0);  /* id_set   */
            func_0xffffffff805a2aa0(CONCAT44(uStack_6c,uStack_70));                     /* id_unlock */
            ...
            iVar7 = func_0xffffffff805bc830(puVar18,uVar15,lVar20);   /* copyout wrapper (read) */
            ...
            if (iVar7 == 0) {
              iVar7 = func_0xffffffff805bc880(uVar22,uVar5,uVar21,plVar12,lVar20);  /* queue */
              if (iVar7 == 0) { ... goto LAB_ffffffff805bb097; }
              uVar15 = 0xe25;
            }
            else { uVar15 = 0xe1e; }
            printf(...);
            lVar20 = func_0xffffffff805a2e90(uVar4,uVar16,0x160,&uStack_70);        /* id_wlock by ID */
            func_0xffffffff805a2a20(uVar4,uVar16,uVar15);                            /* id_delete */
            func_0xffffffff805a2aa0(CONCAT44(uStack_6c,uStack_70));
            if (uStack_d4 == 0) {
              lVar10 = *(long *)(**(long **)(lVar20 + 0x30) + 0x20);
              func_0xffffffff80e1d4d0(lVar10 + 0x20);
```

  Disassembly (**read**) confirms there is no test of the lookup result before it is used:

```
805bb492: call 0xffffffff805a2e90      ; id_wlock
805bb4a1: mov  r14, rax
805bb4a4: call 0xffffffff805a2a20      ; id_delete
805bb4ad: call 0xffffffff805a2aa0      ; id_unlock
805bb4b2: cmp  dword [rbx+0xc], 0
805bb4bc: mov  rax, [r14+0x30]         ; r14 never tested
```

- Missing checks:
  1. The return of `id_wlock` is not tested. `aio_multi_delete` tests the same call
     (`if (plVar8 == NULL) …`, `sys662` line ~246), so NULL is a possible return.
  2. On a NULL return, `id_delete` and `id_unlock` are still called with the stale lock
     handle left in `uStack_70` from the earlier allocation.
  3. The object returned is not compared with the group this call built (`plStack_b8`).
     `aio_multi_delete` does this identity check after its own re-lock
     (`if (*plVar8 == lVar10)`, comparing the group serial). Here whatever group now owns
     the ID is destroyed: its request mutexes are destroyed and its requests, state array,
     pointer array, command array and the group itself are freed, with none of the state
     checks (`state+8` is 3 or 4, `state+0xc`, `state+0x50`) that `aio_multi_delete` applies.
- Bug class: publish-before-commit race; NULL dereference; teardown of an object that was
  not re-validated after a lock drop.
- What is **inferred**, not read: that another thread can remove or replace the ID in the
  window. The ID table is per process (`proc+0xc48`), so only threads of the same process
  are involved. `aio_multi_delete` refuses a request whose state word is still 1 (the
  value set at creation), so removal needs the state to change first (`aio_multi_cancel`
  writes that word, `sys666` line 232); I did not follow that through. The second way into
  this path, a failure of the queueing call `0xffffffff805bc880` after some requests have
  already been handed to workers, was decompiled but not read.
- Fix: copy the IDs out (or at least validate the user pointer) before `id_set`; on the
  error path keep the entry locked from allocation, or check for NULL and compare the
  group pointer/serial before tearing anything down.
- What is correct (**read**), closing N1's open point: all `count` request slots are filled
  (both the single-state and the per-request-state branch) before `id_set` makes the ID
  visible, and in the single-state branch the group's count field is 1 while the state's
  first word holds the request count. `get_aio_debug_request_info` (727) relies on exactly
  that pairing and stays in bounds in both layouts.

### P9-3. `get_resident_fmem_count` (615) / `…count2` (733): unchecked signed index into a stack array

- Functions: `sys615` `0xffffffff80ce46e0`, `sys733` `0xffffffff80ce4ae0`, shared helper
  `0xffffffff80ce47a0` (decompiled as `decomp_syscalls_new/fmem_count_helper_ce47a0.c`).
- Input: target pid (`arg0`; 0 or own pid needs no credential, another pid needs the
  credential test at the top of the helper). The index itself is kernel data: byte `+0x14c`
  of each map entry of the target.
- Code (**read**): the callers pass a 0xb0-byte stack buffer (11 pairs of 8-byte counters);
  the helper zeroes it and then indexes it with a sign-extended byte:

```c
    bzero(param_3,0xb0);
    ...
            lVar12 = (long)*(char *)(local_40 + 0x14c) * 0x10;
            plVar13 = (long *)((long)param_3 + lVar12 + 8);
            *plVar13 = *plVar13 + ((ulong)(*(long *)(local_40 + 0x28) - lVar3) >> 0xe);
            ...
              plVar13 = (long *)(lVar12 + (long)param_3);
              do { ...  *plVar13 = *plVar13 + 1; ... } while (lVar10 != 0);
```

- Missing check: `(unsigned)index < 11` before the two additions. A sibling does bound the
  same quantity: `get_page_table_stats` (671) rejects a container number unless
  `uVar7 < 0xb`.
- Where the byte comes from (**read, disassembly**): the map-insert routine
  `0xffffffff804cf9c0` stores it at `0xffffffff804d021f` from a value chosen at
  `0xffffffff804cfa40`–`…fa87`: either a byte of the backing object (`obj+0x150`), or 0 / 0xa
  from a flag, or the process field `proc+0x5c0` copied as is
  (`mov edx,[r11+0x5c0]; … cmovne eax,edx`). The dmem path does the same at
  `0xffffffff805d4de2` (`movzx eax, byte [proc+0x5c0]`). `set_vm_container` (559) treats
  −1 as a legal current value of `proc+0x5c0` (it returns −1 for it), and only lets a
  caller set 0 or 1.
- **Inferred**, not established: that a live process ever has `proc+0x5c0 == -1` (or an
  object with `+0x150` above 10) while owning map entries that pass the helper's object-type
  filter. If the invariant "0..10" always holds, this is hardening only.
- Bug class: missing bounds check on an array index (signed), stack buffer.
- Fix: skip or clamp entries whose container byte is not in 0..10.
- Also **read**: `sys733` accepts `arg1` of 0 or 10 only and copies out pair `[arg1]`, which
  is inside the buffer; the buffer is fully zeroed first, so no uninitialised stack bytes
  are returned.

### P9-4. `notify_app_event` (714) has no credential check

- Function: `sys714_notify_app_event` `0xffffffff80c0d830`.
- Input: app ID (`arg0`), event number (`arg1`, 1 or 2).
- Code (**read**): the handler looks the ID up in the global table as type 0x8010, takes the
  two app locks, and runs every handler registered on the event list `app_post_suspend`
  (event 1) or `app_pre_resume` (event 2):

```c
  if ((*param_2 == 0) ||
     (lVar3 = func_0xffffffff805a2ad0(_DAT_ffffffff827a4530,*param_2,0x8010,&uStack_40), lVar3 == 0))
     goto LAB_ffffffff80c0da99;
  ...
  if (param_2[2] == 2) {
    lVar4 = func_0xffffffff8094c060(&UNK_ffffffff81548f62);      /* "app_pre_resume" */
    ...
            (*pcVar1)(plVar5[3]);
```

  Call targets of the whole function from the disassembly (**read**): ID lookup/unlock,
  mutex lock/unlock, the event-list find/prune pair, three sx routines, the indirect-call
  guard and the stack-protector failure routine. No credential routine.
- Contrast (**read**): every sibling that works on the same 0x8010 objects is gated:
  `acinfo_add/delete` (718/719), `saved_app_delete` (712), `app_save` (710),
  `end_app_mount` (707) need auth ID `0x4800000000000010` or `…07`; `fgcinfo_delete` (730)
  needs `…0010`; the coredump getters (720/731) need `…06`/`…07`.
- Missing check: the same auth-ID test as its siblings.
- Bug class: missing authorization (a process can deliver suspend/resume lifecycle
  notifications to kernel subsystems for an app it does not manage).
- Not read: what the registered handlers do; whether a syscall filter blocks 714 earlier.
- Fix: add the `…0010` / `…07` check at entry.

### P9-5. `dl_get_metadata` (604): buffer used after the lock that protects it is dropped

- Function: `sys604_dl_get_metadata` `0xffffffff807002a0`. Gate (**read**): caller's auth ID
  must be system class (`0xffffffff80475518`), `…06` or `…07`.
- Input: target pid (`arg0`), module handle (`arg1`), output buffer, capacity, and a
  concurrent unload in the target.
- Code (**read**):

```c
        uVar11 = *(undefined8 *)(lVar4 + 0x98);          /* kernel buffer pointer */
        uVar12 = 0xffffffff;
        if (*(ulong *)(lVar4 + 0xa0) < 0xffffffff) { uVar12 = *(ulong *)(lVar4 + 0xa0); }
        uStack_3c = (uint)uVar12;
        func_0xffffffff80e798b0(plVar6 + 0xe,0,0);       /* dynlib lock released */
        ...
      iStack_40 = copyout(uVar11,uVar5,uVar12);          /* pointer used after release */
```

- Missing protection: the module list lock is dropped before the copy. The process itself
  is held (`0xffffffff806ff630` / `0xffffffff806ff930`), the module record is not.
  `dynlib_get_info_ex` (608) and `…_for_libdbg` (656) copy into a private buffer under the
  lock and copy out from that.
- **Inferred**: that the buffer at `module+0x148 -> +0x98` is freed when the module is
  unloaded. If it lives as long as the process's dynlib state, this is not a defect.
- Bug class: use after unlock (stale pointer read).
- Fix: copy to a temporary buffer under the lock, or keep the lock across the `copyout`
  (it is a sleepable sx lock).

### P9-6. `get_map_statistics` (642): obfuscated kernel pointer returned; copy under map lock

- Function: `sys642_get_map_statistics` `0xffffffff80ce55b0`. Gate (**read**): caps bit 62.
- Code (**read**): each 0x68-byte record carries an object identifier computed as

```c
                lStack_70 = (long)(int)((uint)lVar4 ^ 0x83e37278);
```
```
80ce580c: lea rcx, [rip + 0x3151a65]   ; -> 0xffffffff83e37278 (address of a kernel global)
80ce581a: mov eax, ebx                 ; vm_object pointer
80ce581c: xor eax, ecx
80ce581e: cdqe
80ce5820: mov [rbp-0x68], rax
```

  i.e. the low 32 bits of a heap pointer XORed with the low 32 bits of a kernel image
  address, sign-extended. It is not keyed with a secret.
- Second point (**read**): `copyout(auStack_a0, user + n*0x68, 0x68)` runs inside the loop
  while the target's map lock (`0xffffffff804ce800`) is held; the target may be the caller.
- The record buffer is zeroed once before the loop; later records reuse it, so stale fields
  come only from the previous record of the same call (no stack disclosure) (**read**).
- Bug class: kernel address information exposure to a privileged caller; lock held across
  a user copy.
- Fix: return an opaque per-boot keyed identifier; collect into a kernel buffer and copy
  out after unlocking.

### P9-7. `dynlib_get_list` family (592/659/672): loop guard allows index == count

- Function read: `sys672_dynlib_get_list_for_libdbg` `0xffffffff80555270` (the same inlined
  body as 592/659).

```c
      lVar3 = uVar9 * 4;                                   /* uVar9 = module count */
      lVar11 = func_0xffffffff80d530c0(lVar3,9);
      ...
      while ((uVar7 = uStack_40, puVar12 != (undefined8 *)0x0 &&
             (uStack_40 <= *(uint *)(puVar2 + 5)))) {
        if (uVar4 <= uStack_40) { ... uVar10 = 0xc; }
        *(undefined4 *)(lVar11 + uStack_40 * 4) = *(undefined4 *)(puVar12 + 5);
```

- The guard is `index <= count`; the buffer holds `count` entries. It is safe only because
  the list has exactly `count` nodes under the lock (**inferred** invariant; the code
  reports a mismatch afterwards with `uVar7 != uVar9`). Hardening: use `<`.

### P9-8. Statistics getters copy to user memory under `allproc_lock`

- `get_paging_stats_of_all_threads` (611, `0xffffffff80c499a0`), `get_cpu_usage_all`
  (627, `0xffffffff806ab9d0`), `get_bio_usage_all` (667, `0xffffffff806ac330`), all gated by
  caps bit 62 (**read**). Each calls the uio copy routine `0xffffffff809916b0` per process
  while still holding `allproc_lock` shared. Hardening: a slow or faulting user buffer
  stalls everything that needs the lock exclusively. Their per-process buffers are
  `M_ZERO` (flags 0x102) and re-allocated if the thread count grew (**read**), so no heap
  disclosure or overrun.

## 3. Handlers read with no defect found

"Gate" is what the handler body itself checks.

| # | Name | Gate | What was checked (all **read** unless noted) |
|---|---|---|---|
| 547 | `query_memory_protection` | none | Fixed 0x18 copy-out of fully assigned fields. |
| 559 | `set_vm_container` | `priv_check(0x2ad)` to change | New value limited to 0/1 before indexing the 0x88-byte table. |
| 563–567 | `opmc_enable/disable/set_ctl/set_ctr/get_ctr` | auth ID `…010003` + `…811f80` for another pid; none for own threads | Counter index 0..5 (−1 = all) checked before indexing `pcb+0x160/0x190`; control value masked (`& 0xfffffff0007b0000 == 0`). 564 read by gate only. |
| 569, 609, 610, 650 | `budget_delete`, `budget_getid`, `budget_get_ptype(_of_budget)` | caps bit 62 (610: none for self) | ID-table lookups with unlock on all paths. |
| 572 | `virtual_query` | none | Record zeroed (0x48) before fill; copy length `min(user, 0x48)` / `min(user, 0x18)`; user pointer walk uses fetch routines. |
| 588 | `mname` | none | Range inside map bounds; name copied with 0x20 limit into a 0x20+ buffer. |
| 600, 602 | `sandbox_path`, `randomized_path` | bit 62; `priv_check(0x2af)` to set | 0x400 / 0x100 limits match buffers; stored length reused for the read-back. |
| 603 | `rdup` | `priv_check(0x2ab)` | fd index checked (non-negative, `< nfiles`) under the fd-table lock; file reference balanced. |
| 605, 612, 613, 620, 623, 646, 647, 671, 705, 713, 715, 723 | small getters/setters | 613/623/646/647/713: bit 62; 705: `…812030`; 723: `…07`; rest none | Fixed-size copies from zeroed or fully written locals; 671 bounds the container number (`< 0xb`). |
| 608, 656 | `dynlib_get_info_ex`, `…_for_libdbg` | none; 656 debug-mode test | Size field must equal 0x1a8 / 0x160; buffer zeroed; segment loop capped at 4. |
| 591 | `dynlib_dlsym` | none | Symbol name: 0xa00 limit into a 0xa00 buffer. |
| 611, 618, 627, 667 | paging / cpu / bio stats | bit 62 | See P9-8. 618: name copy limit 0xff fits the 0x128 record. |
| 628 | `mmap_dmem` | three credential tests | Alignment, wrap (`CARRY8`) and range checks present; core `0xffffffff805d4340` not read. |
| 632–634 | `thr_suspend/resume/get_ucontext` | none (own process threads) | Thread re-looked-up after each sleep; 0x500 buffer zeroed, 0x4c0 copied out. |
| 636, 638 | `set_timezone_info`, `utc_to_localtime` | 636: bit 62; 638: none | Count 1..0x200 matches the 0x2000-byte table; binary search and both DST scans stay within `[0, count-1]` (worked through). 639 not read. |
| 637 | `set_phys_fmem_limit` | bit 62 for another pid | Process held around the update. |
| 641 | `get_cpu_usage_proc` | bit 62 | 0x38 record zeroed first. |
| 653, 655 | `blockpool_open`, `blockpool_unmap` | none | Flags masked; unmap range checked against the entry under the map lock. |
| 670 | `aio_init` | none | Size must be 0x3c; each of three parameter sets bounded (≤ 0x80, mode 0/1, limits `< 0x1000000`). |
| 700, 702, 703 | `apr_submit/stat/wait` | SDK-version test | 702: table index from the ID's top byte `< 0x51`, then offset range check; table size itself **inferred**. Callees not read. |
| 707, 710, 712 | `end_app_mount`, `app_save`, `saved_app_delete` | auth ID `…0010` / `…07` | No user-controlled size or index. Object lifetime across their lock drops not analysed. |
| 718–720, 730, 731 | `acinfo_*`, `fgcinfo_delete/get_all` | see P9-4 | Slot index `< 0x40` (acinfo, 64 slots of 200 bytes) / `< 2` (fgcinfo); 0xd0 record zeroed before copy-out. |
| 721 | `ampr_ctrl_debug` | debug-mode test (cmd 1–2), bit 62 (3–5) | Exact sizes (8 / 0x18) required before each copy-in. Callees not read. |
| 726, 727 | `get_aio_debug_submit/request_info` | `pget`-style lookup with flags 0x15 (visibility/debug test on the target, **inferred** to pass for self) | Count 1..table max; zeroed allocation; writes guarded by the count; 727's two array layouts checked against `aio_submit_cmd`. |
| 728 | `virtual_query_by_pid` | `…d2f990` + bit 62 | 0x18 record zeroed by `0xffffffff80ce2e90` before fill. |
| 732 | `cffmgr_call` | `priv_check(0x2b3)` | Size ≥ 0x48 required, fixed 0x48 copy-in. Callees not read. |

## 4. Not reviewed

- Not opened at all: 535, 536, 541, 543–546, 549–556 (`osem_*`, only their copy sites were
  listed: name limit 0x20), 560–562, 564, 585, 586, 589, 590, 594–597, 599, 606, 614, 617,
  619, 621 (`suspend_system`, 557 lines), 624, 630, 631, 635, 639, 640, 643, 648, 651, 652,
  658, 661, 665, 668, 675–687, 689–694, 708, 711 (`app_restore`, 719 lines), 716, 717, 725
  (`mmap2`), 734.
- Callees not read: `0xffffffff805bc880` (AIO queueing, second way into P9-2),
  `0xffffffff80b8fc90` and `0xffffffff8080d130/d260` (opmc), `0xffffffff805d4340` (dmem
  mapping core), the `apr_*` back ends, `cffmgr` helpers `0xffffffff809a7f00/80b0/80f0/81d0`,
  the event handlers fired by 714, `0xffffffff80c0c930` / `0xffffffff80c10020` (app teardown
  and save).
- `opmc_set_hw` cases 0x12, 0x13, 0x17 beyond the calls they make; `opmc_get_hw` cases 4, 6.
- Any per-process syscall filter before dispatch. Every "gate: none" above means "none in
  the handler", exactly as in earlier passes.
- Races other than P9-2 and P9-5. P9-2's concurrent-removal step and P9-3's out-of-range
  container byte are stated as inferred and were not followed to a conclusion.
- No disassembly cross-check for P9-3's helper, P9-5 and P9-7 (decompiler output only).
