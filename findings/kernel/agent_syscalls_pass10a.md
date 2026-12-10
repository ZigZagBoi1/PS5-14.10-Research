# PS5 kernel 14.22 — Sony syscall review, tenth pass (part a)

Source: `V14.22/PS5_kernel_1422.elf`, link base `0xffffffff80210000`. LOCAL ONLY.
Static code review only. Nothing was run on a console. No trigger code and no
exploitability assessment is given, by instruction; each finding stops at the bug class.

Claim labels: **read** = I read the decompiled code (and the disassembly where stated);
**inferred** = deduced from context, not read.

Decompiled sources: `decomp_sony/` (existing handlers), `decomp_idtable/` (ID table), plus
39 callees decompiled for this pass in `decomp_syscalls_p10a/` (symbols file
`decomp_syscalls_p10a/symbols_p10a.txt`).

Scope: 535, 536, 541, 543–546, 549–556, 560–562, 564, 585, 586, 589, 590, 594–597, 599,
606, 614, 617, 619, 621, 624, 630, 631, 635, 639, 640, 643, 648, 651, 652. All 43 handlers
were read. "Gate" always means "what the handler body itself checks"; any per-process
syscall filter before dispatch was not looked at.

## 1. Summary, most serious first

| ID | Syscall | Defect | Class | Gate at entry | Status |
|---|---|---|---|---|---|
| P10a-1 | 597 `dynlib_prepare_dlclose` | `proc->p_dynlib` (`proc+0x3e8`) is dereferenced and written without the NULL test every sibling has, and without the dynlib lock | NULL pointer dereference (write); missing locking | mode test `0xffffffff80cf4b80() == 1`; no credential | read (disassembly); existence of a caller with NULL `p_dynlib` inferred |
| P10a-2 | 595 `dynlib_unload_prx` / 594 error path, via `0xffffffff80d51700` | When dynlib flag 0x40 is set (only 597 sets it), the symbol index taken from a relocation entry indexes the symbol table with no bounds check | Out-of-bounds read (index not validated) | none in 595; flag needs 597's gate | read (disassembly); whether an out-of-range index can be present is inferred |
| P10a-3 | 550 `osem_delete` (same code in 539 `evf_delete`) | Entry is unlocked, then looked up again by ID and deleted with no check that it is still the same object or still a "created" (not "opened") handle | Lock drop + re-lookup without re-validation (ABA on a 3-bit generation) | none | read (disassembly); recurrence of the ID value inferred |
| P10a-4 | 643 `set_chicken_switches` | Any caller can OR arbitrary bits into `proc+0xa34`; two VM/dmem mapping routines use those bits as the alternative to a credential test | Missing authorization on a behaviour-selecting flag | **none** (confirmed in disassembly) | read; meaning of the selected modes not established |
| P10a-5 | 536 `dl_get_info` helper `0xffffffff806ffaa0` | Segment count clamped with a signed `min(count, 8)`, then used as an unsigned loop bound for an 8-entry stack array | Signed/unsigned mismatch on a loop bound (stack array) | system-class / `…06` / `…07` auth ID | read (disassembly); hardening unless the count can be negative |
| P10a-6 | 614 / 651 `prepare_to_suspend/resume_process` | No `p_candebug`-style test on the target (561/562 have it); 651 also lacks the `pid > 0` test and the state test | Inconsistent authorization among siblings | caps bit 62 | read (call lists from disassembly); hardening |

## 2. Findings

### P10a-1. `dynlib_prepare_dlclose` (597): `p_dynlib` used without a NULL check or lock

- Function: `sys597_dynlib_prepare_dlclose` `0xffffffff80555420`.
- Untrusted input: none beyond the fact of the call; the relevant state is whether the
  calling process has a dynlib object.
- Code (**read**, decompile and disassembly):

```c
  lVar2 = *(long *)(param_1 + 8);
  iVar4 = func_0xffffffff80cf4b80();
  uVar5 = 0x2d;
  if (iVar4 == 1) {
    iVar4 = func_0xffffffff80c083d0(*(undefined8 *)(*in_GS_OFFSET + 8),&uStack_24);
    uVar5 = 0;
    if ((iVar4 == 0) && (uStack_24 < 0x1000000)) {
      *(undefined4 *)(*(long *)(lVar2 + 1000) + 0x154) = 1;
      puVar1 = (uint *)(*(long *)(lVar2 + 1000) + 0x140);
      *puVar1 = *puVar1 | 0x40;
```
```
80555475: mov rcx, [r14 + 0x3e8]
8055547c: mov dword [rcx + 0x154], 1      ; rcx never tested
80555486: mov rcx, [r14 + 0x3e8]
8055548d: or  dword [rcx + 0x140], 0x40
```

- Missing checks:
  1. `proc+0x3e8` is not tested for NULL. Every sibling tests it first (**read**): 594
     (`0xffffffff805530d0`), 595, 596 and 599 all start with
     `if ((lVar == 0) || (*(long *)(*(long *)(lVar + 0x10) + 0x148) == 0))` and return an
     error ("this is not dynamic linked program"); `dl_get_list`/`dl_get_info` helpers
     test it as well.
  2. The dynlib sx lock (`p_dynlib+0x70`) is not taken. The other dynlib calls modify and
     read this object only under that lock; `0xffffffff80d51700` reads the same flag bit
     (`test byte [rdi+0x140], 0x40`) in the middle of its relocation walk.
- Gate (**read**): `0xffffffff80cf4b80() == 1` (a console-mode test, decompiled in pass 9 as
  `mode_cf4b80`), then `0xffffffff80c083d0` must succeed (`proc+0x578` non-NULL) and return a
  value below `0x1000000`. No credential, capability or auth-ID test.
- Bug class: NULL pointer dereference (kernel write at offset 0x154 of a NULL base);
  unlocked read-modify-write of a shared flag word.
- **Inferred**: that a process can reach this with `p_dynlib == NULL` while `proc+0x578` is
  set. The siblings' explicit checks show the kernel expects NULL to be possible.
- Fix: add the sibling NULL test and take the dynlib lock around the two writes.

### P10a-2. Module unload with flag 0x40: relocation symbol index not bounds-checked

- Function: `0xffffffff80d51700` (unload; decompiled as
  `decomp_syscalls_p10a/unload_d51700.c`), called from `dynlib_unload_prx` (595,
  `0xffffffff80553930`) and from the error path of `dynlib_load_prx` (594).
- Input: the symbol index stored in a relocation entry of a loaded module (`rela+0xc`, the
  high half of `r_info`), i.e. module file content; and the process-wide flag 0x40 at
  `p_dynlib+0x140`, which only syscall 597 sets (P10a-1).
- Code (**read**): with the flag clear the index goes through the symbol lookup routine
  `0xffffffff80d58f00`. With the flag set it is used directly:

```c
      uVar12 = (ulong)*(uint *)((long)plVar25 + 0xc);
      if ((*(byte *)(param_1 + 0x28) & 0x40) != 0) {
        lVar8 = *(long *)(lVar15 + 0x28);                       /* symbol table */
        uVar16 = (ulong)*(uint *)(lVar8 + uVar12 * 0x18);       /* st_name, no bound */
        ...
        bVar2 = *(byte *)(lVar8 + uVar12 * 0x18 + 4);           /* st_info */
```
```
80d51934: mov esi, [r14 + 0xc]
80d51938: test byte [rdi + 0x140], 0x40
80d5193f: jne 80d5196b
80d5196b: mov rdx, [rax + 0x28]
80d5196f: lea rcx, [rsi + rsi*2]
80d51973: mov r8d, [rdx + rcx*8]          ; no compare against [rax+0x30]
80d51977: cmp [rax + 0x40], r8            ; only the string offset is checked
```

  The PLT loop has the same shape at `0xffffffff80d51d8d`–`…d95` (**read**, disassembly).
- Missing check: `index * 0x18 < symtab_size` (`[obj+0x148]+0x30`). The same function does
  apply exactly that check on its diagnostic path
  (`(plVar25[1] >> 0x20) * 0x18 < *(ulong *)(lVar14 + 0x30)`), and the string offset read
  from the entry is checked against the string-table size.
- Bug class: out-of-bounds read of the module's symbol table (index from file data not
  validated on this path).
- **Inferred**, not established: both loops only visit relocations whose bit is set in the
  "applied" bitmap (`obj+0x140`), so each index was presumably validated when the
  relocation was first applied through `0xffffffff80d58f00`. I did not read that routine.
  If it always validates, this is hardening only.
- Fix: bound the index in the flag-0x40 branches of both loops.

### P10a-3. `osem_delete` (550) / `evf_delete` (539): re-lookup after unlock is not re-validated

- Functions: `sys550_osem_delete` `0xffffffff80e42290`; `sys539_evf_delete`
  `0xffffffff80ddb150` has the same body with type 0x110.
- Untrusted input: the handle (`arg0`) and timing of other threads of the same process
  (the ID table is per process, `proc+0xc48`).
- Code (**read**):

```c
  lVar6 = func_0xffffffff805a2ad0(uVar2,*param_2,0x120,&lStack_40);      /* id_rlock (shared) */
  ...
    iVar5 = func_0xffffffff805a2a10(lStack_40);                          /* "opened" flag */
    if (iVar5 == 0) {
      func_0xffffffff80e41df0(lVar6);                                    /* mark deleted, drain waiters */
      func_0xffffffff805a2aa0(lStack_40);                                /* id_unlock */
      lVar6 = func_0xffffffff805a2e90(uVar2,*param_2,0x120,&lStack_40);  /* id_wlock by ID */
      uVar7 = 0;
      if (lVar6 != 0) {
        uVar3 = *(undefined8 *)(lStack_40 + 8);
        func_0xffffffff805a2a20(uVar2,*param_2);                         /* id_delete */
        func_0xffffffff805a2aa0(lStack_40);
        if ((*(byte *)(lVar6 + 0x45) & 1) != 0) {
          iVar5 = func_0xffffffff80ba44b0(uVar3,lVar6,0x120);            /* remove global name */
          if (iVar5 != 0) { ... func_0xffffffff80ec8050(0x2b,...); }     /* assertion */
          ... *piVar1 = *piVar1 + -1; ... if (iVar5 != 0) goto out;
        }
        free(uVar3,...); free(lVar6,...);
```

  Disassembly (**read**): between the second lookup and `id_delete` there is only the NULL
  test; no second call to `0xffffffff805a2a10` and no comparison with the first object.

```
80e42306: call 0xffffffff80e41df0
80e4230f: call 0xffffffff805a2aa0      ; id_unlock
80e42323: call 0xffffffff805a2e90      ; id_wlock, same ID value
80e42328: mov  rbx, rax
80e4232d: test rbx, rbx
80e42330: je   80e4239c
80e4233c: mov  r14, [rdx + 8]
80e42340: call 0xffffffff805a2a20      ; id_delete
```

- Why identity is not guaranteed (**read**, `decomp_idtable/`): an ID is the slot index plus
  the low 3 bits of a per-slot generation (`id_alloc`: `(gen << 0xd | slot) & 0xffff`;
  `id_delete` increments the generation and pushes the slot on the head of the free list;
  `id_alloc` takes the head). The second lookup therefore accepts any live entry of the
  same type whose slot and generation-mod-8 match.
- Missing checks after the re-lock: (a) the object is the one the first lookup returned;
  (b) the entry is still a "created" handle (`+0x22` bit 0 clear). `osem_close` (552) does
  test the flag under the exclusive lock, so the two calls disagree on what may be
  deleted through which path.
- Consequences visible in the code (**read**), stated as bug class only:
  - an entry that did not go through `0xffffffff80e41df0` (flag 0x1000 not set, waiters not
    drained by this call) is deleted;
  - if the entry is an *opened* handle of a named semaphore, the creator-only branch
    runs on it: the global name is removed (`0xffffffff80ba44b0`) although the creator still
    exists. The creator's own later `osem_delete` then gets "not found" from
    `0xffffffff80ba44b0` and reaches the assertion at `0xffffffff80e423bc`.
- **Inferred**, not followed: that the same ID value can come round again in the unlocked
  window (it needs the slot to be freed and reallocated a multiple of eight times). I did
  not find a use-after-free in this path: the exclusive entry lock waits for local
  waiters, and remote openers hold their own reference count (`+0x54`).
- Bug class: lock dropped and object re-fetched by a short, reusable identifier without
  re-validation.
- Fix: upgrade or keep the entry lock instead of unlock + re-lookup, or after `id_wlock`
  compare the object pointer with the first one and re-test the "opened" flag.
- Note: the second-pass review listed `evf_delete` as "no defect"; that pass reasoned about
  a waiter inside one lookup, not about this unlock/re-lookup pair.

### P10a-4. `set_chicken_switches` (643): ungated setter for bits that stand in for a credential test

- Function: `sys643_set_chicken_switches` `0xffffffff80c4a5a0`.
- Input: 32-bit mask `arg0`.
- Code (**read**, whole function in disassembly):

```
80c4a5aa: mov esi, [rsi]
80c4a5b8: call 0xffffffff80465040        ; printf, the only call
80c4a5bd: mov eax, [rbx]
80c4a5bf: mov rcx, [r14 + 8]
80c4a5c3: or  dword [rcx + 0xa34], eax
```

- Consumers of `proc+0xa34` (**read**, found by scanning the text segment for the
  displacement): `0xffffffff805d42e0` (called from the map routine `0xffffffff804d4170`,
  result drives a five-way jump table) and the dmem mapping core `0xffffffff805d4340`
  (at `0xffffffff805d48e4`). In the first:

```
805d42ff: call 0xffffffff80811c30        ; credential test (cred+0x6f bit 0x20 and cred+0x82 bit 0x80)
805d4304: test eax, eax
805d4306: jne  -> return 1
805d430c: mov eax, [rax + 0xa34]
805d4312: test al, 1 ; jne -> return 1
805d431b: test al, 2 ; jne -> return 2
...                                       ; bit 2 -> 3, else 0
```

  So a caller without that credential gets mode 0 by default and can select mode 1 (the
  credential holder's mode), 2 or 3 for itself with syscall 643. The only other writer is
  a clear to 0 at `0xffffffff80edf6a1`.
- Missing check: any credential / capability test in 643, or restricting it to the
  development configuration.
- Bug class: missing authorization on a per-process flag that changes kernel mapping
  behaviour.
- Not established: what modes 0–3 do (neither consumer was read past the selection), and
  mode 1 additionally tests `proc+0x588 & 0x20` at both sites.
- Fix: gate 643 (e.g. the same `0xffffffff80811c30` test), or mask the accepted bits.

### P10a-5. `dl_get_info` (536): signed clamp of the segment count

- Function: helper `0xffffffff806ffaa0` (`decomp_syscalls_p10a/dl_info_6ffaa0.c`), reached
  from `sys536_dl_get_info` `0xffffffff806ff9a0`.
- Input: target pid and module handle; the count itself is kernel data (`module+0x48`).
- Code (**read**):

```c
  iVar4 = *(int *)(plVar14 + 9);
  iVar10 = 8;
  if (iVar4 < 8) { iVar10 = iVar4; }
  local_8f8 = (ulong)iVar10;
  if (iVar4 != 0) {
    ... do { local_9b8[uVar11 * 3] = ...; ... } while (uVar11 < local_8f8);
```
```
806ffe8c: mov eax, [r12 + 0x48]
806ffe91: cmp eax, 8
806ffe94: cmovl ecx, eax                  ; signed
806ffe97: movsxd rcx, ecx
806ffe9a: mov [rbp - 0x8f0], rcx
806ffecd: cmp [rbp - 0x8f0], rdx
806ffed4: jbe ...                         ; unsigned
```

- Missing check: a negative count passes the signed clamp and becomes a very large
  unsigned bound for writes into the 8-entry (0xc0-byte) array inside the 0xa58-byte stack
  record. **Inferred**: the loader never stores a negative count; if so, hardening only.
- Bug class: signed/unsigned mismatch on a loop bound.
- Fix: clamp as unsigned (`count > 8 ? 8 : count` on `uint`).
- Also **read** in this helper: the 0xa58-byte record is zeroed before filling and copied
  out whole; the needed-module loop is bounded at 0x80 entries; both name copies use the
  buffer sizes (0x80, 0x400) and are terminated; the 0x20-byte user read for the SDK
  version is checked for a magic value before use and its fields are discarded on failure.

### P10a-6. `prepare_to_suspend_process` (614) / `prepare_to_resume_process` (651): weaker checks than 561/562

- Functions: `0xffffffff804c4770` (614), `0xffffffff804c5b30` (651); siblings
  `suspend_process` 561 `0xffffffff804c4cd0`, `resume_process` 562 `0xffffffff804c5e90`.
- **Read** (call lists from disassembly): 561 and 562 call `0xffffffff804b2a70` (the
  `p_candebug`-style test: prison, uid/gid, privilege 0x3b/0x3c/0xe6/0xe7) on the target
  after the caps-bit-62 test; 614 and 651 do not call it. 651 also passes the pid straight
  to `pfind` (561/562/614 reject `pid < 1`), does not test the suspend state byte
  `proc+0x3e0`, and each call increments the app counter at `app+0x148`
  (`0xffffffff80c082f0`) which only a later successful 561 decrements.
- Both still run the registered kernel event handlers for the target (614:
  two lists plus the "phase3" loop `0xffffffff804c4a70`; 651: two lists).
- Bug class: inconsistent authorization among sibling calls; unbalanced counter.
  Hardening: all four are restricted to caps bit 62.
- Fix: apply the same target test and pid/state validation in 614 and 651.

## 3. Handlers read with no defect found

All **read** unless noted. "Gate" is what the handler body itself checks.

| # | Name | Gate | What was checked |
|---|---|---|---|
| 535 | `dl_get_list` | system-class (`…475518`) / `…06` / `…07` auth ID; target test in `…6ff630` | 0x1800-byte buffer = 0x300 handles; fill loop asserts at 0x300; only `count*8` bytes copied out, so the unzeroed tail is not exposed; target held (`p_lock`) and dynlib lock taken. |
| 536 | `dl_get_info` | same as 535 | See P10a-5; otherwise clean. |
| 541 | `evf_close` | none | Exclusive lookup; "opened" flag tested under the lock; reference count changed under the global name lock; destroy + free only at zero. |
| 543 | `evf_trywait` | none | Mode bits validated; result word initialised to 0; fixed 8-byte copy-out; `…dda870` works under the object mutex. |
| 544, 545 | `evf_set`, `evf_clear` | none | Object mutex held; waiter list unlinking is checked (`Bad link` assertions). |
| 546 | `evf_cancel` | none | 4-byte result always assigned before copy-out. |
| 549 | `osem_create` | none | Attribute mask, `0 <= init <= max`, `max > 0`; name copied with limit 0x20 into a 0x20 allocation; object `M_ZERO`; both allocations freed on each error path; duplicate global name handled. |
| 550 | `osem_delete` | none | See P10a-3. |
| 551 | `osem_open` | none | 0x20 name limit into a 40-byte stack buffer; reference taken under the name lock and dropped again if `id_alloc` fails. |
| 552 | `osem_close` | none | Same shape as 541. |
| 553 | `osem_wait` | none | Count `>= 1`, rejected if above the maximum; optional 4-byte timeout copied in before and out after; the on-stack waiter record is unlinked on every exit of `…e41620` before the entry lock is released. |
| 554 | `osem_trywait` | none | Count compare and subtract under the object mutex. |
| 555 | `osem_post` | none | Count `>= 1`; sum checked for negative and for `> max` before it is stored. |
| 556 | `osem_cancel` | none | New count checked against max; the 4-byte result is written on every path that returns 0. |
| 560 | `debug_init` | none | Stores `arg0` once in a global (`0xffffffff83783a5c`) that has no other reader in the image (xref scan). No effect found. |
| 561, 562 | `suspend_process`, `resume_process` | caps bit 62, then `…4b2a70` on the target | pid `>= 1`; state byte `proc+0x3e0` used as a claim under the proc lock; target held (`proc+0x358`) across unlocked sections; 0x70 record zeroed. Helpers `…4c5240`, `…4c55f0`, `…4c67c0`, `…4c4a70` read: no user-supplied data. `…4c4fe0`, `…4c64c0` decompiled, not read. |
| 564 | `opmc_disable` | auth `…475518` + `…811f80` on the target for another pid; none for own threads | Fixed six-slot update, no user index. |
| 585 | `is_in_sandbox` | none | Compares the caller's root vnode with `rootvnode` under the fd lock. |
| 586 | `dmem_container` | `priv_check(0x2ad)` to set | New value `< 5` and table slot non-NULL before it is stored. |
| 589, 590, 619, 635 | `dynlib_dlopen`, `dynlib_dlclose`, `test_debug_rwmem`, `thr_set_ucontext` | – | Stubs returning 0x4e. |
| 640 | `set_uevt` | – | Stub returning 0. |
| 594 | `dynlib_load_prx` | none; path allow-list for callers matching `…8119c0` | Runs on a temporary 0x10000-byte stack. Flag mask `& 0xfff8ffff` rejected; path copied with limit 0x400 into a 1032-byte buffer; `snprintf` limit 0x132 into a 0x400 buffer. Handle published with `id_set` before the copy-out of the handle, but the dynlib lock is held across the window and the error path tests the re-lookup for NULL. Callees `ref_load_prx`, `…80556370`, `…805934c0`, `…80d4ab10`, `…805540d0` not read. |
| 595 | `dynlib_unload_prx` | none | Dynlib lock held from lookup to ID removal; the only other users of type 0x2000 in the per-process table are 594/595 themselves (call-site scan; the remaining 0x2000 lookups use the budget table). See P10a-2 for the callee. |
| 596 | `dynlib_do_copy_relocations` | none | NULL test, lock, bounded walk of the relocation table. |
| 599 | `dynlib_process_needed_and_relocate` | none | NULL test; one-shot flag under the lock; `…5558e0` reads a size word, rejects `> 0x20`, then copies that many bytes into a zeroed 0x20 buffer. `…80d4f5c0` and `…80d4fb60` not read. |
| 606 | `is_development_mode` | none | Returns one bit. |
| 617 | `set_gpo` | mode test `…cf4b80() != 0`; no credential | Both nibbles index a 16-entry table (`& 0xf`); one register write under a mutex. |
| 621 | `suspend_system` | auth ID `…0022` / `…002e` / `…101f` (`…8117c0`) | Only input is three flag bits. Busy flag taken under a mutex. 557 lines of event-list invocation; no user-sized data. |
| 624 | `get_vm_map_timestamp` | none | One field read under the map lock. |
| 630 | `physhm_unlink` | prefix rule for callers matching `…8119c0`; `vaccess` on the object | 0x400 limit into a 0x400 allocation, freed on every path; tree removal and reference drop under the global mutex (`…b2c900`). |
| 631 | `resume_internal_hdd` | caps bit 62 | No arguments used. |
| 639 | `localtime_to_utc` | none | Table read under the shared lock; binary search and both backward scans stay within `[0, count-1]` (worked through; count 1..0x200 is enforced by 636); all three copy-outs (8, 0x10, 4 bytes) come from fully assigned locals. |
| 648 | `app_state_change` | auth ID `…07` | Global pointer NULL-tested under the app lock. |
| 652 | `process_terminate` | caps bit 62 and (caller is a specific pid or `…8117c0`) | Target re-looked-up after every sleep; 4-byte status initialised before each copy-out. `kern_wait` back end `…e14440` and `…c106e0` not read. |

## 4. Not reviewed

- Callees not read: `0xffffffff80d58f00` (symbol lookup; decides whether P10a-2 is
  reachable with a bad index), `0xffffffff80d4f5c0` / `0xffffffff80d4fb60` (599),
  `ref_load_prx` and the other `load_prx` helpers listed above, `0xffffffff80d51700` beyond
  the two relocation loops (roughly the first 420 of its lines were read),
  `0xffffffff804c4fe0`, `0xffffffff804c64c0`, `0xffffffff80e14440`, `0xffffffff80c106e0`,
  `0xffffffff80e1ffd0` and the device-tree method calls in 621, the event handlers that
  561/562/614/621/631/651 invoke, `0xffffffff80d53c20` (writes into the `dl_get_info` record).
- P10a-4: the two consumers of `proc+0xa34` were read only as far as the mode selection.
- P10a-1: no search was made for a process type that has `proc+0x578` set and
  `proc+0x3e8` NULL.
- P10a-3: the same unlock/re-lookup shape may exist in other "delete" calls on the ID
  table; only 539 and 550 were compared.
- Process-exit cleanup of osem/evf handles (not a syscall handler) was not read, so the
  named-object reference counting was checked only across create/open/close/delete.
- Any per-process syscall filter before dispatch.
