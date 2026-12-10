# PS5 kernel 14.22 — Sony syscall review, pass 10b

Source: `V14.22/PS5_kernel_1422.elf`, link base `0xffffffff80210000`. LOCAL ONLY.
Static code review only. Nothing was run on a console. No trigger code and no
exploitability assessment is given, by instruction; each finding stops at the bug class.

Claim labels: **read** = I read the decompiled code (and the disassembly where stated);
**inferred** = deduced from context, not read.

Decompiled sources: `decomp_sony/` (existing handlers), `decomp_syscalls_new/aio_queue_5bc880.c`
(existing), plus 17 callees decompiled for this pass in `decomp_syscalls_p10b/`
(symbol files `symbols_p10b.txt`, `symbols_p10b_2.txt`).

Scope: 658, 661, 665, 668, 675–687, 689–694, 708, 711, 716, 717, 725, 734, and the AIO
queueing callee `0xffffffff805bc880` left over from pass 9 (P9-2).

## 1. Summary, most serious first

| ID | Syscall | Defect | Class | Gate at entry | Status |
|---|---|---|---|---|---|
| P10b-1 | 694 `numa_setaffinity` | Process lock is released unconditionally through a process pointer that is NULL for `which` = 3, 4, 5, 6 | NULL pointer dereference (unlock of `NULL + 0x148`) | **none** in handler | read, confirmed in disassembly (handler and `cpuset_which`) |
| P10b-2 | 725 `mmap2` (body `0xffffffff80cdff60`) | Walk of the caller's user-mode frame-pointer chain has no iteration limit | Unbounded kernel loop driven by user memory | none before the loop | read, confirmed in disassembly; that the address range is populated is inferred |
| P10b-3 | 675 `reserve_2mb_page` | No credential check; overwrites three system-wide VM globals, two of which other code updates with atomic instructions | Missing authorization; non-atomic reset of shared counters | **none** (whole body is three stores) | read (disassembly); practical effect of the values only partly read |
| P10b-4 | 689 `procctl` cmd 5 (inherited FreeBSD `reap_getpids`) | Reaper process pointer reused after both the process lock and `proctree_lock` were dropped, no hold taken | Stale object use after unlock (hardening) | none in handler; `p_cansee` in callee | read (decompile only); lifetime inferred |
| — | 669 follow-up | `0xffffffff805bc880` cannot fail part-way: its only failure is `EINVAL` for a command other than 1/2, taken on the first iteration before any state changes, and `aio_submit_cmd` has already rejected such commands | Narrows P9-2 to the `copyout` failure path | — | read, confirmed in disassembly |

Two handlers could not be reviewed because their code is not in the image (section 4):
734 `trace_ctrl` and the body of 708 `fsc2h_ctrl`.

## 2. Findings

### P10b-1. `numa_setaffinity` (694): unconditional unlock through a NULL process pointer

- Function: `sys694_numa_setaffinity` `0xffffffff80bd8940`; lookup helper
  `0xffffffff80a4b820` (FreeBSD `cpuset_which`, `decomp_syscalls_p10b/cpuset_which_a4b820.c`).
- Untrusted input: `which` (`arg0`, int), `id` (`arg1`), and an 8-byte policy record
  `{policy, domain}` copied in from `arg2`.
- Entry gate (**read, disassembly**): none. Calls in the handler are the copy-in pair,
  the policy validator `0xffffffff80ccae50`, `cpuset_which`, the policy copy
  `0xffffffff80ccae00`, `mtx_unlock_flags` `0xffffffff806cfe70`, the cpuset release
  `0xffffffff80a4b5c0` and the stack-protector failure routine. `cpuset_which` runs the
  scheduling-permission test `0xffffffff804b2cc0` only for `which` 1 and 2.
- Code (**read**, decompile):

```c
  lStack_58 = 0;                 /* set  */
  lStack_50 = 0;                 /* proc */
  ...
  uVar5 = func_0xffffffff80a4b820(*param_2,*(undefined8 *)(param_2 + 2),&lStack_50,plVar7,&lStack_58);
  if ((int)uVar5 != 0) goto LAB_ffffffff80bd8a2a;
  if (*param_2 == 1) { ... }
  else {
    uVar4 = 0x16;
    if (*param_2 == 2) { ... }
  }
  uVar5 = (ulong)uVar4;
  mtx_unlock_flags(lStack_50 + 0x148,0,0,0);        /* no test of lStack_50 */
```

  Disassembly (**read**):

```
80bd89db: call 0xffffffff80a4b820        ; cpuset_which(which, id, &p, &td, &set)
80bd89e0: test eax, eax
80bd89e2: jne  0xffffffff80bd8a2a
80bd89e4: mov  ecx, dword ptr [rbx]      ; which
80bd89e6: cmp  ecx, 1
80bd89e9: je   0xffffffff80bd89ff
80bd89eb: mov  eax, 0x16
80bd89f0: cmp  ecx, 2
80bd89f3: jne  0xffffffff80bd8a12        ; which not 1/2 -> straight to the unlock
...
80bd8a12: mov  edi, 0x148
80bd8a17: add  rdi, qword ptr [rbp - 0x48]   ; p, still 0
80bd8a23: call 0xffffffff806cfe70            ; mtx_unlock_flags
```

- Why the pointer is NULL (**read, disassembly of `cpuset_which`**): the helper zeroes all
  three outputs first (`80a4b830`–`80a4b83e`), then dispatches through the table at
  `0xffffffff819ba0c8` on `which - 1`:
  - `which` 4 and 6 go directly to the common exit `0xffffffff80a4ba5f` with the return
    value still 0 (`xor ebx, ebx` at `80a4b855`) and nothing stored;
  - `which` 3 (`80a4b947`) stores only the set pointer (`mov [r12], r14` at `80a4b973`),
    for `id == -1` from the calling thread's own cpuset, and returns 0;
  - `which` 5 (`80a4b8be`) stores only the set pointer and returns 0.
  Only `which` 1 and 2 store the process pointer (`mov [r13], r15` at `80a4ba02`).
- The first instructions of `mtx_unlock_flags` read the lock object, so the call acts on
  address `0x148` (**read**: `806cfe70` prologue; the dereference itself is inside the
  routine).
- Reaching the call requires the copied-in policy to pass `0xffffffff80ccae50`
  (**read**): `policy < 6` and `domain == table[policy]` at `0xffffffff81b12c50`.
- Contrast (**read**): the sibling `numa_getaffinity` (693, `0xffffffff80bd8a60`) tests
  the pointer: `if (lStack_58 != 0) { mtx_unlock_flags(lStack_58 + 0x148,0,0,0); }`.
- Missing check: `p != NULL` before the unlock (or reject `which` other than 1/2 before
  calling `cpuset_which`).
- Bug class: NULL pointer dereference on an error path.
- Fix: mirror 693 (`if (p != NULL) PROC_UNLOCK(p)`), or validate `which` first.
- Not established: whether a per-process syscall filter blocks 694 before dispatch.

### P10b-2. `mmap2` (725): unbounded walk of the user frame-pointer chain

- Function: `sys725_mmap2` `0xffffffff80ce0610` is a tail jump to the shared body
  `0xffffffff80cdff60` (**read, disassembly**). Other entry points that reach the same body
  were not enumerated (**inferred**: the ordinary `mmap` path shares it).
- Untrusted input: the caller's saved frame pointer (trap frame `+0x40`, i.e. `tf_rbp`) and
  the user memory it points to.
- Entry gate (**read**): none before this loop. Later, flag `0x200000` needs
  `0xffffffff80cf4720(0)` or `(2)` to succeed.
- Code (**read**, decompile; `func_0xffffffff80991c10` is the 64-bit fetch-from-user
  routine returning −1 on fault, read in disassembly):

```c
  uVar11 = *(ulong *)(*(long *)(param_1 + 0x460) + 0x40);
  while (uVar11 >> 0x2f == 0) {
    uVar10 = func_0xffffffff80991c10(uVar11 + 8);      /* return address */
    uVar11 = func_0xffffffff80991c10(uVar11);          /* next frame     */
    if (uVar10 == 0xffffffffffffffff) break;
    uVar19 = 0;
    if (uVar11 == 0xffffffffffffffff) goto LAB_ffffffff80ce0055;
    uVar19 = uVar10;
    if ((uVar10 < *(ulong *)(*(long *)(param_1 + 8) + 0x5a0)) ||
       (*(ulong *)(*(long *)(param_1 + 8) + 0x5a8) <= uVar10)) goto LAB_ffffffff80ce0055;
  }
```

  Disassembly (**read**) — no counter, no signal or reschedule test in the loop:

```
80ce0000: mov  rax, r14
80ce0003: shr  rax, 0x2f
80ce0007: jne  0xffffffff80ce004d
80ce0009: lea  rdi, [r14 + 8]
80ce000d: call 0xffffffff80991c10
80ce0012: mov  rdi, r14
80ce0015: mov  r13, rax
80ce0018: call 0xffffffff80991c10
80ce001d: cmp  r13, -1
80ce0021: je   0xffffffff80ce004d
80ce0023: mov  r14, rax
...
80ce0032: mov  rax, qword ptr [rbx + 8]
80ce0036: cmp  r13, qword ptr [rax + 0x5a0]
80ce003d: jb   0xffffffff80ce0052
80ce003f: mov  r15, r13
80ce0042: cmp  qword ptr [rax + 0x5a8], r13
80ce0049: ja   0xffffffff80ce0000              ; loop while lo <= ret < hi
```

- The loop continues for as long as each frame's return-address slot holds a value inside
  `[proc+0x5a0, proc+0x5a8)` and the next-frame slot is a readable user address. Both
  slots are user memory; the loop has no bound on the number of frames and no check that
  the chain advances.
- Missing check: an iteration cap (and/or a requirement that each frame address is
  strictly greater than the previous one).
- Bug class: unbounded loop in kernel context controlled by user memory.
- Fix: cap the walk at a small fixed depth and stop on a non-increasing frame pointer.
- **Inferred**, not read: that `proc+0x5a0/0x5a8` hold a non-empty range for ordinary
  processes (the result is used only to name the mapping:
  `func_0xffffffff806b7ef0(auStack_58,0x12,fmt,uVar19)` then `0xffffffff804db050`), which
  suggests a "skip frames inside a system library" purpose. If the range is empty the loop
  exits on the first frame.
- Also read in the same body, no defect found: page-offset/length wrap test
  (`(uVar11 ^ 0xffffffffffffbfff) < uVar18`), fixed-address branch (alignment, map
  min/max, `CARRY8` wrap test), extra argument limited to 0..3, descriptor reference
  dropped on every error path after `0xffffffff8093bea0`.

### P10b-3. `reserve_2mb_page` (675): global VM state written with no credential check

- Function: `sys675_reserve_2mb_page` `0xffffffff804db8f0` (sysent slot declares two
  arguments; the body ignores them).
- Whole body (**read, disassembly**):

```
804db8f4: mov dword ptr [rip + 0x17faea2], 1                    ; 0xffffffff81cd67a0
804db8fe: mov qword ptr [rip + 0x2ac5def], 0xffffffffffffffff   ; 0xffffffff82fa16f8
804db909: mov qword ptr [rip + 0x2ac46f4], 0                    ; 0xffffffff82fa0008
804db914: xor eax, eax
```

- What the globals are (**read, disassembly of the users**):
  - `0xffffffff82fa0008` is a byte counter that other code changes atomically:
    `lock cmpxchg` at `0xffffffff804d1035` and `0xffffffff804d7482` (take up to the
    2 MB-aligned size of a map entry out of it), `lock xadd` at `0xffffffff804d79e3`
    (give back).
  - `0xffffffff82fa16f8` is its limit: tested signed `> 0` to enable the feature
    (`804d0fcf`, `804d5699`, `804d741f`, `804d7a90`) and unsigned as an upper bound after
    the give-back, with a panic-style call pair if exceeded (`804d79ef`–`804d7a09`).
  - `0xffffffff81cd67a0` is a mode word read by `0xffffffff80593570` and
    `0xffffffff80597f50`; its initial value in the image is already 1, and this syscall is
    its only rip-relative writer.
- Missing checks: (a) any credential / capability test; the neighbouring handler in the
  same file, `get_phys_page_size` (705, `0xffffffff804db930`), starts with the credential
  routine `0xffffffff80812030`; (b) the counter is reset with a plain store while other
  CPUs may be inside the `cmpxchg` / `xadd` sequences, so amounts taken before the reset
  are returned to a zeroed counter afterwards.
- Bug class: missing authorization on system-wide state; non-atomic reset of a shared
  accounting counter.
- Fix: gate the call like 705 (or remove it from the retail table if it is a leftover),
  and reset the counter under the same discipline as its users.
- Not established: who sets a positive limit in the first place (no rip-relative writer
  other than this syscall; a table-driven tunable is **inferred**), so whether the reset
  ever changes behaviour on a retail system is open. Reported as an authorization gap, not
  as a memory-safety defect.

### P10b-4. `procctl` (689) command 5: process pointer reused after all locks are dropped (hardening)

- Functions: `sys689_procctl` `0xffffffff80d0b5f0` → `0xffffffff80d0b7e0` →
  `0xffffffff80d0ba80` (`decomp_syscalls_p10b/procctl_dispatch_d0ba80.c`). The code matches
  FreeBSD's `reap_getpids`.
- Input: target pid, and the caller-supplied entry count (`*param_4`).
- Code (**read**, decompile only):

```c
  case 5:
    lVar8 = param_2 + 0x148;
    mtx_unlock_flags(lVar8,0,0,0);                         /* target unlocked      */
    if ((*(byte *)(param_2 + 0x3c8) & 4) == 0) {
      param_2 = *(long *)(param_2 + 0x100);                /* -> its reaper        */
    }
    ... count children ...
    sx_sunlock(&proctree_lock,0,0);                        /* tree lock dropped    */
    if (*param_4 < uVar12) { uVar12 = *param_4; }
    __ptr = malloc((ulong)uVar12 * 0x48);                  /* may sleep            */
    sx_slock(&proctree_lock,0,0,0);
    if ((uVar12 != 0) && (lVar13 = *(long *)(param_2 + 0x108), lVar13 != 0)) {   /* reused */
    ...
    mtx_lock_flags(lVar8,0,0,0);                           /* original target relocked */
```

- Missing protection: no hold/reference on the target or the reaper across the window in
  which neither the process lock nor `proctree_lock` is held.
- **Inferred**: process structures come from a type-stable zone, in which case this is a
  stale-but-valid object (wrong children reported, lock of a recycled process) rather than
  a freed-memory access. Not confirmed in disassembly.
- What is correct (**read**): the buffer is sized from `min(user count, child count)`, each
  0x48-byte entry is zeroed before it is filled, the fill loop stops at the allocated
  count, and only the filled length is copied out.
- Fix: hold the process (`PHOLD`-style) across the window, or allocate before taking the
  tree lock and keep it held.

### Follow-up to P9-2: what the AIO queueing function `0xffffffff805bc880` does on failure

- Function: `0xffffffff805bc880` (`decomp_syscalls_new/aio_queue_5bc880.c`), called from
  `sys669_aio_submit_cmd` as `queue(count, priority, cmd & 0xfff, group, pool)`.
- It cannot fail part-way (**read**, decompile and disassembly):
  - The function has one failure value. The disassembly contains a single
    `mov r14d, 0x16` (`805bcc55`) and a single `ret` (`805bcc7c`); the branch to it is

```
805bc970: cmp edx, 2
805bc973: je  0xffffffff805bc9f0
805bc975: cmp edx, 1
805bc978: jne 0xffffffff805bcc55          ; -> EINVAL, leaves the loop
```

    `edx` is the command argument, which does not change between iterations, so the test
    can only fail on iteration 0, and before it the iteration has only read the request
    (`*(group+0x30)[i]`, its command pointer and offset). Nothing has been queued and no
    file reference taken at that point.
  - `aio_submit_cmd` rejects any command other than 1 or 2 before it allocates anything
    (`if (1 < (uVar16 & 0xfff) - 1) goto exit` with `EINVAL`, `sys669` line 88), so from
    this caller the failure return is unreachable and the `0xe25` branch of the error path
    is dead code.
  - Per-request errors do not abort the loop. If the descriptor lookup fails
    (`0xffffffff8093bed0` / `…bef0` / `…a130`), the request gets `req+0x40 = 0`,
    `req+0x30 = errno`, `req+8 = 0` and is **still queued**. If the file's flag word
    (`fp+0x24`) has neither of the low two bits, the reference is dropped and the request
    is queued with `req+0x30 = 0`, `req+0x40 = 0`. Otherwise the file pointer is stored in
    `req+0x40`, the file's ioctl method is called with `0x80089169` (through the
    indirect-call guard) and the request is queued with the returned value in `req+8`
    (0 if the ioctl failed).
  - Queueing is done under the per-priority pool mutex (`pool + 0xd8 + prio*0x20`): tail
    insert into one of two lists (`pool + 0x48 + prio*0x10` or `pool + 0x88 + prio*0x10`)
    or a call to `0xffffffff805bd240`; the priority index was limited to 1..3 by the
    caller, which fits the 0x10- and 4-byte strides of those arrays (**read**).
- Consequence for P9-2: the only live way into the unchecked re-lookup/teardown path is
  the `copyout` failure (`0xe1e`), where no request has been handed to a worker yet. The
  "requests already queued when the error path tears the group down" variant does not
  exist.
- Open point (**inferred**, not followed): on the success path the loop above keeps
  dereferencing the group (`group+0x30`) for `count` iterations after `id_set`/`id_unlock`
  made the ID visible, without the ID lock. Whether another thread can get the group
  freed during that walk depends on the state checks in `aio_multi_cancel` (666) and
  `aio_multi_delete` (662), the same unanswered question as in P9-2.

## 3. Handlers read with no defect found

"Gate" is what the handler body itself checks. All **read** unless noted.

| # | Name | Gate | What was checked |
|---|---|---|---|
| 658 | `fdatasync` | none (descriptor rights in the lookup) | No user size or index; file reference dropped on all three exits. |
| 661, 665, 668 | `aio_submit`, `aio_get_data`, `aio_create` | none | Identical stubs: lock the process, zero a 0x70 record, set signal 0xc / code 0x10006, deliver to self, return 0x4e. No user data used. |
| 676 | `cpumode_yield` | none (returns 0x4e if `proc+0xc81` is set) | No arguments used. Sets byte `0xffffffff83b5c1c0` and calls `0xffffffff80904dc0(2)`, which returns −1 unless a mode flag is set and the caller is on CPU 3. Callee read for user-controlled data only (there is none). |
| 677 | `wait6` | none | Both optional output buffers zeroed (0x120, 0x50) before the core call; fixed-size copies. Core `0xffffffff80e14440` skimmed. |
| 678–682 | `cap_rights_limit`, `cap_ioctls_limit/get`, `cap_fcntls_limit/get` | none | Each is `return 0x4e`. |
| 683, 684 | `bindat`, `connectat` | none (descriptor rights in callee) | Length sign-extended, must be `< 0x100` and `> 1`; allocation and copy use the same length; freed on every path. `kern_bindat` read. |
| 685 | `chflagsat` | none in handler | Flag mask `0xfffffdff`; path lookup released. |
| 686 | `accept4` | none | Flag mask `0xcfffffff`; name length copied in as 4 bytes, clamped to the kernel sockaddr length before the copy-out (tail at `0xffffffff8073a0f1` read in disassembly); new descriptor closed if either copy-out fails. |
| 687 | `pipe2` | none | Flag mask `0xffeffffb`; both descriptors closed if the 8-byte copy-out fails. |
| 689 | `procctl` | none in handler; `priv_check(0x168)` for cmd 1, visibility test in callee | Copy sizes 4 / 0x48 / 0x50 match the stack buffers (4 and 0x50 bytes); cmd 4 output is zeroed in the callee (`bzero(param_4,0x50)`) before the copy-out; cmd 6 signal number limited to 1..0x80. See P10b-4 for cmd 5. |
| 690 | `ppoll` | none | Two 0x10 copy-ins; `kern_poll` rejects `nfds > 0x400` unless below the per-process limit and uses the stack only for `nfds <= 0x20`. |
| 691, 692 | `futimens`, `utimensat` | `priv_check(0x2ab)` | Fixed 0x20 copy-in in `0xffffffff80b0acb0`; nanosecond range checked. |
| 693 | `numa_getaffinity` | none | Tests the process pointer before unlocking; 8-byte copy-out of a fully written record. |
| 711 | `app_restore` | auth-ID tests `0xffffffff80475510`, `…07`, `0xffffffff808117c0` | User input is the app ID (looked up as type 0x8010, NULL-tested), one int and flag bit 0. The two per-map page arrays are counted and filled under the same map lock, and both fills are guarded by the counts (`uStack_d0 < uStack_68`, `uStack_88 < uStack_98`). The callout armed for a non-−1 second argument is stopped on the only exit after it. Callees not read (section 4). |
| 716 | `openintr` | none in handler | Thin wrapper around the common open routine with an extra flag. |
| 717 | `dl_get_info_2` | system-class / `…06` / `…07` auth ID, otherwise mode test `0xffffffff80d2f990` and own pid only | Body `0xffffffff806ffaa0`: 0xa58 output record zeroed, then fixed 0xa58 copy-out after the dynlib lock is released (copy is from the stack, not from module memory); dependency list capped at 0x80 entries; segment loop capped at 8 with a signed compare on a kernel-held count (not user-controlled). |

## 4. Not reviewed / limits

- **734 `trace_ctrl`**: the sysent thunk `0xffffffff8046e890` jumps to `0xffffffff8030edd0`,
  which lies in a run of `0xCC` bytes from `0xffffffff802b1bd0` to `0xffffffff8033407b`
  (**read**). The code is not present in this image; nothing could be reviewed. A second
  such run covers `0xffffffff80334080`–`0xffffffff8041b76a`.
- **708 `fsc2h_ctrl`**: the handler (`0xffffffff80c58220`) was read: it returns 1 unless
  one of the mode tests `0xffffffff80d2f920` / `…f940` passes and `priv_check(0x2ab)`
  succeeds, then tail-jumps to `0xffffffff803d5180` with the five raw arguments. That
  target is inside the second `0xCC` run, so the body that consumes the arguments is not
  reviewable here.
- Callees not read: mapping cores under 725 (`0xffffffff804d3570`, `0xffffffff804d2d00`;
  `0xffffffff80ce1a40` was read for argument handling only, its reference handling after a
  wiring failure was not analysed); everything `app_restore` calls
  (`0xffffffff80c10020`, `0xffffffff80c13880`, `0xffffffff80c133e0`, `0xffffffff80c186a0`,
  `0xffffffff8083bea0`, the registered event handlers); `0xffffffff805bd240` (AIO
  alternative queue insert); `0xffffffff80b098d0` (chflags core); `0xffffffff80a122c0`
  (pipe creation); `0xffffffff8073a2e0` (connect core); the wait core's per-child helper
  `0xffffffff80e15080`.
- `app_restore` (711): object lifetime of the app record across its many lock drops, and
  the global list walks after the ID is unlocked, were not analysed.
- `mmap2` (725): the flag translation was read but not checked exhaustively against the
  cores; the list of other syscalls sharing body `0xffffffff80cdff60` was not built.
- Any per-process syscall filter before dispatch. Every "gate: none" means "none in the
  handler body", as in earlier passes.
- Disassembly cross-checks were done for P10b-1, P10b-2, P10b-3, the 669 follow-up, the
  `accept4` tail and the 708/734 stubs. P10b-4 and the section 3 rows rest on decompiler
  output.
