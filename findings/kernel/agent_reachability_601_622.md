# Reachability of syscalls 601 (`mdbg_service`) and 622 (`ipmimgr_call`) from a sandboxed process — kernel 14.22

LOCAL ONLY. Static, read-only analysis of `V14.22/PS5_kernel_1422.elf` (link base `0xffffffff80210000`). Nothing was run. Scope is access checks only.

Each claim is tagged **[read]** (seen in the disassembly or decompilation cited) or **[inferred]** (a conclusion drawn from what was read, or from a different binary).

New decompiles for this note are in `decomp_reach/` (symbol lists `symbols_reach.txt`, `symbols_reach2.txt`). Existing sources used: `decomp_sony/sys601_mdbg_service.c`, `decomp_sony/sys622_ipmimgr_call.c`, `decomp_ipmi/*`.

## Conclusions

| Syscall | Conclusion |
|---|---|
| 601 `mdbg_service`, commands 0x11 and 0x1e (BR-001) | **Reachable** as far as the kernel is concerned. No check on the path from syscall entry to the two allocation sites tests the syscall number, a credential, a capability, an auth ID or a jail. The one pre-handler gate that exists is on *where the syscall instruction is*, not on *which syscall* it is (section 1.3). |
| 622 `ipmimgr_call`, commands 2, 3, 0x400, 0x520 (BR-004) | **Reachable** on the same basis. The dispatcher's auth-ID gate does not cover these four commands, and the only credential check in their callees (`checkServerConfig`) runs only when a server with the requested name exists in another process. |

What "reachable" does and does not rest on:

- It rests on the 14.22 kernel code listed below, all read.
- The caller-address gate requires the `syscall` instruction to lie inside one per-process address range. That the range is libkernel's text is **[inferred]** (from the kernel's own log strings). That a sandboxed process's libkernel contains entry stubs for 601 and 622 was checked only in the 13.60 `libkernel_web.sprx` (both numbers present, one stub each) **[read, 13.60 userland]**; for 14.22 userland it is **[inferred]**. No 14.22 userland library was available.
- Not confirmed on hardware from a real sandboxed app. The 13.60 console run remains the only runtime data and it was not a sandboxed app.

## 1. System-call dispatch path

### 1.1 Entry and table lookup

- Entry stub at `0xffffffff8045fb38`–`0xffffffff8045fbbf` saves registers and calls the dispatcher; it contains no check. **[read]** It is the only direct caller of the dispatcher found. **[read]**
- Dispatcher: `amd64_syscall` `0xffffffff805f8460` (`decomp_reach/amd64_syscall.c`). Name is mine, from its shape. **[inferred name]**
- Argument fetch: `0xffffffff805f8320`, reached through `p_sysent->sv_fetch_syscall_args` (`[proc+0xa08]+0xb0`). It does only this with the number **[read]**:

```
805f8374: mov rsi, [rdx+0xa08]        ; p_sysent
805f837b: mov edi, [rsi+0x10]         ; sv_mask (0 in both sysentvecs)
805f8390: xor edx, edx
805f8392: cmp eax, [rsi]              ; sv_size = 0x2df (735)
805f83a1: cmovae eax, edx             ; out of range -> slot 0
805f83a4: lea rax, [rax+rax*2] ; shl rax, 4   ; * 0x30
805f83ac: lea rdx, [rsi+rax]          ; callp = sv_table + n*0x30
```

  No per-process table, bitmap or allow-list is consulted. **[read]**
- Both sysentvecs that reference the native table (`0xffffffff81cdddb8` "Native SELF", `0xffffffff82b15b00` "FreeBSD ELF64") have `sv_size` 0x2df, `sv_table` `0xffffffff810aa950`, `sv_mask` 0. **[read]** There is one native table; a process cannot be given a reduced one through `p_sysent` unless a third sysentvec exists that does not point at this table, which I did not find by pointer search. **[read / search]**

### 1.2 `sysent` entries

Table `0xffffffff810aa950`, 735 entries of 0x30 bytes. Layout as used by the code: `+0x00` argument count (u32), `+0x08` handler thunk, `+0x10` audit event, `+0x28` flags (u32), `+0x2c` thread-count/type word (u32). **[read]** (`+0x28`/`+0x2c` field meaning follows FreeBSD's `sy_flags`/`sy_thrcnt`. **[inferred]**)

| # | Name | Args | Thunk | Handler | Flags `+0x28` | `+0x2c` |
|---|---|---|---|---|---|---|
| 20 | `getpid` | 0 | `0xffffffff8046d698` | — | 1 | 1 |
| 573 | `mdbg_call` | 3 | `0xffffffff8046e6f0` | — | 0 | 1 |
| 599 | `dynlib_process_needed_and_relocate` | 0 | `0xffffffff8046d968` | `0xffffffff805556a0` | 0 | 1 |
| 600 | `sandbox_path` | 1 | `0xffffffff8046e1a0` | `0xffffffff80c495c0` | 0 | 1 |
| **601** | **`mdbg_service`** | **3** | `0xffffffff8046e1a8` | **`0xffffffff80ecdbf0`** | **0** | **1** |
| 602 | `randomized_path` | 3 | `0xffffffff8046e1b0` | `0xffffffff80c496c0` | 0 | 1 |
| 603 | `rdup` | 2 | `0xffffffff8046e1b8` | `0xffffffff8093ca00` | 0 | 1 |
| 604 | `dl_get_metadata` | 5 | `0xffffffff8046e1c0` | `0xffffffff807002a0` | 0 | 1 |
| 620 | `free_stack` | 0 | `0xffffffff8046e220` | `0xffffffff80ce4f10` | 0 | 1 |
| 621 | `suspend_system` | 1 | `0xffffffff8046d7d8` | `0xffffffff804c6d20` | 0 | 1 |
| **622** | **`ipmimgr_call`** | **6** | `0xffffffff8046e228` | **`0xffffffff809ed160`** | **0** | **1** |
| 623 | `get_gpo` | 1 | `0xffffffff8046e230` | `0xffffffff80ae2610` | 0 | 1 |
| 624 | `get_vm_map_timestamp` | 0 | `0xffffffff8046e238` | `0xffffffff80ce4fd0` | 0 | 1 |

Whole-table distribution of (`+0x28`, `+0x2c`): (0,1) × 292, (0,4) × 222, (1,1) × 217, (1,4) × 4. **[read]**

- The flags word takes only the values 0 and 1. In the Sony range (532–734) the value 1 appears only on the stock FreeBSD capability-mode calls 678–687, 691, 692. So bit 0 is FreeBSD's "allowed in capability mode" flag, not a Sony privilege marker. **[read values; inferred meaning]**
- **The dispatcher never reads `+0x28`.** In `amd64_syscall` the entry pointer (`[rbp-0x80]`) is used exactly three times: passed to `0xffffffff80b0c860`, dereferenced at `+8` for the handler call (`805f8a50`–`805f8a73`), and passed to `0xffffffff80b0c8a0` afterwards. **[read]**
- `0xffffffff80b0c860` reads only `+0x2c` **[read]**:

```
80b0c860: mov ecx, [rsi+0x2c]
80b0c863: xor eax, eax
80b0c865: test cl, 1
80b0c868: jne  ret                    ; value 1 -> return 0
80b0c86a: mov eax, 0x4e ; test cl, 6 ; je -> panic "Dynamic syscall is no longer supported."
```

  601 and 622 both have 1 there, so it returns 0. Entries with 4 are the unimplemented slots. **[read]**

There is therefore no per-syscall flag in `sysent` that gates the Sony-specific calls, and 601 and 622 are indistinguishable from their neighbours in the table. **[read]**

### 1.3 Checks in `amd64_syscall` before the handler is called

In order of execution. All **[read]** unless marked.

1. **Caller-address check** (`805f85c6`–`805f8665`, failure path `805f86f2`–`805f87b3`):

```c
lVar12 = *(long *)(proc + 0x3e8);
if (lVar12 == 0 ||
    (*(ulong *)(lVar12 + 0xf0) <= frame->rip && frame->rip < *(ulong *)(lVar12 + 0xf8)))
        -> allowed
else if (number == 0x1a1 && rip inside the sysentvec's signal-trampoline range) -> allowed
else if (*(int *)(lVar12 + 0x150) != 0) -> allowed
else if (proc_sdk_version <= 0x14fffff && number == 0x154) -> allowed
else {
    /* optional log: "Kernel: The application directly issues a syscall instruction (%d)" */
    /* optional log: "PPRBUG-22859: the process pid=%d directly issued a syscall %d at 0x%lx" */
    FUN_80eccfe0(td, 0xa002030a);     /* raises an exception on the process */
    error = -2;                        /* handler is not called */
}
```

   - This is a check on the address of the `syscall` instruction (`frame+0xe8`), against one range held in the object at `proc+0x3e8`. It is the same for every syscall number except the two carve-outs (0x1a1 = 417, 0x154 = 340). **It does not look at 601 or 622.**
   - That the range is libkernel's text segment is **[inferred]** from the two log strings; I did not find the code that fills `+0xf0`/`+0xf8`. (The sysctl `kern_dynlib_get_libkernel_text_segment` at `0xffffffff80555d80` reads `proc+0x5a0`/`+0x5a8`, different fields, so it does not confirm it.)
   - The setter of the waiver flag at `+0x150` was **not identified**. Which processes have the check waived is undetermined. This does not affect the conclusions, since the waiver only loosens the check.
   - In the 13.60 `libkernel_web.sprx` (the browser process's libkernel), scanning for the stub form `mov rax, N; mov r10, rcx; syscall` finds 331 distinct numbers, including one stub each for 601 and 622 (and none for 573). **[read, 13.60 userland; inferred for 14.22]** So the library that satisfies the range check in that process already contains entry points for both numbers. I did not look at what calls those stubs or whether they are exported.

2. **Debug-handler thread restriction** (`805f8665`–`805f86de`):

```c
if ((td[0x529] & 2) && number != 0x1b0 && number != 0x259 && number != 0x27a) {
    printf("mDBG: Invalid syscall on debughandler (%d)\n");
    FUN_80eccfe0(td, 0xa002030a);
    error = 0x4e;
}
```

   A thread flagged as a debug-handler thread may call only 432, **601** and 634. This restricts such threads; it does not restrict 601. 601 is on its allow-list. Ordinary threads are unaffected.

3. Process-stop / ptrace bookkeeping (`proc+0x378 & 4`, `proc+0xb1 & 8`, `td+0x2c0 & 4`): stock FreeBSD `stopevent`/`ptracestop` handling, re-fetches arguments, no number test.

4. `0xffffffff80b0c860(td, callp)`: see 1.2. Returns 0 for both.

5. Hooks whose result is not used to decide dispatch:
   - `0xffffffff80d2f990` / `0xffffffff80d2f940` test a global mode (`DAT_ffffffff81b1be0c` == 4, or 3/4) and then call `0xffffffff8023e4c0` / `0xffffffff802b79b0`; the return values are discarded. Both targets decompile to a single `int3` in this image, so their bodies were **not read**. **[read for the call sites; bodies undetermined]**
   - Optional probe pointer `DAT_ffffffff83de5fc0` (CFI-restricted to the single target `0xffffffff804786d0`), called before and after the handler, return value unused.
   - `audit_syscall_enter` `0xffffffff805dd0c0` when `DAT_ffffffff837118d4 != 0`, return value unused.

6. Handler call: `call [callp+8]` at `805f8a73`, under the indirect-call range check.

**Not present in the dispatcher [read]:** any test of `td_ucred` (`td+0x140`) or `p_ucred`, any call to the capability/auth-ID helpers at `0xffffffff808116xx`–`0xffffffff80811exx`, any capability-mode test against the flags word, any per-process bitmap or list indexed by syscall number.

**Answer to point 1.** Per-process syscall filter / allow-list: none found on the dispatch path. Caller-address check: yes, exists, number-independent. Per-syscall `sysent` flag gating Sony calls: none.

## 2. Checks inside the handlers

Helper predicates, all **[read]** from their disassembly (`ucred+0x58` is the auth ID, `ucred+0x60` is `cr_sceCaps[0]`):

| Address | Returns 1 when |
|---|---|
| `0xffffffff80811680` | `cr_sceCaps[0]` bit 62 set |
| `0xffffffff80811730` | auth ID == `0x4800000000000006` |
| `0xffffffff80811800` | auth ID == `0x4800000000000007` |
| `0xffffffff80811840` (thunk `0xffffffff80475510`) | auth ID == `0x4800000000000010` |
| `0xffffffff808117c0` | auth ID is `0x4800000000000022`, `…2e` or `…101f` |
| `0xffffffff808119c0` | auth ID is `0x4800000010000004`, `…11`, `…12`, `…13` or `0x4800000000001010` |

### 2.1 Syscall 601, `mdbg_service` `0xffffffff80ecdbf0`

**Entry [read]** — the whole path from prologue to dispatch:

```
80ecdc04: lea r9, [rip+…]        ; stack canary
80ecdc12: mov eax, 0x4e
80ecdc17: mov ecx, [rsi]         ; command
80ecdc19: cmp rcx, 0x27
80ecdc1d: ja  80ecf812           ; > 0x27 -> return 0x4e
80ecdc23: lea rdx, [0xffffffff81c89010]
80ecdc2d: mov r14, [rsi+8] ; mov r15, [rsi+0x10]
80ecdc35: movsxd rdi, [rdx+rcx*4] ; add rdi, rdx ; jmp rdi
```

No credential, capability, auth-ID, jail or process-type test before the jump.

**Command 0x11** (jump target `0xffffffff80ece4f6`, `decomp_sony/sys601_mdbg_service.c` lines 660–706) **[read]**:

```c
case 0x11:
    uVar12 = 0x16;
    if (puVar13 == NULL) {                                   /* arg1 must be 0 */
        uVar12 = copyin(puVar14, &puStack_f8, 0x18);
        if ((int)uVar12 == 0) {
            if (puStack_f0 != NULL) {
                unaff_R14 = malloc(0x480, 0xffffffff82e44a20, 0x102);
                iVar6 = copyin(puStack_f0, unaff_R14, 0x480);
                if (iVar6 == 0) { mtx_lock(...); ... *(td + 0x578) = unaff_R14; ... mtx_unlock(...); }
                else free(unaff_R14, ...);
            }
            goto SUB_ffffffff80eccfe0;                       /* tail call (td, (int)hdr.val) */
```

The only conditions are argument-shape tests (arg1 == 0, copy-ins succeed, buffer pointer non-null). No call to any helper in the table above, no test of `td+0x529`.

**Command 0x1e** (jump target `0xffffffff80ecec5b`, lines 1180–1245) **[read]**: conditions are arg2 == 0x18, a 0x18-byte copy-in, a header field == 8, a 0x40-byte copy-in, then `malloc(0x480)` and `malloc(0x40)`, a 0x480 copy-in and `0xffffffff80ec9fe0` (a plain `copyin` wrapper, `decomp_reach/mdbg_ec9fe0.c`). No credential test.

**Tail of both commands [read]:** both end in `0xffffffff80eccfe0` → `0xffffffff80eccd70` (`decomp_reach/mdbg_eccfe0.c`, `mdbg_eccd70.c`). Neither contains a credential test. `80eccd70` returns 1 immediately if the global callback `DAT_ffffffff837eb0c0` is null; otherwise it marks the process, calls `kern_psignal(p, 0x11)` and records the exception code. This is the same routine the dispatcher uses on a direct-syscall violation. It is not an access check, but it means these two commands are "raise a debug exception on myself" operations, and it runs *after* the buffer store. I did not analyse what that does to the calling process; BR-001's "repeated call" premise should be read with that in mind.

**Checks that exist elsewhere in the handler, and what they cover [read]:**

| Command | Check |
|---|---|
| 0x0a | `(td[0x529] & 1) == 0` → requires caps bit 62, else return 1 |
| 0x18, 0x1f | caps bit 62, else return 1 |
| 0x20 | auth ID `…0007` on `p_ucred` |
| 0x15, 0x1b | test of `td[0x529] & 1` (state, not credential) |
| 0x00, **0x11**, 0x12, **0x1e** | none |

Commands other than these were not re-read for this note; see `sony_syscalls_review.md`, third pass.

**Consistency with the console run.** `console_tests/mdbg601_run1_1360.txt` shows command 0 returning 0 and 0x1f returning 1 after capabilities were cleared. That matches the 14.22 code: no entry check, bit-62 check inside 0x1f. **[inferred across versions]**

### 2.2 Syscall 622, `ipmimgr_call` `0xffffffff809ed160`

**Dispatcher gate** (`decomp_sony/sys622_ipmimgr_call.c` lines 30–57) **[read]**:

```c
if (0x40 < uVar4) goto fail;                               /* param size */
if (iVar6 < 0x271) {
    uVar1 = iVar6 - 0x100;
    if (uVar1 < 0x34) {
        if ((0xf8fff000000d5U >> uVar1 & 1) == 0) {
            if ((0x600000000000U >> uVar1 & 1) != 0 && !authid_is_07(td_ucred))
                iVar7 = FUN_808117c0(td_ucred);  -> must be 1, else 0x8002004e
        } else {
            if (!authid_is_07(td_ucred)) iVar7 = authid_is_06(td_ucred);  -> must be 1
        }
    }
}
else if ((iVar6 == 0x271 || iVar6 == 0x372 || iVar6 == 0x473) &&
         !authid_is_07(td_ucred) && !FUN_808117c0(td_ucred))
    iVar7 = FUN_80811840(td_ucred);  -> must be 1
```

Commands covered, decoded from the two masks **[read]**:

| Commands | Required auth ID |
|---|---|
| 0x100, 0x102, 0x104, 0x106, 0x107, 0x120–0x12b, 0x12f–0x133 | `…0007` or `…0006` |
| 0x12d, 0x12e | `…0007`, or one of `…0022` / `…002e` / `…101f` |
| 0x271, 0x372, 0x473 | `…0007`, one of `…0022` / `…002e` / `…101f`, or `…0010` |
| everything else, including **2, 3, 0x400, 0x520** | none |

For 2 and 3, `cmd - 0x100` is a large unsigned value, so the `< 0x34` test fails and no check runs. 0x400 and 0x520 are above 0x271 and not one of the three listed values. **[read]**

**Per-command functions used by BR-004:**

| Command | Function | Credential / capability / auth-ID / jail check |
|---|---|---|
| 2 create client | `0xffffffff808fdaf0` (`decomp_ipmi/ipmicmd_808fdaf0.c`) | None found. Searched the 366-line decompile for every `td_ucred`/`p_ucred` dereference and every call into `0xffffffff80811xxx`/`80812xxx`; no hits. **[read by search, not line by line]** |
| 3 destroy client | `0xffffffff80c7f990` → `0xffffffff80c7eae0` | None found, same search. **[read by search]** Object lookup `0xffffffff80817270` accepts the ID only if the object's owner pid equals the caller's pid (`piVar2[4] == p_pid`); that is ownership, not privilege. **[read]** |
| 0x400 connect | `0xffffffff8059de50` | One check, in callee `0xffffffff8059f4a0` (the kernel's own string names it `checkServerConfig`), called at line 277 only inside `if (local_100 != 0)`, i.e. only when a server with the requested name was found. **[read]** |
| 0x520 disconnect | `0xffffffff804a24e0` | None found, same search over 580 lines. **[read by search]** |

`checkServerConfig` `0xffffffff8059f4a0` **[read]**:

```c
if (caller_pid != server->pid /* +0x10 */) {
    if (FUN_808119c0(td_ucred) != 0 && (server[0x7e] & 4) == 0) return 0xd;   /* listed auth IDs need server flag 4 */
    if (FUN_80811680(td_ucred) == 0 && (server[0x7e] & 2) == 0) return 1;     /* no caps bit 62 needs server flag 2 */
}
```

So a caller without capability bit 62 can connect to another process's server only if that server was created with config flag 2. This limits *which servers* an ordinary process may connect to. It is not evaluated when no server of that name exists, which is the case BR-004 describes (connect to a name with no server, then disconnect / destroy). **[read; application to BR-004 inferred from the report's description]**

No jail (`cr_prison`) test and no process-type test was seen in any of the four functions or in the dispatcher. **[read by search]**

## 3. What was not established

- The setter of the waiver flag `[proc+0x3e8]+0x150`, and the code that fills the allowed range `+0xf0`/`+0xf8`.
- The bodies of `0xffffffff8023e4c0` and `0xffffffff802b79b0` (single `int3` in this image). Their return values are discarded by the dispatcher, so they cannot return an error to block a call, but I cannot say what they do when the global mode is 3 or 4.
- Any 14.22 userland library. The stub observation is from 13.60 `libkernel_web.sprx` only; no game-process libkernel was available for either version.
- Whether anything outside the kernel image (hypervisor, secure module) interposes on syscalls. Nothing in the dispatcher calls out for a decision.
- Line-by-line reading of the IPMI create/destroy/disconnect bodies for checks expressed without the known helpers (for example an inlined comparison on a field I did not recognise as a credential).
- Runtime confirmation from a real sandboxed app or the browser process on 14.22.

## 4. Effect on the reports

- **BR-001:** "Privileges required: not established" can be narrowed. From the 14.22 kernel code there is no privilege requirement for 601 commands 0x11 / 0x1e, and no dispatch-level filter on the number. The remaining unknowns are the userland ones in section 3 and the behaviour of the exception raise at the end of each call (section 2.1).
- **BR-004:** "Whether a sandboxed process can reach syscall 622 at all was not checked" can be replaced by: no dispatch-level filter; commands 2, 3, 0x400, 0x520 carry no dispatcher auth-ID gate; the connect-time `checkServerConfig` check is not on the no-server path.
- `sony_syscalls_review.md` lines 115–120 ("two things remain possible"): the first possibility (a per-process syscall filter outside the handler) is not supported by the dispatcher code. What exists instead is the number-independent caller-address check.
