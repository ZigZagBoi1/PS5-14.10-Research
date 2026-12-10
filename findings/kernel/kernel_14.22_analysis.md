# PS5 Kernel 14.22 — static analysis

Source: `V14.22/PS5_kernel_1422.elf` (47,651,880 bytes). LOCAL ONLY, per workspace rules.

All addresses are virtual addresses at the image's link base (`0xffffffff80210000`). Subtract that base to get a KASLR-independent offset. Nothing here was run on a console; every value is from static disassembly (capstone). "Confirmed" means read directly from an instruction; "probable" means inferred.

The sections below were produced from disassembly before a decompiler was available. Ghidra 12.2 has since been installed at `M:\PS5\tools\ghidra_12.2_PUBLIC` (official GitHub release, SHA-256 verified), with the project at `V14.22/ghidra_proj/ps5_1422`. Decompiled C for 49 named functions is in `decomp/`; the labelling/decompile script and its address list are in `ghidra_scripts/` (`DecompKey.java`, `symbols.txt`). Function names are my labels, not symbols from the binary. Python helper scripts are in `scripts/`.

To decompile more functions, add lines to `ghidra_scripts/symbols.txt` and run:

```
M:\PS5\tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat M:\PS5\V14.22\ghidra_proj ps5_1422 -process PS5_kernel_1422.elf -noanalysis -scriptPath M:\PS5\V14.22\kernel_analysis\ghidra_scripts -postScript DecompKey.java M:\PS5\V14.22\kernel_analysis\ghidra_scripts\symbols.txt M:\PS5\V14.22\kernel_analysis\decomp
```

## 1. Dump validation

| Item | Finding |
|---|---|
| Container | ELF64 x86-64, `ET_EXEC`, OSABI FreeBSD, entry `0xffffffff8045a6c0`. 5 program headers, no section table. |
| Segments | text R-X `0xffffffff80210000` size 0xce0000; rodata R-- `0xffffffff80ef0000` size 0xda5000; data RW- `0xffffffff81c95000` filesz 0x12dcc28, memsz 0x23dd040 (bss ends `0xffffffff84072040`). |
| Text present | Yes. 3 of 3296 text pages are all-zero. The entry point decodes as the normal FreeBSD `btext` prologue. This is not an execute-only-blanked dump. |
| Encryption | None; entropy is ordinary for code and data. |
| Relocation | `PT_DYNAMIC` present, 70,064 `R_X86_64_RELATIVE` entries at `0xffffffff80ef0030`. Sampled targets already hold `addend` at the link base, so the image is laid out at slide 0. |
| Live state | Very little. About 170 heap-looking pointers in the whole data segment against ~38,000 image pointers. Runtime globals (`allproc`, `rootvnode`) live in bss and have no file contents. Treat it as a static image, not a live snapshot. |
| Symbols | None. `DT_SYMTAB` points at a single null entry and `DT_STRSZ` is 1. |
| Build | `r230580/releases/14.22 Oct 27 2026 02:17:44`, build tree `W:/Build/J04018345/`. |

## 2. Strings

147,548 strings of 5+ characters. Keyword hits:

- `copyin` / `copyout`: 19, including `copyout tried reading .text pid=0x%x thd=0x%x k=0x%lx sz=0x%lx` at `0xffffffff815c2069` (a guard against copying kernel text out to userland).
- `setsockopt`: `kern_setsockopt called with bad valseg`, `setsockopt`.
- `ip6_`: 13, including `ip6_ctloutput: mbuf limit hit`, `ip6_clearpktopts: invalid argument`, `ip6_sooptmcopyin`.
- `in6_pktinfo`: no string.
- `NPTXO`: 33, `hv_*` / hypercall: 35.

## 3. Syscall table

| Item | Value | Status |
|---|---|---|
| `sysent[]` (native) | `0xffffffff810aa950`, 735 entries, 0x30 bytes each | confirmed |
| second table | `0xffffffff810a20c0`, 677 entries. Its name table uses `compat.` prefixes, so this is the compatibility (PS4-ABI) table | confirmed |
| `syscallnames[]` (native) | `0xffffffff8278c280`, 735 string pointers | confirmed |
| `syscallnames[]` (compat) | `0xffffffff82e2f7c0`, 677 string pointers | confirmed |
| entry layout | `+0x00` narg (u32), `+0x08` handler pointer | confirmed |
| `nosys` thunk | `0xffffffff8046daf0` (239 slots) | confirmed |

Handler pointers go to 8-byte `jmp` thunks, not to the functions themselves. Resolved targets:

| # | Syscall | Thunk | Function |
|---|---|---|---|
| 1 | exit | `0xffffffff8046db80` | `0xffffffff80e12ff0` |
| 3 | read | `0xffffffff8046db90` | `0xffffffff806f5030` |
| 4 | write | `0xffffffff8046db98` | `0xffffffff806f5590` |
| 5 | open | `0xffffffff8046dba0` | `0xffffffff80b06de0` |
| 20 | getpid | `0xffffffff8046d698` | `0xffffffff804b0a30` |
| 23 | setuid | `0xffffffff8046d6f8` | `0xffffffff804b1140` |
| 24 | getuid | `0xffffffff8046d6c0` | `0xffffffff804b0cb0` |
| 54 | ioctl | `0xffffffff8046dc48` | `0xffffffff806f5f70` |
| 97 | socket | `0xffffffff8046dcd0` | `0xffffffff80738910` |
| 105 | setsockopt | `0xffffffff8046dd08` | `0xffffffff8073bb50` |
| 118 | getsockopt | `0xffffffff8046dd38` | `0xffffffff8073bc60` |
| 202 | sysctl | `0xffffffff8046ddf0` | `0xffffffff807611f0` |
| 477 | mmap | `0xffffffff8046e010` | `0xffffffff80cdfef0` |

`jail` (338), `jail_attach` (436) and `jail_set` (507) are `nosys`.

## 4. Globals

| Symbol | Address | How found | Status |
|---|---|---|---|
| `allproc` | `0xffffffff837c9ea0` | zeroed in `procinit` (`0xffffffff807446e0`) right after the `"allproc"` sx-lock init | confirmed |
| `allproc_lock` | `0xffffffff837c9e80` | `sx_init(…, "allproc")` | confirmed |
| `proctree_lock` | `0xffffffff837c9e60` | `sx_init(…, "proctree")` | confirmed |
| `zombproc` | `0xffffffff837c9e28` | second list zeroed in `procinit` | probable |
| `pidhashtbl` | `0xffffffff837c9e38` | first `hashinit` result in `procinit` | probable |
| `prison0` | `0xffffffff82e36fe0` | `jailed()` at `0xffffffff80e158e0`: `cmp [rdi+0x30], &X; setne al`; 20 code references | confirmed |
| `rootvnode` | `0xffffffff8404b510` | out-pointer of the `VFS_ROOT` call in the function that panics `"Cannot find root vnode"` (`0xffffffff80ebbc30`) | confirmed |
| `mountlist` | `0xffffffff81d28f40` | first argument source in the same function | probable |
| `__stack_chk_guard` | `0xffffffff83b5c310` | loaded into every canary slot | confirmed |

## 5. Struct offsets

| Field | Offset | Evidence | Status |
|---|---|---|---|
| `thread.td_proc` | 0x08 | `sys_getpid` | confirmed |
| `thread.td_ucred` | 0x140 | `sys_getuid` | confirmed |
| `thread.td_retval` | 0x408 | `sys_getpid` | confirmed |
| `proc.p_pid` | 0xbc | `sys_getpid`: `movsxd rax, [rax+0xbc]` | confirmed |
| `proc.p_ucred` | 0x40 | `sys_getsid` passes `[p+0x40]` to the cred check | confirmed |
| `proc.p_fd` | 0x48 | `[curproc+0x48]` then lock at `+0x40`, vnode at `+0x08` | confirmed |
| `proc.p_pptr` | 0xe0 | `sys_getppid` | confirmed |
| `proc.p_mtx` | 0x148 | lock taken in `getppid` / `getsid` | confirmed |
| `proc.p_pgrp` | 0xb38 | `sys_getsid` | probable |
| `ucred.cr_uid` | 0x04 | `sys_geteuid` | confirmed |
| `ucred.cr_ruid` | 0x08 | `sys_getuid` | confirmed |
| `ucred.cr_prison` | 0x30 | `jailed()` | confirmed |
| `ucred.cr_sceAuthId` | 0x58 | 34 sites compare `[reg+0x58]` with a `0x48…` 64-bit constant | confirmed |
| `ucred.cr_sceCaps[0]` | 0x60 | capability-bit helper at `0xffffffff80811680` (508 callers) tests bit 62 of `[rdi+0x60]` | confirmed |
| `ucred.cr_sceCaps[1]` | 0x68 | helpers test bits 63 and 57 of `[rdi+0x68]` | confirmed |
| `ucred.cr_sceAttr` byte | 0x83 | helper tests bit 7 of `[rdi+0x83]` | confirmed |
| `inpcb.in6p_outputopts` | 0x120 | `ip6_pcbopt` | confirmed |

## 6. IPv6 setsockopt path

| Function | Address |
|---|---|
| `sys_setsockopt` | `0xffffffff8073bb50` |
| `sooptcopyin` | `0xffffffff807140b0` |
| `copyin` | `0xffffffff80460eb0` |
| `ip6_ctloutput` | `0xffffffff80840130` |
| `ip6_pcbopt` | `0xffffffff80841110` |
| `ip6_clearpktopts` | `0xffffffff808413f0` |
| `ip6_setpktopt` | `0xffffffff808419e0` |
| `malloc` / `free` | `0xffffffff80e34bd0` / `0xffffffff80e34e80` |

Full listing of `0xffffffff80840130`–`0xffffffff80841680`: `ip6_ctloutput_disasm.txt`.

What the code does:

- **There is no `cmp …, 0xC0` (192) bounds check anywhere in this path.** The only `0xc0` is `cmp dword [rbx+0xc0], 0`, a struct field read.
- `struct ip6_pktopts` is allocated as **0xd0 bytes** (`mov edi, 0xd0; call malloc` in `ip6_pcbopt`), then zeroed with the same size.
- Sticky options (35, 46, 48–51) are copied into a 0x800-byte stack buffer through `sooptcopyin(sopt, buf, 0x800, 0)`. `sooptcopyin` clamps the length to the buffer size before `copyin`, so the copy cannot exceed the buffer. The frame has a stack canary.
- Option 25 (`IPV6_2292PKTOPTIONS`) rejects `valsize` above a limit derived from a global (`0xffffffff83735044`, shifted left 9) with `"mbuf limit hit"` / errno 0x37.
- `ip6_setpktopt` has the usual per-option length checks: 0x14 for `in6_pktinfo`, 4 for integer options, `sa_len == 0x1c` for next-hop, and range checks on the integer values.
- Integer options (`optlen == 4` paths) check the length before reading.

This matches stock FreeBSD structure. I did not find a missing check in the parts read, but I did not trace every option handler to the end, the multicast options (9–13, 74, 80–85) or the `getsockopt` side.

**About the existing `diffs/13.60_vs_14.22.md`:** its "17 occurrences of `cmp reg, 0xC0`" are raw byte-pattern matches over the whole file, not instructions in the IPv6 code. None of the listed offsets fall inside `ip6_ctloutput`. That section should not be read as "Sony added bounds checks".

## 7. Hypercall interface

42 `vmmcall` byte matches in text. 41 are real stubs in one cluster, `0xffffffff80e42a30`–`0xffffffff80e43cb9`; the other (`0xffffffff806581c2`) has no hypercall number loaded before it and is not a stub.

IDs used by the kernel: 4–13, 15, 16, 18–21, 27–32, 38–40, 43–46. This agrees with the table in `hv_analysis/hv_14.22_analysis.md` §4 line by line, including the three trace calls (38–40) that the hypervisor names but answers with "unknown". IDs the hypervisor implements but the kernel never calls: 14, 22, 23, 25, 26.

## 8. Other versions

| File | Usable? |
|---|---|
| `V13.60/kernel_1360_live.bin` | Partly. Raw 48 MiB memory dump, build `r229358/releases/13.60 Jul 17 2026 02:16:29`. Rodata and data are readable; **kernel text is not** (no code patterns, entropy 8.0 where text should be). |
| `V14.00/extracted/kernel_14.00_decrypted.bin`, `kernel.bin` | No. Entropy 8.0 throughout, no ELF header, no strings. Despite the name it is still encrypted or compressed. |
| V14.10, V14.20 | PUP only, not extracted. |

So a function-level diff is not possible yet: 14.22 is the only kernel in the workspace with readable code. What can be compared is data:

- **Syscall table 13.60 vs 14.22:** both have the 735-entry and the 677-entry table. For the 735-entry table the argument counts and the implemented/unimplemented status are identical for every slot. No syscall was added or removed.
- The thunk for `exit` sits at text offset 0x2657f0 in 13.60 (using the `ktext` base recorded in the old diff) and 0x25db80 in 14.22, so early text shifted by about 0x7c70. Offsets do not carry over unchanged.

## 9. Not done

- Whole-kernel decompilation. Only the 49 functions in `decomp/` are decompiled; Ghidra's full auto-analysis log is `ghidra_full_analysis.log`.
- Struct offsets for 13.60 to compare against §5 (needs readable 13.60 text, or a data-only method).
- WebKit-sandbox syscall filter, allocator zones, and names for the individual auth-check helpers in §11.
- `getsockopt` side of `ip6_ctloutput`.

## 10. Deeper pass: rest of the IPv6 setsockopt options

Read from the Ghidra decompilation (`decomp/ip6_ctloutput.c`; the multicast code is inlined into it at `0xffffffff80b10…`).

| Option | What the code checks |
|---|---|
| 25 `IPV6_2292PKTOPTIONS` | size limit, then mbuf copy-in; the pcb write lock (`inp+0x180`) is held across the call that replaces `in6p_outputopts`, then the mbuf is freed. The lock that the historic race on this option depended on being absent is present. |
| 9–11 multicast if / hops / loop | exactly 4 bytes copied in. |
| 12, 13, 80–83 join / leave group | fixed-size copy-in (0x14 for `ipv6_mreq`, larger for the `group_req` forms), address family and length bytes must both be 0x1c, interface index checked against the global limit at `0xffffffff837776e0`. |
| 74 `IPV6_MSFILTER` | 0x98-byte header copied in; **source count above 0x80 is rejected (errno 0x37)** before `malloc(count << 7)`, so the allocation is at most 16 KiB and cannot overflow; each source entry is validated (length and family 0x1c) and the buffer is freed on every exit path I followed. |
| 84, 85 block / unblock source | 0x108 bytes copied in, same family and index checks. |

Nothing missing in what was read. Not read: the `getsockopt` side, and the helper functions called from the multicast code (`0xffffffff80b0e060`, `…b0e9a0`, `…b0ec10`, `…b11480`).

## 11. Sony credential checks

A cluster of small leaf functions at `0xffffffff80811680`–`0xffffffff80811f60` takes a `ucred*` and tests the auth ID or capability bits. Names are not in the binary; they are identified here by what they test.

| Address | Callers | Test |
|---|---|---|
| `0xffffffff80811680` | 508 | `cr_sceCaps[0]` bit 62 |
| `0xffffffff808116a0` | 3 | `cr_sceCaps[0]` bit 61 |
| `0xffffffff808116c0` | 3 | `cr_sceCaps[0]` bit 60 |
| `0xffffffff80811e60` | 6 | `cr_sceCaps[1]` bit 63 |
| `0xffffffff80811e40` | 3 | `cr_sceCaps[1]` bit 57 |
| `0xffffffff80811da0` | 7 | attribute byte `+0x83` bit 7 |
| `0xffffffff80811800` | 67 | auth ID == `0x4800000000000007` |
| `0xffffffff80811730` | 63 | auth ID == `0x4800000000000006` |
| `0xffffffff808116e0` | 42 | auth ID masked with `0xff0f000000000000` equals `0x4800…` (any system-class ID) |
| `0xffffffff80811750` | 23 | auth ID == `0x4800000000000036` |
| `0xffffffff80811790` | 17 | auth ID == `0x4800000000000021` or `…2d` |

Correction: an earlier version of this table listed `0xffffffff804bbae0` (93 callers) as "returns `cr_sceAuthId`". That was wrong. It reads offset 0x58 of its argument, but the argument is a device object, not a credential: matching against FreeBSD identifies it as `device_get_nameunit`, next to `device_get_softc` (`0xffffffff804baa20`, the 682-caller function also noted earlier). The credential helpers are only the ones in the `0xffffffff808116xx`–`…811fxx` cluster.

About 25 more single-ID comparisons follow the same shape (IDs `…0015`, `…001e`, `…001f`, `…100f`–`…1030`, `0x4800100000000001`, `0x4800800000000024`, and others). The bit-62 helper is by far the most used gate in the kernel.

## 12. Native syscall table, named

Full table: `sysent_14.22.csv` (number, name, arg count, thunk, resolved function).

- 458 of 735 slots are implemented; 184 of those are Sony additions (numbers 532 and up). (An earlier version said 496: 38 slots point at two further stubs, `0xffffffff80b0c850` and `0xffffffff80b0c840`, that just jump to `nosys`. Those cover the SysV IPC calls, POSIX message queues, NFS and the loadable-module placeholders, none of which exist here.)
- Sony additions include `regmgr_call` (532), `jitshm_create` / `jitshm_alias` (533, 534), `mdbg_call` (573), `get_authinfo` (587), the `dynlib_*` family (589–599, 608, 649, 656, 659, 660, 672), `sandbox_path` (600), `mdbg_service` (601), `ipmimgr_call` (622), `mmap_dmem` (628), `blockpool_*` (653–657, 673), `aio_*` (661–670).
- `jail`, `jail_attach`, `jail_set` are unimplemented.

## 13. Hardening inventory

| Mechanism | Evidence |
|---|---|
| Stack canaries | 13,366 references to `__stack_chk_guard` across about 26,000 functions. |
| Indirect-call CFI | 6,461 range checks of the form `sub; ror reg,3; cmp; ja` in front of indirect calls; targets must be entries in 8-byte jump tables. 57 jump-table regions, 9,761 entries, starting at `0xffffffff80464f90`. Syscall handlers are entries in one of these tables, which is why `sysent` points at thunks. |
| Thunk padding | every thunk is `jmp rel32` followed by `int3` bytes. |
| `copyin` guards | rejects a kernel destination that overlaps the current stack frame, rejects user ranges that wrap or exceed `0x800000000000`, checks a per-thread flag at `td_proc+0x591`, and installs a fault handler at `pcb+0x108`. |
| `copyout` text guard | string `copyout tried reading .text …` is present; I did not find its code reference with a direct xref, so where it is enforced is not established. |
| SMAP toggles | 17 `stac` / 46 `clac` byte matches in text (upper bound; byte matches, not verified instructions). |
| Speculation barriers | 12 `lfence` byte matches. No `endbr64` (no IBT). |
| Hypervisor-enforced | CR0/CR4/EFER pinning, execute-only text and NPT protections are on the hypervisor side; see `hv_analysis/hv_14.22_analysis.md` §6. |

## 14. Function naming coverage

The binary has no symbols, so names were recovered from what the kernel itself contains and by matching against three FreeBSD kernels that have symbols. Everything is in `function_map_14.22.csv` (one row per function: address, size, name, how the name was obtained, source file, module, all evidence) and has been applied to the Ghidra project as function names and plate comments.

Ghidra found 26,322 functions. **8,217 (31%) now have a name, covering 42% of the code by size.** About 18,100 do not. 4,004 functions (17% of the code) are identified as stock FreeBSD code; the CSV has a `stock_freebsd` column.

| Basis | Functions | Reliability |
|---|---|---|
| FreeBSD match, strong | 2,003 | Two or more of the three reference kernels agree, or one agrees on several independent strings. Probably right. |
| FreeBSD match, medium | 520 | One reference, one string or two call-order votes. A lead. |
| FreeBSD match, weak (`maybe_…`) | 472 | One call-order vote, or the references disagree. A hint only. |
| function-name argument | 1,359 | The function passes one unique identifier string alongside a `%s`-style format, the pattern `__func__` produces. Where a strong FreeBSD match also exists the two agree 117 times out of 129. |
| lone identifier (`ref_…`) | 874 | The function references exactly one unique identifier string and nothing confirms it is its own name. Often a lock, thread or event name. Read as "the function that uses X". |
| driver | 695 | Device-driver method tables for 179 drivers. `_probe`, `_attach`, `_detach` by position and frequency; other methods numbered. Constructed names. |
| `sysent` | 444 | Real names from the kernel's two syscall name tables. |
| `cdevsw` | 426 | Device switch tables for 146 devices: `<device>_open`, `_ioctl`, `_read`, … The role is certain; the spelling is constructed. |
| message prefix | 409 | The function prints messages starting with a function name and no FreeBSD match overrides it. See the note below. |
| sysctl | 289 | Handlers of 1,290 sysctl nodes, named after the node. |
| `vfsops` | 102 | Operation tables of 15 filesystems, assuming the stock FreeBSD slot order. Constructed names. |
| manual | 140 | Functions read and named by hand in earlier passes. |

### FreeBSD matching

References: `boot/kernel/kernel` from the official 9.0-, 10.0- and 11.0-RELEASE amd64 `kernel.txz` packages (each SHA-256 checked against its release manifest), with 22,731, 27,170 and 31,582 named functions. They are in `M:\PS5	oolsreebsd9`, `freebsd10` and `freebsd11`. They were parsed, not run.

The kernels are compiled differently from the PS5 one, so byte-level signature matching does not work. Each reference was matched in three steps:

1. **Unique strings.** If a string is referenced by exactly one function in each kernel, those two functions are paired.
2. **Same name.** Where the PS5 kernel reports a function's own name and the reference has exactly one function of that name.
3. **Call order.** For an already matched pair, the two functions' lists of direct calls are aligned on the callees already matched, and unmatched callees in equal-length gaps are paired. Early rounds need two independent votes; later rounds accept one and are marked weak.

| Reference | Functions matched |
|---|---|
| 9.0 | 1,911 |
| 10.0 | 2,609 |
| 11.0 | 3,120 |

The three results were then combined per PS5 function: 1,668 got the same name from all three references, 720 from two with the third silent, 112 from two against one, 765 from a single reference, and 46 had no agreement. 11.0 matches best, so the PS5 base is closer to 11 than the `r230580` build string suggests. Adding 9.0 and 10.0 produced few new names (about 160) but raised confidence on the ones already found.

Note on the message-prefix names: where a function with a strong FreeBSD match also prints a `name:` prefix, the two agree 213 times and disagree 88 times. In the disagreements the FreeBSD name is the more likely one, because stock FreeBSD helpers often print the name of the public function they serve. Those 301 were given the FreeBSD name. The 409 left under "message prefix" are mostly Sony code with no FreeBSD counterpart, where that check is not available, so expect some of them to be the name of a caller.

Source files: 828 functions reference a string containing their source path; 1,808 more lie between two functions attributed to the same file. 201 distinct source files appear.

Attack-surface tables that fall out of this:

- Device ioctl handlers: 132 of the 146 devices have one. Search the CSV for `_ioctl` in the name or evidence columns.
- 15 filesystems with their mount and unmount entry points.
- 1,290 sysctl nodes with handler addresses.

### BSim (structural matching)

The FreeBSD 11.0 kernel was analysed in a second Ghidra project (`M:\PS5\tools\ghidra_ref`) and its function signatures loaded into a local BSim database (`M:\PS5\tools\bsim\fbsd`). Every PS5 function of 16 bytes or more was queried (`BsimBatchQuery.java`; raw results in `bsim_matches_raw.csv`).

Only 3,450 PS5 functions had any match at similarity 0.7 or above. Checked against the 2,275 functions with a strong string-based FreeBSD name, BSim found a match for 469 (21%). Sony's compiler settings change the code shape enough that most stock functions do not match structurally. Precision depends on BSim's significance score: 95% correct at significance 40 or more, about 83% between 20 and 40, and near chance below 20 even at similarity 0.95 (small functions look alike).

Matches below significance 20 were discarded. Of the rest, 454 confirmed a name already assigned, 298 new names were accepted at significance 40 or more, 288 at 20–40 were added with a `maybe_` prefix, and 128 that disagreed with an existing name were recorded as evidence only.

Still unnamed: about 18,100 functions (69% by count, 58% by size). String, call-order and structural matching have all been tried against FreeBSD and are at their limit here; it only reaches functions that use a distinctive string or are called from one that does. Going further needs different methods, none done: structural matching on control-flow shape (Ghidra BSim or a graph matcher) against the same three kernels, and mining the kernel's vnode-operation, protocol-switch and file-operation tables the way the device tables were used. Sony's own code beyond what strings reveal can only be named by reading it.
