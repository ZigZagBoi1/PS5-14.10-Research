# PS5 kernel 14.22: device ioctl review, pass 3 (rest of the triage list)

Source: `V14.22/PS5_kernel_1422.elf`, link base `0xffffffff80210000`. LOCAL ONLY. Static code review only; nothing was run. By instruction this file contains no trigger code and no assessment of exploitability.

Scope: what `agent_ioctl_pass2.md` section 5 left open: the remaining triage-list handlers (`cloudsd2`, `bar`, `pup_update`, `npdrm`, `a53io`, `a53mm`, `kmbp`, `bdemu`, `sshot`, `luke`, `icc_configuration`, `icc_indicator`), the two `hdmi` commands that do not decompile, the two `av_control` callees, and `gvmlog` command `0xc010ba15`. Nothing from `ioctl_review.md` or pass 2 is repeated.

New decompiles: `decomp_ioctl_p3/` (116 functions; symbol lists `symbols_p3a.txt`, `symbols_p3b.txt`, `symbols_p3c.txt` in the same folder). `hdmi` `0xffffffff806c0330` and `0xffffffff806c0890` still fail in Ghidra and were read in disassembly.

Marking: **read** = seen in decompiled text; "disassembly" is added where the machine code was also read. **inferred** = concluded from names, strings or structure.

## 1. How reachability was established

Two facts were collected per device, both read in disassembly:

- **Open routine.** Function pointers in `cdevsw` point at CFI jump thunks in `0xffffffff8046xxxx`, not at the handlers, which is why a search for the handler address finds nothing. Resolving the thunks gives the `cdevsw` and its `d_open`.
- **Node mode.** The fifth argument (`r8d`) of the `make_dev` call (`0xffffffff808eb880`) that registers the `cdevsw`; uid and gid are 0 in every call read.

Not established: devfs rulesets and sandbox path rules. A node with mode 0666 and no check in open may still be invisible to a sandboxed process. "Ordinary process" below means "nothing in the driver or the node mode stops it".

Credential helpers (read, disassembly; all test `ucred + 0x58`, the auth ID, or `ucred + 0x60`):

| Helper | Test |
|---|---|
| `0xffffffff80811680` | bit 62 of `ucred + 0x60` |
| `0xffffffff80811840` | auth ID `== 0x4800000000000010` (kernel message: "not shell_core process") |
| `0xffffffff80811820` | auth ID `== 0x480000000000000f` |
| `0xffffffff808116e0` | `(authid & 0xff0f000000000000) + 0xb7ff000000000000` has no bits above bit 48 |
| `0xffffffff80811e70` | auth ID in a fixed list of `0x48000000000000xx` / `0x4801…` / `0x3800100000000001` values |
| `0xffffffff80d2f990` | global `0xffffffff81b1be0c == 4` (a platform mode, not a credential) |

### Device table

| Device | Node mode | Open routine | Open check (read) | Check at ioctl entry (read) |
|---|---|---|---|---|
| `a53mm` | 0777 | `0xffffffff80a338d0` | No credential check. Succeeds only if the calling PID already has an a53mm context in the list at `0xffffffff83cb8438`; otherwise 0x10 | None. Seven commands additionally require `0xffffffff80cf4b80` (platform test); the rest do not |
| `luke` | 0666 | `0xffffffff80cd6730` | None; allocates 0x70 bytes of per-open data | None. Only `0xc0088e2a` tests bit 62 |
| `hmd_cmd` | 0666 | `0xffffffff80c18ed0` | None (pass 2) | None (pass 2) |
| `gvmlog` | 0666 | `0xffffffff809d3870` | Platform gates (pass 2) | Module state, VM ID < 16 (pass 2) |
| `dbggc`, `dbggc_wfdebug` | 0666 | pass 2 | `dbggc_wfdebug`: auth ID `0x4800000000010003` (pass 2) | pass 2 |
| `bdemu` | 0600 | none (`d_open` is null) | None | None; only `arg[0] == 0` |
| `kmbp` | 0600 | `0xffffffff805e6700` | None (returns 0) | Every command requires `0xffffffff80d2f990` |
| `a53io` | 0600 | `0xffffffff807c4cf0` | None (returns 0) | Every named command requires one of five auth-ID tests (`…8117c0`, `…811790`, `…8116e0`, `…811f60`, `…811a50`); the default path requires `0xffffffff80be3e40` or `0xffffffff80d2f990` |
| `hdmi` | 0600 | `0xffffffff80d82230` | None (returns 0) | Driver state only (pass 2) |
| `pup_update` | 0700 | `0xffffffff805250a0` | `0xffffffff80811e70`; single open | None |
| `cloudsd2` | 0600 | `0xffffffff808acce0` | `0xffffffff80811840`; single open | Same test again, then per-open data |
| `npdrm` | 0600 | `0xffffffff80b7f640` | `…811840` or `…811820` | Same; `…811820` callers are limited to `0xc0344e18` |
| `sshot` | 0600 | `0xffffffff808927f0` | `0xffffffff80811820`; single open | Per-open data, "already running" flag |
| `bar` | 0600 | `0xffffffff80eb66e0` | bit 62 | None |
| `av_control` | 0600 | `0xffffffff80682840` | bit 62 | None (pass 2) |
| `icc_configuration` | 0600 | `0xffffffff8086cbb0` | bit 62 | None |
| `icc_indicator` | 0600 | `0xffffffff8064e1a0` | bit 62 | None |
| `diag` | 0600 | `0xffffffff80bd8440` | `0xffffffff808116e0` | pass 2 |

`cloudsd2`, `npdrm`, `sshot`, `pup_update` require a system auth ID at open and got correspondingly less time.

## 2. Result

Three defects and six hardening items.

| ID | Device | Function | Defect | Class | Who can reach it |
|---|---|---|---|---|---|
| P3-1 | `luke` | `sceCameraDevGetAttributeSingle` `0xffffffff804e4e60`, from `luke_ioctl` cmd `0xc0388e1c` | Null pointer passed down when the caller's pointer is null; the error path dereferences it | Null-pointer dereference | Ordinary process (node 0666, no open check). Needs a camera present and a handle the caller opened |
| P3-2 | `bdemu` | `compiso_read_raw` `0xffffffff804ae240`, from `bdemu_ioctl` cmd `0xc4386d00` | Read length is not clamped to the 0x20000-byte buffer when the request runs past the end of the medium | Out-of-bounds write (missing length clamp) | uid 0 by node mode; no check in the driver. Lengths come from the image on the named provider |
| P3-3 | `pup_update` | `pup_update_ioctl` `0xffffffff80525300`, cmds `0xc0184402/03/04` | `address + length` wraps in the "fits in one page" test; the length is then sent to the secure module | Integer overflow in a bounds check | Holders of a `0xffffffff80811e70` auth ID only |
| P3-H1 | `a53mm` | `0xffffffff80a18db0` (cmd `0xc030ac02`), `0xffffffff80a19110` | Bitmap of 0x4000 bits indexed by a value bounded only by `0x5000000000 >> 21` | Missing index check | Any process with an a53mm context (node 0777) |
| P3-H2 | `luke` | `luke_ioctl` cmd `0xc0088e20` | Writes the camera registry record with no credential test; sibling `0xc0088e2a` requires bit 62 | Inconsistent authorisation | Ordinary process |
| P3-H3 | `cloudsd2` | `cloudsd_ioctl` cmd `0xc0304303` | Signature length returned by the secure module is checked against the caller's size only, then copied out of a 0x4000-byte buffer | Missing defensive bound | ShellCore auth ID only |
| P3-H4 | `a53io` | cmds `0x80186111`, `0x80186112` | 64-bit caller length passed to `malloc(M_WAITOK)` unbounded; callee uses the low 32 bits | Unbounded allocation, width mismatch | System auth IDs, node 0600 |
| P3-H5 | `gvmlog` | `0xffffffff809d4940` (cmd `0xc010ba15`) | VM ID taken from bits 44–47 of the caller's address, range size unchecked except for zero | Missing validation | As pass 2 (platform-gated open) |
| P3-H6 | `sshot` | `sshot_ioctl` `0xffffffff808929d0`, cmd `0xc4e09d03` | Pointer to the ioctl argument buffer stored in a global | Stale pointer retained | Auth ID `…0f` only |

## 3. Findings

### P3-1. `luke`: get-attribute with a null extended pointer

**Path.** `luke_ioctl` (`0xffffffff80cd6ef0`), command `0xc0388e1c` (0x38-byte argument), attribute type 2 → `sceCameraDevGetAttributeSingle` (`0xffffffff804e4e60`).

**Untrusted input.** In the ioctl argument: the attribute ID at `+4` and the caller's pointer at `+0x18`.

**Handler (read; disassembly `0xffffffff80cd85b5`–`0xffffffff80cd863d`).** A small struct is built on the stack for the callee. Its third field is the address of a kernel copy of the caller's data only when the pointer is non-null and the attribute is 0x20–0x22; otherwise it is set to null:

```
0xffffffff80cd85b5: mov rdi, qword ptr [r12 + 0x18]
0xffffffff80cd85ba: test rdi, rdi
0xffffffff80cd85bd: je 0xffffffff80cd8608
0xffffffff80cd85bf: add eax, -0x20
0xffffffff80cd85c2: cmp eax, 2
0xffffffff80cd85c5: ja 0xffffffff80cd8608
...
0xffffffff80cd8608: mov qword ptr [rbp - 0x9f0], 0
0xffffffff80cd8613: mov rax, qword ptr [r13 + 8]
...
0xffffffff80cd8629: lea rcx, [rbp - 0xa00]
0xffffffff80cd863d: call 0xffffffff804e4e60
```

**Callee (read; disassembly `0xffffffff804e4fba`–`0xffffffff804e500c`).** For attribute 0x20 it loads that field and hands it to the getter. The getter (`0xffffffff80ea77e0`) does test for null and returns `0x802e0000`. The caller treats that as a failure and prints the fields the getter was supposed to fill, through the same pointer:

```c
  case 0x20:
    lVar2 = *(long *)(param_4 + 4);
    iVar3 = FUN_ffffffff80ea77e0(param_1,*(undefined4 *)(param_3 + 4),lVar2,lVar4);
    if (iVar3 == 0) {
      return 0;
    }
    printf("[KE]%s::%d ERROR: ","sceCameraDevGetAttributeSingle",0x10c8);
    printf("sceCameraGetExpGain Failed : 0x%x exp:%d gain:%d\n",iVar3,*(undefined4 *)(lVar2 + 4),
           *(undefined4 *)(lVar2 + 8));
```

```
0xffffffff804e4fc9: mov rbx, qword ptr [rax + 0x10]
0xffffffff804e4fcd: mov rdx, rbx
0xffffffff804e4fd0: call 0xffffffff80ea77e0
0xffffffff804e4fd5: test eax, eax
0xffffffff804e4fd7: je 0xffffffff804e52c4
...
0xffffffff804e4ffa: mov edx, dword ptr [rbx + 4]
0xffffffff804e4ffd: mov ecx, dword ptr [rbx + 8]
```

With `rbx == 0` these are loads from addresses 4 and 8. The same pattern exists for attribute 0x21 (`0xffffffff804e5137`: loads from `rbx + 0xc`, `+4`, `+8`) and attribute 0x22 (`0xffffffff804e5197`: `mov edx, dword ptr [rbx]`) (read, disassembly).

**Missing check.** Neither the handler nor the callee rejects attributes 0x20–0x22 when the extended pointer is null; the callee's error path assumes the pointer is valid.

**Conditions before the faulting load (read).** The camera softc must be non-null (`param_1 == 0` returns early), and `FUN_ffffffff80d9f710(handle, pid)` must find a handle belonging to the calling PID (created by command `0xc0308e14`). That a camera must be attached for the softc to exist is inferred.

**Bug class.** Null-pointer dereference in kernel context.

**Suggested fix.** In `luke_ioctl`, return an error for attributes 0x20–0x22 when the pointer at `+0x18` is null. In the callee, do not read through the pointer on the failure path.

**Rejected neighbours (read).** The set path (`0xffffffff804e4320`) uses `copyin` for the same pointer because the handler always passes the "from user" flag as 1. The 8 bytes copied out for attribute 0x1e are always written by `0xffffffff80ea43b0` on success. The copy sizes for 0x20–0x22 come from a constant table (`0x10, 0x10, 0x18`) and fit the 0x78-byte stack area.

### P3-2. `bdemu`: `compiso_read_raw` does not clamp the read length at end of medium

**Function.** `compiso_read_raw` at `0xffffffff804ae240`, called four times from `bdemu_ioctl` (`0xffffffff804abd90`, labelled `compiso_construct_metadata` in the label file) while handling command `0xc4386d00`.

**Buffer (read, disassembly).** One bio is used for all reads; its data buffer is a fixed 0x20000 bytes:

```
0xffffffff804ac2fb: mov edi, 0x20000
0xffffffff804ac300: mov edx, 0x102
0xffffffff804ac30b: call 0xffffffff80e34bd0
0xffffffff804ac310: mov qword ptr [r14 + 0x30], rax
```

**Length computation (read, disassembly).**

```c
  lVar2 = *(long *)(*(long *)(param_1 + 0x18) + 0x48);      /* provider media size */
  if (lVar2 < (long)(uVar6 - uVar4)) {
    lVar2 = lVar2 - lVar3;
  }
  else {
    lVar3 = (uVar6 - uVar4) - lVar3;
    lVar2 = 0x20000;
    if (lVar3 < 0x20000) {
      lVar2 = lVar3;
    }
  }
  *(long *)(param_4 + 0x4a) = lVar2;
  g_io_request(param_4);
```

```
0xffffffff804ae2d4: cmp rdi, rax
0xffffffff804ae2d7: jle 0xffffffff804ae2de
0xffffffff804ae2d9: sub rax, rcx
0xffffffff804ae2dc: jmp 0xffffffff804ae2f1
0xffffffff804ae2de: sub rdi, rcx
0xffffffff804ae2e1: mov eax, 0x20000
0xffffffff804ae2e6: cmp rdi, 0x20000
0xffffffff804ae2ed: cmovl rax, rdi
0xffffffff804ae2f1: mov rdi, rbx
0xffffffff804ae2f4: mov qword ptr [rbx + 0x128], rax
0xffffffff804ae2fb: call 0xffffffff80c56860
```

`rdi` is the sector-rounded end of the request, `rax` the media size, `rcx` the sector-rounded start. When the end is within the medium, the length is `min(end - start, 0x20000)`. When the end is past the medium, the length is `mediasize - start` and the jump at `0xffffffff804ae2dc` skips the clamp. That the field at `bio + 0x128` is the request length is inferred from the error message that prints it as "(0x%zx @ 0x%zx)" next to the offset, and from the caller's loop `while (lVar25 < *(long *)(lVar15 + 0x128))`.

**Untrusted input.** The third call (`0xffffffff804acbe6`) passes an offset and a size taken from the image header: offset = RI offset + header field `+0x14`, size = header field `+0x18` (both 32-bit, byte-swapped) (read):

```
0xffffffff804acbd6: add r13, r12
0xffffffff804acbd9: mov rdx, r14
0xffffffff804acbe3: mov rsi, r13
0xffffffff804acbe6: call 0xffffffff804ae240
```

The header checks before this point bound field `+0x10` (extent count, at most 0x1000) and compare `count*32 + 0x100 + field(+0x14)` with field `+0x1c`. Field `+0x18` is only tested for zero and for 32-bit wrap of `field(+0x14) + field(+0x18)` (read). The fourth call (`0xffffffff804ad10d`) repeats the read for the remainder with the same sources.

**Missing check.** The end-of-medium branch needs the same `min(…, 0x20000)`; and the header's size field is not validated against the media size.

**Consequence in the code (inferred).** The provider is asked to read `mediasize - start` bytes into a 0x20000-byte allocation. I did not read the provider's start routine or `g_io_request`; that nothing below splits or refuses the request is not established. A start beyond the medium gives a negative length by the same path.

**Bug class.** Heap out-of-bounds write through a missing length clamp; header field not validated.

**Suggested fix.** Compute `len = min(min(end, mediasize) - start, 0x20000)` and reject `start >= mediasize`; in the caller, reject a header whose offset plus size exceeds the media size.

**Entry checks (read).** The `cdevsw` has no open routine. The handler takes its own sx lock, sets a terminator at `arg + 0x437`, requires `arg[0] == 0`, and dispatches. No credential or platform test appears in the handler body. The node is created 0600. The provider is looked up by a name in the argument (`arg + 0x38`, with an optional `/dev/` prefix).

**Read and correct in the same handler.** The extent array is allocated as `count * 0x38 + 0x108` and the fill loop stops at the same `count` (read, disassembly `0xffffffff804ac8d4`).

### P3-3. `pup_update`: one-page test wraps

**Function.** `pup_update_ioctl` at `0xffffffff80525300`, commands `0xc0184402` ("decrypt_pup_header"), `0xc0184403`, `0xc0184404` (0x18-byte argument: a 16-bit or 32-bit selector, a user address, a length).

**Code (read; disassembly `0xffffffff8052546d`–`0xffffffff80525497`).**

```c
    uVar13 = uVar14 & 0xffffffffffffc000;
    uVar14 = ((uVar14 + uVar3) - uVar13) + 0x3fff >> 0xe;
    if (uVar14 != 1) {
      printf("ERROR: %s(%d) PUP:hdrPageNum:%d\n","decrypt_pup_header",0x278,uVar14);
      ...
    iVar8 = extract_and_hold_user(&local_c0,uVar13,*(undefined8 *)(*in_GS_OFFSET + 8));
    ...
    local_b0 = *(long *)(local_c0 + 0x30);
    ...
    local_a8 = uVar3;
```

```
0xffffffff8052546d: mov rsi, r14
0xffffffff80525470: add r14, r12
0xffffffff8052547e: and rsi, 0xffffffffffffc000
0xffffffff80525485: sub r14, rsi
0xffffffff80525488: add r14, 0x3fff
0xffffffff8052548f: shr r14, 0xe
0xffffffff80525493: cmp r14, 1
0xffffffff80525497: jne 0xffffffff80525cc8
```

Commands `…03` and `…04` use the same arithmetic with `and r13, 0xffffffffffffc000` / `cmp r13, 0x4000` (`0xffffffff8052570b`, `0xffffffff805258d8`).

**Untrusted input.** The address (`arg + 8`) and the 64-bit length (`arg + 0x10`).

**Missing check.** `address + length` is a 64-bit add with no carry test, and the length is never compared with the page size on its own. A length of `2^64 - k` with `k` smaller than the address's offset within its page makes the sum land inside the same page, so the test passes. One page is held (`extract_and_hold_user`, `0xffffffff80526230`, holds exactly 0x4000 bytes with read/write protection), and the mailbox message to the secure module carries that page's physical address and the unmodified 64-bit length.

**Consequence (inferred).** Whether the secure module trusts the length is outside this kernel image. The kernel-side guarantee "the length lies within the held page" does not hold.

A second observation in the same code (read): the message carries the page's base physical address, not base plus the in-page offset, although a non-zero offset passes the test.

**Bug class.** Integer overflow in a bounds check.

**Suggested fix.** Require `length <= 0x4000 - (address & 0x3fff)` before any addition.

**Entry checks (read).** Open requires `0xffffffff80811e70` and allows one open at a time. The handler takes the softc sx lock; no further test.

**Read and correct nearby.** `0xffffffff80842a60` (page-list builder for `0xc0184405`, `0xc0284406`, `0xc010440e`) computes its page count with the same unchecked add, but succeeds only if the run lengths sum to the full requested length, so a wrapped length fails there with cleanup; its run count is checked against the 0x4000-byte table (read). `0xc010440e` bounds its length to 1–0x7a120. `0xc010440c` copies exactly 0x1000 bytes into a 0x1000-byte allocation.

### P3-H1. `a53mm` command `0xc030ac02`: bitmap index not checked

**Functions.** `0xffffffff80a18db0` (reached from `a53mm_ioctl` `0xffffffff80a339c0` with no gate) and the bit-range setter `0xffffffff80a19110`.

**Code (read; disassembly `0xffffffff80a190c4`–`0xffffffff80a190e1`).**

```c
  if (((param_2 < 0x5000000000 && -1 < param_1) && (param_5 < 2)) &&
     ((((uint)param_4 | (uint)param_3) & 0x1fffff) == 0)) {
    ...
    iVar3 = FUN_ffffffff805cda20(uVar4,0,0,param_1,param_2,param_3,lVar5,0,&local_40);
    ...
          if (__ptr[6] != 0) {
            a53mm_80a19110(*(undefined8 *)(lVar5 + 0x3130),local_40 >> 0x15,
                           (int)(param_3 + local_40 >> 0x15) + -1);
          }
```

The bitmap at `context + 0x3130` is 0x800 bytes, 0x4000 bits (read, disassembly `0xffffffff80a3203a: mov edi, 0x800`). The setter writes whole 64-bit words between the two indices with no limit of its own (read).

**Untrusted input.** Search start, search end, length, alignment and a flag from the ioctl argument. The index is the offset the direct-memory allocator returns, shifted right by 21.

**Missing check.** The only bound on the returned offset is the search end `0x5000000000`, which is index 0x28000; the bitmap holds 0x4000. The admin command built just above masks the same value with `0x3fff`, so the code assumes offsets below 32 GiB without enforcing it.

**Status.** Hardening. The allocator (`0xffffffff805cc730`) rejects a length below 1 and returns offsets inside the pool; whether a pool extends past 32 GiB is not established (inferred that it does not). A length of zero, which would make the end index precede the start, is refused by the allocator (read).

**Suggested fix.** Reject `found_offset + length > 0x4000 << 21` before the bitmap update, or pass 32 GiB as the search limit.

### P3-H2. `luke` command `0xc0088e20`: registry write with no credential test

`luke_ioctl` handles two "set device info" commands. `0xc0088e2a` tests bit 62 of `ucred + 0x60` before calling `set_device_info_for_eve` (`0xffffffff80cd9990`). `0xc0088e20` copies 0x180 bytes from `user pointer + 0x158` and passes them to `0xffffffff80ba0fa0`, which stores them with `sceRegMgrSetBin` under key `0x1e010000` (string in the function: "SCE_REGMGR_ENT_KEY_CAMERA_camera_hw_info"), then overwrites the driver's cached copy at `0xffffffff82ac7978` (read). No credential test is made on that path. Sizes are fixed and in bounds. Whether the asymmetry is intended is not established. Suggested fix: apply the same test to both.

### P3-H3. `cloudsd2` command `0xc0304303`: returned signature length

```c
        if (iVar7 == 0 && local_138._4_4_ == 0) {
          iVar13 = -0x26;
          if ((uint)local_128 <= uVar2) {
            iVar13 = 0;
          }
        }
   ...
        iVar7 = FUN_ffffffff808ae280(local_150,*param_3,local_128 & 0xffffffff);
```

`local_128` is the length the secure module writes into the reply; `uVar2` is the caller's buffer size, which has no upper bound; `local_150` is a 0x4000-byte allocation; `0xffffffff808ae280` is a plain `copyout` wrapper (read, decompile only). A reply length above 0x4000 would copy past the allocation to the caller. Same shape as H7 in `ioctl_review.md`: reachable only if the secure module returns an inconsistent length. Suggested fix: also require the length to be at most 0x4000.

The other commands were read with no defect: header length at most 0x400, message length at most 0x8000 and a multiple of 16, all allocations `M_WAITOK | M_ZERO` (flags 0x102, disassembly), frees on every error path, the per-open sx lock released on every path.

### P3-H4. `a53io` commands `0x80186111` / `0x80186112`: unbounded allocation

```
0xffffffff807c4f1a: mov rdi, qword ptr [r12 + 8]
0xffffffff807c4f26: mov edx, 0x102
0xffffffff807c4f2b: call 0xffffffff80e34bd0
```

The allocation size is the caller's 64-bit length with no bound; the worker (`0xffffffff805ad310`, or `vsc_write_dram`) receives the same field truncated to 32 bits; the `copyout`/`copyin` uses the full 64 bits (read). Because the buffer is the larger of the two and zeroed, nothing is read or written out of bounds; the defect is the unbounded `M_WAITOK` request and the width mismatch. Suggested fix: bound the length and use one width.

### P3-H5. `gvmlog` command `0xc010ba15`

Resolves the open item in pass 2. The call site (disassembly `0xffffffff809d4153`) passes two arguments:

```
0xffffffff809d4153: mov rsi, qword ptr [rbp - 0x40]
0xffffffff809d4157: mov rdi, qword ptr [rsi]
0xffffffff809d415a: shr rdi, 0x2c
0xffffffff809d415e: and edi, 0xf
0xffffffff809d4161: call 0xffffffff809d4940
```

The callee (read):

```c
    uVar1 = param_2[1];
    if (uVar1 == 0) {
      gvmlog_9d2f90(2,"wrong range size \n");
    }
    else {
      uVar4 = *param_2 & 0xffffffffffe00000;
      iVar2 = FUN_ffffffff8094eff0(param_1,uVar4,uVar1);
```

Two points: the VM ID is bits 44–47 of the caller's address rather than the caller's own VM ID that the neighbouring commands use; and the size is checked only for zero (no alignment, no upper bound, no test that `start + size` does not wrap). `0xffffffff8094eff0` was not read, so whether it validates is unknown. Suggested fix: use the caller's VM ID and validate the range in the handler.

### P3-H6. `sshot` command `0xc4e09d03`: argument pointer stored in a global

```
0xffffffff80892cd3: mov qword ptr [rip + 0x323a3d6], rbx   ; -> 0xffffffff83acd0b0
```

(`_DAT_ffffffff83acd0b0 = param_3;` in the decompile.) `param_3` is the kernel's temporary copy of the ioctl argument, released when the ioctl returns. No other RIP-relative reference to `0xffffffff83acd0b0` exists in the text segment, so no reader was found; a reader that addresses it as an offset from the neighbouring structure at `0xffffffff83acd040` would not show up in that search (inferred: currently unused). Suggested fix: remove the store.

## 4. Read with no finding

- **`a53mm` `0xffffffff80a339c0`** (handler read in full). `0xc038ac06`: length at most 0x38 into a fully initialised 0x38-byte local. `0xc018ac0f`: copies `min(count, queued) * 0x28` bytes into a 0x3ffe8-byte `M_WAITOK` allocation; every producer of the queue count stops at 0x1999 entries, which is exactly 0x3ffe8 bytes (disassembly `0xffffffff809c9609`, `…9763`, `…9836`, `…9909`). `0xc018ac10`: size at most 0x18, callee zeroes 0x18. `0xc038ac14`: range checked against the process's window; `0xffffffff8079dd90` zeroes its 0x30-byte result first; names copied with `strlcpy(…, 0x20)`. `0xc004ac0d`: slot index masked to 0x1ff and matched on a 16-bit ID. `0xc018ac0e` / `0xc018ac15`: alignment, carry and window checks in `a53mm_lock_region_with_pid` / `a53mm_unlock_region_with_pid`. `0xc030ac03`: queue index below 3, count 1–0x1000000. The context pointer is used after the a53mm mutex is dropped in `0xc038ac14`, but contexts belong to the calling process itself.
- **`kmbp` `0xffffffff805e6720`**: slot index 0–0xff (1–0xff for `0xc0186b0b`) for a 0x40-byte-per-slot table; fixed 0x20-byte copies.
- **`a53io` `0xffffffff807c4d10`**: apart from P3-H4, callees take scalar arguments.
- **`bar` `0xffffffff80eb6710`**: length at most 0x200000; allocation `length + 0x3fff`, aligned start inside it; the physical-run scan never probes past the data; `copyout` returns only bytes that were copied in; sx lock released on every path.
- **`npdrm` `0xffffffff80b7f6c0`**, `0xffffffff80b80610`, `0xffffffff80b80880`: fixed-size copies into the 0x4000-byte global bounce buffers under the sx lock; reply counts clamped (0x14 entries, 0x4000 bytes); name fields copied with `strncpy(…, 0x24)`.
- **`icc_configuration` `0xffffffff8086cbd0`** (handler body only): lengths 1–0x400 for the two variable commands, matching the 0x404-byte argument; indices checked (`< 0x60`, `< 3`).
- **`icc_indicator` `0xffffffff8064e1c0`** (handler body only): `0x80019511` stores the mode byte in `0xffffffff8373b102` before testing it, but every use tests `< 3` first.
- **`luke`** besides P3-1 and P3-H2: register read/write (`0xc0468e02/03`) length below 15, and the length field at `softc + 0x1a4` is written only by the handler (searched `0xffffffff80ccc000`–`0xffffffff80cdb000`); `luke_mmap` (`0xffffffff80cd9210`) allows offsets up to 0x1ff0000 of a 0x2000000-byte mapped region, read-only; `0xffffffff80da2020` ring index wraps at 16; `sceCameraDevSetAttributeSingle`, `sceCameraDevSetAttribute`, `sceCameraDevOpen`, `sceCameraDevStart`, `sceCameraDevVideoSync`, `0xffffffff804e3e00` (get frame), `0xffffffff80da1af0`, `0xffffffff80da1d20`, `0xffffffff80da1ed0`, `0xffffffff80da2140`, `luke_read`, `set_device_info_for_eve` read with no defect; nested pointers in `0xc0108e26` are replaced by kernel copies.
- **`hdmi` `0xffffffff806c0330`** (`0xc01e8d02`) and **`0xffffffff806c0890`** (`0xc0068d09`), disassembly: argument words are mapped through an 8-entry value table (`1,2,4,3,7,6,5,8`) after a `<= 7` test; the three jump tables have nine entries each; the four 30-entry tables are indexed after `cmp …, 0x1e / jae`; the byte table at `0xffffffff817cde6c` after `< 0x22` and a bit-mask test.
- **`av_control` `0xffffffff808fe8d0`**: format IDs `< 3`, depths `< 4`, structure fields range-checked after `copyin`; register numbers are constants. **`0xffffffff80ec3a20`**: the 0x80-byte `copyin` goes to `rbp - 0xb0` and ends at the stack guard at `rbp - 0x30` (disassembly); the decompiler's 34-byte array is an artefact. Only the first 120 lines of this function were read.
- **`pup_update`**: see the end of P3-3.

## 5. Not reviewed

- **`sshot`**: only the open routine, the entry logic and the `0xc0709d01` / `0xc0709d02` branches. The `0xc4e09d03` trigger path (about 800 lines) and its callees (`0xffffffff80894ba0`, `…894c80`, `…8949e0`, `…895a60`, `…895ef0`, `…8951c0`, `…895340`, `…895960`) were not read.
- **`luke`**: `sceCameraDevSetConfig` (`0xffffffff804e1630`, 630 lines), `sceCameraDevClose`, `sceCameraDevStop`, `0xffffffff804e1390`, `0xffffffff804e10d0`, `0xffffffff80cd97c0`, `0xffffffff80cd9860`, `luke_write` (`0xffffffff80cd6a50`), `set_resume_request`, `ref_waitResumeCam`, `sceCameraOVGetAttribute` / `sceCameraOVSetAttribute`, all `sceCameraOVSet*` / `sceCameraProcConfig*` callees, the attribute getters other than `0xffffffff80ea77e0`, `…ea5600`, `…ea43b0`. What the shared region exposes to a read-only `mmap` (driver state lives at its start) was not examined.
- **`a53mm`**: the seven commands behind `0xffffffff80cf4b80` (`0xffffffff80cde1c0`, `…cdd470`, `…a19f30`, `…a19790`, `is_mapper_va_cdc430`, `is_mapper_pt_pa_cdcc00`, `0xffffffff8090c030`); `ref_add_va_area`, `priv_area_can_remove`, `0xffffffff8079dac0`, `0xffffffff8079d690`, `0xffffffff80daffa0` (ring submit), `0xffffffff80bf4d00`, `0xffffffff80cdd010`. `a53mmsys` (`0xffffffff80a34c70`, node 0777) was not on the list and was not read.
- **`bdemu`**: the anchor-scan arithmetic at the top of the loop, `0xffffffff804ad570` (teardown), `0xc4386d01` / `0xc4386d03` beyond a first reading, the kernel thread and CAM paths. For P3-2: the provider side of `g_io_request`.
- **`a53io`**: `0xffffffff80be3e60` (176 lines, default path), `0xffffffff805acee0`, `a53io_retrieve_telemetry_counters`, `vsc_read_dram` / `vsc_write_dram`.
- **`pup_update`**: `0xffffffff80524e10`, `0xffffffff80842fe0`, `0xffffffff805ab880`, the callees of `0xffffffff80525f40` / `0xffffffff80526100`.
- **`icc_configuration`** and **`icc_indicator`**: every per-command callee (`0xffffffff8086d3e0` … `0xffffffff8086dae0`, `0xffffffff8086c380`, `…c4f0`, `…c700`; `0xffffffff8064e780`, `…eae0`, `…ebb0`, `…ebc0`, `0xffffffff8064dd40`, `icc_indicator_get_dynamic_led`).
- **`gvmlog`**: `0xffffffff8094eff0`, `0xffffffff8094f0f0`, `gbase_set_log_aperture`, read and kqueue paths.
- **`av_control`**: the rest of `0xffffffff80ec3a20`, `ref_setup_pixelpll_k`, `0xffffffff8096b8e0`, `0xffffffff808004b0`, `0xffffffff8096bab0`.
- **`hdmi`**: the items pass 2 listed other than the two commands above.
- **`g_ctl`, `g_dev`, `usb`** (stock FreeBSD code on the triage list): not read.
- Devfs rulesets and sandbox path rules for every device. No two-thread reasoning beyond what is stated; in particular the `luke` global state (`0xffffffff82ac77cc` and neighbours) is updated under two different locks and was not analysed.
