# PS5 kernel 14.22: device ioctl review, pass 2 (per-command callees)

Source: `V14.22/PS5_kernel_1422.elf`, link base `0xffffffff80210000`. LOCAL ONLY. Static code review only; nothing was run. No trigger code and no exploitability assessment is included, by instruction.

Scope: the per-command functions behind the dispatch-only handlers named in the closing note of `ioctl_review.md`: `hmd_cmd`, `hdmi`, `diag`, `dbggc_wfdebug`, plus `dbggc`, `av_control` and `gvmlog`. Nothing in `ioctl_review.md` or `MASTER-FINDINGS.md` is repeated.

New decompiles are in `decomp_ioctl_new/` (286 functions; symbol lists `symbols_pass2.txt`, `symbols_pass2b.txt` to `symbols_pass2e.txt` in the same folder).

Each claim is marked:

- **read**: seen in the decompiled text; where it says "disassembly" the machine code was also read.
- **inferred**: a conclusion drawn from names, strings or structure, not read directly.

## 1. Result

Three defects and three hardening items. All are in debug or peripheral devices. For none of them have I established who may open the device node.

| ID | Device | Function | Defect | Class |
|---|---|---|---|---|
| P2-1 | `dbggc_wfdebug` (and `dbggc`) | `dbggc_wfdebug_copy_to_user` `0xffffffff80dc0480`, `dbggc_wfdebug_copy_from_user` `0xffffffff80dc0320` | Page-table lookup result used without checking for "not mapped"; no write-permission check; page not held | Missing validation of an address translation |
| P2-2 | `dbggc_wfdebug` | `0xffffffff80a96550` (cmd `0xc028b105`, read), `0xffffffff80a967b0` (cmd `0xc028b106`, write) | 32-bit wrap in `offset + 0x20 <= size` | Integer overflow in a bounds check |
| P2-3 | `hmd_cmd` | five command functions (table in 2.3) | Error return with the driver mutex still held | Missing unlock |
| P2-H1 | `gvmlog` | handler `0xffffffff809d3d30`, cmd `0xc010ba17`; callee `gbase_invalidate_tlb_range` `0xffffffff80bf4a60` | Caller's start/end passed through with no validation; a shift count of 64 in the callee | Missing range check |
| P2-H2 | `gvmlog` | `0xffffffff809d4690`, cmd `0xc010ba05` | In the wrapped case the second chunk is bounded by ring size, not by the write index | Logic error, stale data returned |
| P2-H3 | `dbggc_wfdebug` | eleven command functions (list in 2.6) | Act on a caller-supplied process ID without the "is debuggable" check their siblings make | Inconsistent authorisation check |

## 2. Findings

### P2-1. `dbggc_wfdebug` copy helpers: translation result not checked

**Functions.** `dbggc_wfdebug_copy_to_user` at `0xffffffff80dc0480` and `dbggc_wfdebug_copy_from_user` at `0xffffffff80dc0320`. They are the common path for almost every `dbggc_wfdebug` command that touches the debugged process's "trap memory area" (about 25 call sites in the functions I read).

**What they do (read).** Given a process ID, a user virtual address, a kernel buffer and a length, they check the address against a fixed window, find the process, walk its page tables by hand, and `memcpy` through the kernel's direct map:

```c
  if (((param_2 >> 0xf < 0x190001) || (0x40000 < param_2 - 0xc80008000)) ||
     (0x40000 < (param_2 - 0xc80008000) + param_4)) {
    ...  "Address range ... is not contained within wfdebug area"
  }
  else {
    lVar1 = pfind();
    ...
      for (; param_4 != 0; param_4 = param_4 - uVar3) {
        uVar4 = (ulong)((uint)param_2 & 0x3fff);
        uVar3 = 0x4000 - uVar4;
        if (param_4 < uVar3) {
          uVar3 = param_4;
        }
        lVar2 = FUN_ffffffff80afd680(*(long *)(lVar1 + 0x200) + 0x2e8,param_2 & 0xffffffffffffc000);
        memcpy(uVar4 + lVar2 +
               ((ulong)DAT_ffffffff83d89298 << 0x1e | (ulong)DAT_ffffffff83d89294 << 0x27 |
               0xffff800000000000),param_3,uVar3);
```

The lookup function `0xffffffff80afd680` returns 0 on every "not present" path (read):

```c
  uVar1 = *(ulong *)(*(long *)(param_1 + 0x20) + (ulong)((uint)(param_2 >> 0x27) & 0x1ff) * 8);
  if ((uVar1 & 0x50000000000001) != 0) {
    ...
        if ((uVar1 & 0x50000000000001) == 0) {
          return 0;
        }
    ...
  }
  return 0;
```

**Missing checks.**

1. **The return value is never compared with 0 (read, disassembly).** At `0xffffffff80dc0553` the call to `0xffffffff80afd680` is followed directly by the address arithmetic and, at `0xffffffff80dc058b`, the `memcpy`; there is no `test rax, rax`. If the page in the window is not mapped in the target process, the copy is made against direct-map address "physical 0 + offset in page". `copy_to_user` writes there; `copy_from_user` reads from there and several callers return that data to the ioctl caller.
2. **No permission bits are examined (read).** The lookup tests only the mask `0x50000000000001` at each level. The write/user bits of the final entry are never looked at, so `copy_to_user` writes through the direct map to a page that the process maps read-only.
3. **The page is not held (inferred).** The process lock is held (`pfind` returns it locked; it is released at `process + 0x148` after the loop) but I see no pmap lock and no page hold or wire around the walk and the copy, so another thread of the target can change the mapping between the walk and the `memcpy`.

**Untrusted input.** The process ID is the first 32-bit field of the ioctl argument in every caller. The virtual address is a per-process value read from the GPU-debug context (`context + 0x4f8`, `+0x528`, `+0x538`) plus a constant. I did not trace where those three fields are set, so I cannot say whether the ioctl caller chooses them; whichever way, whether the window `0xc80008000`–`0xc80048000` is mapped, and with what protection, is decided by the target process, not by the kernel.

**Bug class.** Use of an unchecked address translation; missing access-permission check on a user mapping; time-of-check/time-of-use on a mapping.

**Suggested fix.** Replace the hand-rolled walk with the standard facility for another process's memory (`proc_rwmem` / `vm_fault_quick_hold_pages` with the required protection), or at minimum: fail the copy when the lookup returns 0, require the write bit for `copy_to_user`, and hold the page across the copy.

**Entry checks.** Device open (`dbggc_wfdebug_open`, `0xffffffff8055c590`) requires the caller's credential field at `+0x58` to equal `0x4800000000010003` (read; `0xffffffff80811770`). Many, not all, callers first require `dbggc_wfdebug_cpu_process_is_debuggable` (see P2-H3).

### P2-2. `dbggc_wfdebug` GDS read/write: offset check wraps

**Functions.** `0xffffffff80a96550` (read eight words) and `0xffffffff80a967b0` (write eight words), dispatched from `dbggc_wfdebug_ioctl` for commands `0xc028b105` and `0xc028b106` (0x28-byte argument).

**Code (read; the compare was also read in the disassembly at `0xffffffff80a967fb`: `lea ecx,[rbx+0x20]` / `cmp ecx,[rbp-0x28]` / `ja`).**

```c
  uVar4 = param_1[1];
  if ((uVar4 & 0x1f) == 0) {
    lVar3 = dbggc_wfdebug_get_physical_gds_location(*param_1,&local_2c,&local_30);
    if ((int)lVar3 == 0) {
      lVar3 = 1;
      if (uVar4 + 0x20 <= local_30) {
        uVar4 = uVar4 + local_2c >> 2;
        diag_bf43d0(0xc405,uVar4);
        diag_bf43d0(0xc406,param_1[2]);
        diag_bf43d0(0xc405,uVar4 + 1);
        diag_bf43d0(0xc406,param_1[3]);
        ...
```

**Untrusted input.** `param_1[1]`, the caller's byte offset into the process's GDS region (inferred from the function name `get_physical_gds_location`: `local_2c` is the region base, `local_30` its size, both read from GPU registers).

**Missing check.** `uVar4 + 0x20` is computed in 32 bits. For `uVar4 = 0xffffffe0` (which passes the `& 0x1f` alignment test) the sum is 0, which is `<=` any size. The index then becomes `(base - 0x20) >> 2`, i.e. the 32 bytes immediately before the region the process was given. The read variant returns those eight words in the ioctl buffer; the write variant stores eight caller-supplied words there.

**Bug class.** Integer overflow in a bounds check; out-of-range index into a hardware data area (GPU global data share, not kernel heap).

**Suggested fix.** `if (uVar4 > local_30 || local_30 - uVar4 < 0x20) return error;`

**Entry checks.** Device-open check as in P2-1; `dbggc_wfdebug_get_physical_gds_location` requires `dbggc_wfdebug_cpu_process_is_debuggable` for the supplied process ID (read).

### P2-3. `hmd_cmd`: five error paths return with the driver mutex held

**Functions and commands (read; all five branch targets were read in the disassembly).**

| Function | Reached from command | Compare | Branch that skips the unlock |
|---|---|---|---|
| `0xffffffff80d3a830` | `0x2000a01f` | `0xffffffff80d3a8b8: cmp qword [r15+0xf8], 4` | `jb 0xffffffff80d3a90e` (unlock call is at `0xffffffff80d3a909`) |
| `0xffffffff80d3c4e0` | `0x8004a015` | `0xffffffff80d3c5cf: cmp qword [r15+0xf8], 8` | `jb 0xffffffff80d3c628` |
| `0xffffffff80d3c840` | `0x8010a019` | `0xffffffff80d3c8ec: cmp qword [r15+0xf8], 0x14` | `jb 0xffffffff80d3c945` |
| `0xffffffff80d3a370` (called by `0xffffffff80d3a1e0`) | `0x8010a01a` | `0xffffffff80d3a3c5: cmp qword [r14+0xf8], 0x14` | falls through to `pop`/`ret` at `0xffffffff80d3a3cf` |
| `0xffffffff80d3d1c0`, second block | `0x2000a030` | `0xffffffff80d3d410: cmp qword [r14+0xf8], 8` | `jb 0xffffffff80d3d3f3` |

**Code (read), `0xffffffff80d3a830`:**

```c
  mtx_lock_flags(&DAT_ffffffff83f56040,0,0,0);
  lVar2 = DAT_ffffffff83f56098;
  ...
        uVar3 = 0x81110009;
        if (*(ulong *)(DAT_ffffffff83f56098 + 0xf8) < 4) goto LAB_ffffffff80d3a90e;
        memcpy(*(undefined8 *)(DAT_ffffffff83f56098 + 0x108),&local_2c,4);
  ...
  mtx_unlock_flags(&DAT_ffffffff83f56040,0,0,0);
LAB_ffffffff80d3a90e:
```

**Untrusted input.** The field at `softc + 0xf8` is the capacity of the interrupt-out transfer buffer (inferred: it is compared with the message length before every copy into `softc + 0x108`). I did not find where it is set; if it derives from the attached headset's endpoint descriptor, the condition is controlled by the USB device, and the ioctl caller only selects the command.

**Missing step.** The "buffer too small" branch returns `0x81110009` without calling `mtx_unlock_flags(&DAT_ffffffff83f56040, ...)`. Every later `hmd_cmd` command and the driver's USB callbacks take that mutex.

**Contrast.** `0xffffffff80d3b490` (command `0x8010a00a`) and the first block of `0xffffffff80d3d1c0` make the same comparison and do unlock on the failure branch (read), so this is an oversight, not a convention.

**Bug class.** Missing unlock on an error path.

**Suggested fix.** Route the five branches through the existing unlock label.

**Entry checks.** None in the handler `0xffffffff80c18f70` (read). The handler passes the caller's process ID (`*(td_proc + 0xbc)`) to some commands, which match it against four per-client slots.

### P2-H1. `gvmlog` command `0xc010ba17`: range passed to TLB invalidation unchecked

**Handler (read, and disassembly at `0xffffffff809d4058`).**

```c
      case 0xc010ba17:
        if (DAT_ffffffff83c70510 < 5) {
          ref_gbase_invalidate_tlb_range
                    (uVar7,*(long *)param_3,*(long *)(param_3 + 2) - *(long *)param_3);
```

**Untrusted input.** Two 64-bit values in the ioctl argument (start, end). The size passed on is `end - start` with no check that `end >= start`, no alignment check and no upper bound.

**Consequence inside the callee (read, `0xffffffff80bf4a60`).** The callee rounds the size up to a power of two and uses the exponent as a shift count:

```c
      uVar11 = (ulong)((uint)((int)lVar7 != (int)lVar8) + (int)lVar7);
    }
    lVar8 = 1L << (uVar11 & 0x3f);
```

For a size with bit 63 set that is not a power of two, the exponent is 64, the masked shift yields a step of 1, and the loop `do { ... uVar10 = uVar10 + lVar8; } while (uVar10 < uVar11);` then advances one byte per iteration, calling `gbase_invalidate_tlb_internal` each time while holding the sx lock at `0xffffffff83dea458`.

**Bug class.** Missing range validation; shift-count overflow.

**Suggested fix.** In the handler reject `end <= start` and sizes above the VM's address-space size; in the callee reject an exponent of 64.

**Entry checks (read).** The handler requires the module state `DAT_ffffffff83c70510 <= 0xc` and the caller's VM ID (`*(vmspace + 0x1ec)`) below 0x10. The open routine `0xffffffff809d3870` returns EPERM unless two platform checks pass (`0xffffffff807eb560`, which compares a product-code word with two constants, and a second flag query); I read them as development-hardware gates (inferred).

### P2-H2. `gvmlog` command `0xc010ba05`: wrapped ring copies past the write index

**Function.** `0xffffffff809d4690` (read).

```c
    if (DAT_ffffffff83c70524 < DAT_ffffffff83c70520) {
      uVar2 = DAT_ffffffff83c70528 - DAT_ffffffff83c70520;
      ...
      uVar4 = param_2 - uVar2;
      if (DAT_ffffffff83c70528 <= param_2 - uVar2) {
        uVar4 = DAT_ffffffff83c70528;
      }
      lVar3 = DAT_ffffffff83c70518;
```

When the write index (`...524`) is below the read index (`...520`), the second chunk copied from the start of the ring is `min(request - first, ring size)` entries. It should be bounded by the write index. With the ioctl's fixed request of 0x400000 entries the function copies, and reports in the returned count, entries beyond the write index. Both copies stay inside the ring and inside the 0x5000000-byte bounce buffer, so no memory outside the ring is read; the caller receives stale records and a count larger than the number of valid ones.

Two smaller points in the same function (read): the result of `copyout` is ignored and the count is stored regardless; and the ioctl argument carries no buffer length, so the amount written to the caller's pointer is whatever the ring holds.

**Suggested fix.** Bound the second chunk by the write index; return the `copyout` error.

### P2-H3. `dbggc_wfdebug`: commands that skip the "is debuggable" check

Most commands begin with `FUN_ffffffff806ea9f0(pid, &vmid)` (a wrapper for `dbggc_wfdebug_cpu_process_is_debuggable`, which checks the target's credentials among other things) and refuse with "Unsupported PID". The following take the process ID from the ioctl argument and go straight to the per-process context and the copy helpers of P2-1 (read):

| Function | Effect on the named process |
|---|---|
| `dbggc_wfdebug_mark_gpuprintf_job_done` `0xffffffff80557a10` | writes a status word and increments a counter in its work area |
| `dbggc_wfdebug_get_gpuprintf_job_data` `0xffffffff80557840` | returns 0xb8 bytes of a job slot, increments a counter |
| `dbggc_wfdebug_copy_out_simd_state` `0xffffffff80dac490` | returns 8 bytes |
| `dbggc_wfdebug_copy_out_mini_wavefront_state` `0xffffffff8073e890` | returns 0x50 bytes |
| `dbggc_wfdebug_update_mini_wavefront_state` `0xffffffff8073ec00` | rewrites 0x30 bytes |
| `dbggc_wfdebug_has_sendmsg_happened` `0xffffffff808ea880` | reads 4 bytes |
| `0xffffffff805a3cc0` → `set_conditional_breakpoints_version_format` | writes 4 bytes |
| `0xffffffff805a39e0` | sets a flag in the context |
| `0xffffffff805ebf40`, `0xffffffff805ebf60`, `0xffffffff805ebf70` | post a kernel event carrying the process ID; return two context fields |

Some of these use the weaker `FUN_ffffffff806ea870` variant in a callee; the ones listed do not call either in their own body. Whether this matters depends on whether every opener of the device is already trusted to debug every GPU process, which I have not established. Suggested fix: apply the same check uniformly at the top of `dbggc_wfdebug_ioctl`.

## 3. Credential and gate checks seen, per handler

| Device | Handler | Check at entry | Checks inside commands |
|---|---|---|---|
| `hmd_cmd` | `0xffffffff80c18f70` | none (read) | caller PID matched against client slots in some commands |
| `hdmi` | `0xffffffff80d82250` | none on credentials; requires driver state `DAT_ffffffff83f65488 == 1` (read) | none seen |
| `diag` | `0xffffffff80bd8480` | none (read) | `0x80045416`, `0x80085418`, `0x20005417` require a credential test on `ucred + 0x58` (`0xffffffff808116e0`); register commands are limited by address whitelists |
| `av_control` | `0xffffffff806828b0` | none (read) | none seen |
| `gvmlog` | `0xffffffff809d3d30` | module state and VM ID < 16 (read) | open routine has platform gates (inferred) |
| `dbggc` | `0xffffffff805477d0` | requires per-open private data (`0xffffffff806a4c60`), i.e. an open of this device (read) | register writes go through whitelist `0xffffffff80c80220` |
| `dbggc_wfdebug` | `0xffffffff8055c5c0` | none in the handler; open requires `ucred + 0x58 == 0x4800000000010003` (read) | see P2-H3 |

I did not read devfs rules or any other open routine, so reachability from a sandboxed process is unknown for all seven.

## 4. Checked and found correct (candidates rejected)

- **`hdmi` EDID read, `0xffffffff804949e0`**: copies `block_count << 7` bytes from a 0x400-byte global. The count comes from the sink's EDID, but `0xffffffff804948c0` clamps it to 8 before it is stored (read). No over-read.
- **`hdmi` `0xffffffff804c3eb0`**: length byte is set only by `0xffffffff804c3c70`, which rejects lengths of 0x4c or more for a 0x4b-byte buffer (read).
- **`hdmi` CEC message parser `0xffffffff8089ae90`**: copy count clamped to 14 (read).
- **`hmd_cmd` `0xffffffff80d3b970`**: copy length `DAT_ffffffff83f560bc` is clamped to 0x122 at both places it is written (`0xffffffff80d3f530`, `0xffffffff80d3fac0`) (read).
- **`hmd_cmd` device-descriptor state machine `0xffffffff80d3f530`**: the chunk index `(state - 6) >> 1` is reached only for states 7, 9, 11, 13, 15 (jump table at `0xffffffff81c4f154` read), giving indices 0 to 4 for five 0x3a-byte chunks. In bounds.
- **`hmd_cmd` get-report commands (`0xffffffff80d3c970`, `...cd10`, `...c0b0`)**: stack buffers are copied out in full, but `0xffffffff80d3c1c0` zeroes them before the USB request (read). No uninitialised bytes.
- **`av_control` sink-EDID read `0xffffffff808ab740`**: extension count from the sink is accepted only below 4, so at most 0x200 bytes go into the 0x200-byte buffers of both callers (read).
- **`av_control` `0xc0189a22`**: `get_dp_rx_crc` fills all 12 bytes that are copied out on success (read). `FUN_ffffffff808abaa0` is called before the port index is range-checked, but it only tests `index == 1` (read).
- **`av_control` port indices**: every table index I followed is checked `< 2` (or is 0, 1 or 0x80 by explicit test) before use (read).
- **`diag` register commands**: every register number is matched against a constant table before use; the two table scans stop within their tables (read). `diag_bapm_universal_start` bounds its mode index (5 or 10 by hardware type) before indexing (read).
- **`dbggc` `0xffffffff805483e0` / `...548750` / `...548ae0` / `...548120`**: counts limited to 2, 16 and 0x20 as the arrays require; copy-out is `count << 5` from a zeroed 0x40-byte buffer (read).
- **`dbggc_wfdebug` `0xffffffff808e94a0`**: the pointer into the ioctl buffer is used only as a 4-byte flags word (read).
- **`gvmlog` resize `0xffffffff809d4ab0`**: size must be a power of two between 8 and 0x400000; refused while recording (read).

## 5. Not reviewed

- `hdmi` commands `0xc01e8d02` (`0xffffffff806c0330`) and `0xc0068d09` (`0xffffffff806c0890`): Ghidra failed to decompile both ("Backward normalization not implemented"); not read in disassembly.
- `hdmi`: `0xffffffff80a94cd0`, `0xffffffff806bfa70`, `0xffffffff806c0de0`, `0xffffffff805ec230`, and where the two `copyin`-to-global buffers (`0xffffffff8392a080`, `0xffffffff8392a065`) are consumed.
- `av_control`: `0xffffffff808fe8d0` (415 lines), `0xffffffff80ec3a20` (363 lines), `ref_setup_pixelpll_k`, `0xffffffff8096b8e0`, and the callees that take the validated 0x98- and 0xc0-byte parameter blocks.
- `dbggc_wfdebug`: `read_vgprs`, `set_extended_wavefront_state_vgpr_range`, `debugresume_*`, `breakwavefront`, `report_error_wavefronts_internal`, `get/set_precise_mem_exceptions_mode`, `get_enabled_global_exceptions`, `get_behavior_options_se`, `FUN_ffffffff80dc8290`. Decompiled but not read line by line.
- `dbggc`: `0xffffffff80e45630`, `0xffffffff80b66bd0`, `gbase_query_current_fragment_size`, `gbase_do_gcr_internal`.
- `gvmlog`: command `0xc010ba15` (the decompiler shows the callee `0xffffffff809d4940` called with one argument; the second was not resolved in the disassembly), `gbase_set_log_aperture`, `0xffffffff8094f0f0`, the read and kqueue paths.
- P2-1: where the per-process addresses at `context + 0x4f8 / +0x528 / +0x538` are set. P2-3: where `softc + 0xf8` is set.
- Open routines and devfs rules for all seven devices except `dbggc_wfdebug` and `gvmlog`.
- Races: only the lock imbalance in P2-3 and the unlocked walk in P2-1 were looked at. No two-thread reasoning was done for the `hdmi` global buffers or the `dbggc` per-open state.
- The other handlers on the `ioctl_review.md` list (`cloudsd2`, `bar`, `pup_update`, `npdrm`, `a53io`, `a53mm`, `kmbp`, `bdemu`, `sshot`, `luke`, `icc_*`) were not touched in this pass.
