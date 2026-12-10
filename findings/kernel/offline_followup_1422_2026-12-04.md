# Offline kernel R/W follow-up, 14.22

Date: 2026-12-04. Inputs: `M:\PS5\V14.22\PS5_kernel_1422.elf`, the decompilations under `M:\PS5\V14.22\kernel_analysis`, and the existing 13.60-to-14.22 diff. This document records static evidence and a narrow future observation plan. It does not claim kernel R/W.

Assembly follow-up: `kernel-exploits/assembly_followup_1422_2026-12-04.md`.

## AIO P9-2 audit

The current proposal names a failure after an AIO group is published. In `decomp_sony/sys669_aio_submit_cmd.c`, the call at `0xffffffff805bb41f` to `0xffffffff805bc830` is followed by `if (iVar7 == 0)` and, on failure, cleanup through the ID-table helpers at `0xffffffff805a2e90`, `0xffffffff805a2a20`, and `0xffffffff805a2aa0`. The cleanup dereferences a group obtained from the lookup. This supports a possible identity/lifetime issue **if** the lookup can return a different group or NULL before cleanup.

The decompiler declares `aio_copyout_5bc830.c` as `void`, but the assembly resolves the ambiguity: at `0xffffffff805bc86d` the wrapper tail-jumps to `copyout`, preserving its return in `eax`; the caller at `0xffffffff805bb41f` copies `eax` to `r13d` and tests it. Thus a failed copyout reaches the `0xe1e` cleanup branch. `decomp_ipmi/id_wlock.c` checks the full ID (slot plus 3-bit generation), state `3`, and type `0x160`, and returns zero on mismatch; `id_delete.c` increments the slot generation, while `id_alloc.c` encodes the low three bits into the ID. This means immediate slot reuse with a new generation **does not** select the new object. A different group would need the same slot and a generation wrap, with the required lock timing; that is possible in the ID format but not demonstrated by this dump. The successful branch calls `aio_queue_5bc880.c`; the prior analysis says its partial-failure path is not reachable with validated commands. **Current rating: reachable error path, low-confidence R/W candidate.** No AIO race probe should be run from this audit alone.

## IPv6/pipe R/W bridge audit

`kernel_14.22_analysis.md` identifies a 0xd0-byte `ip6_pktopts` allocation and option length checks in `decomp/ip6_setpktopt.c`. `verified_offsets_14.22.md` lists pipe, socket, and pktopts offsets, but some fields are inferred from layouts rather than verified from every owning instruction. The IPv6 read and write routines in dormant `src/native/kernel.js` require a prior overlap that gives control over socket option pointers. The pipe upgrade requires a pipe address and a controlled write to its buffer pointer. Neither API supplies those conditions by itself. A usable bridge must separately demonstrate (a) an address leak, (b) a controlled kernel read, and (c) a controlled kernel write/readback on the same build. **Current rating: conditional construction, not an independent exploit.**

## Firmware comparison status

`kernel_diff_13.60_vs_14.22.md` already compares 25,627 matched functions and reports no IPMI fix in that range, while identifying AIO changes. This is useful prioritization, not proof of 14.00 or 14.10 equivalence. The 13.60 input is a flat live capture with zero-filled data pages, and the 14.22 input is an ELF. Function matching and changed-branch review can miss an unmatched helper, a changed allocator configuration, or a runtime policy. Before applying offsets or assuming a race on 14.00/14.10, obtain same-firmware evidence. No new firmware image was created or modified here.

## Future diagnostic observations

Keep the proven POC batch and durable JSONL history. A first console observation should record firmware/build, the exact code snapshot, syscall reachability, returned error codes, and whether the process survives. For H5, first establish non-racing client creation/connect/disconnect behavior and a safe indicator of request overlap; avoid treating a panic or an OOM dialog as overlap. For AIO, first verify the suspected failure branch is reachable without concurrency. Only a confirmed, stable observation should justify a race implementation. A read of a known kernel value and a reversible write/readback are separate gates before Debug Settings.

## Priority

1. Verify H5 caller/finish/free branches in assembly, particularly the interval after disconnect unlock and before free, and the effect of a reused request's linked bit.
2. Verify whether the AIO ID slot can cycle through a full generation wrap inside the copyout-to-lookup window and whether all intervening deletes can satisfy the state rules. The copyout wrapper and three-bit generation check are already established.
3. Recheck the specific IPv6 and pipe offsets needed by any surviving corruption primitive.
4. Wait for same-firmware kernel evidence before claiming applicability to 14.00/14.10.
