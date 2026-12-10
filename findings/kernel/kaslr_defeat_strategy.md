# KASLR Defeat Strategy for PS5 14.00

**Date:** 2026-11-29
**Problem:** 14.00 kernel binary is still encrypted (entropy 8.0). We only have 14.22
static offsets. All kernel globals (prison0, rootvnode, pidhashtbl, allproc) are at unknown
addresses on 14.00 until we defeat KASLR at runtime.

## What We Know

### From 14.22 (static analysis)
- Kernel text base: `0xffffffff80210000` (unslid link base)
- prison0 offset from base: `0xffffffff82e36fe0 - 0xffffffff80210000 = 0x2C26FE0`
- rootvnode offset from base: `0xffffffff8404b510 - 0xffffffff80210000 = 0x1E3B510`
- pidhashtbl offset from base: `0xffffffff837c9e38 - 0xffffffff80210000 = 0x15B9E38`
- allproc offset from base: `0xffffffff837c9ea0 - 0xffffffff80210000 = 0x15B9EA0`

### From prior 14.10 testing (KRECON)
- Kernel build: `r230171/releases/14.10 Sep 28 2026 02:18:33`
- sysctl kern.version returns the build string (readable from sandbox)
- proc record (6576 bytes) has NO kernel pointers (scrubbed)

### From 14.22 analysis
- 14.22 build: `r230580/releases/14.22 Oct 27 2026 02:17:44`
- 70,064 relocations → KASLR is active
- Syscall table 13.60 vs 14.22: same slots, same arg counts
- Text shift between 13.60 and 14.22: ~0x7c70 bytes

## KASLR Defeat Methods (ranked by feasibility)

### 1. Kernel Info Leak via sysctl (EASIEST — may work)
sysctl is confirmed reachable. Some sysctl nodes return kernel addresses:
- `kern.proc.pathname/-1` returns the process's executable path (no addresses)
- `kern.proc.args` and `kern.proc.env` are typically accessible
- **P9-6 from pass 9:** `get_map_statistics` (syscall 642) copies out
  `low32(vm_object pointer) XOR low32(address of a kernel global)`. If we know the
  global's address (from 14.22), we can XOR back to get the vm_object pointer,
  which leaks a kernel heap address. BUT: needs caps bit 62.

### 2. IPMI-Based Leak (from the type confusion itself)
If we achieve the H5 type confusion (overlapping ConnectRequests), the first read
through the confused object can reveal kernel pointers embedded in ConnectRequest
fields. Fields like +0x68 (connection block pointer) contain kernel heap addresses.

**This bootstraps KASLR from the exploit itself.**

### 3. Known-Offset Computation from proc Self-Read
KRECON showed proc record is 6576 bytes but has NO kernel pointers. However:
- If we can find ANY kernel pointer via the type confusion...
- We can compute kernel_base = leaked_ptr - known_offset
- Then all other globals are at kernel_base + their offset

### 4. sysctl kern.version for Firmware Identification
The build string from sysctl tells us the exact firmware version.
If we build a database of per-firmware offsets:
- 14.00: offsets from TBD (need runtime leak OR assume same as 14.22 + correction)
- 14.10: offsets from KRECON + 14.22 static analysis
- 14.22: all offsets known from static analysis

**Key insight from kernel_14.22_analysis.md §8:** "Syscall table 13.60 vs 14.22:
both have 735 entries, same arg counts, same implemented status. No syscall was
added or removed." This means struct layouts are STABLE across versions. Only
the TEXT base shifts, and by a small amount (~0x7c70 between 13.60 and 14.22).

### 5. GOT/PLT Leak from WebKit
We already have arbitrary read in WebKit's address space. If WebKit imports any
function that calls a known kernel address (via libkernel), we could potentially
trace the libkernel → kernel address chain. But libkernel uses the syscall
instruction, which doesn't encode the kernel text address.

### 6. Stack Canary Leak → __stack_chk_guard
If we can read `__stack_chk_guard` (at kernel_base + 0x19B4C310 on 14.22), and
we can find the canary value from a kernel stack frame via info leak, we can
confirm the KASLR slide by matching the two.

## Recommended Approach

**Phase A: Firmware identification** (pre-exploit)
- sysctl kern.version → exact firmware build string
- Map firmware build to known offset set (or flag "unknown firmware")

**Phase B: Kernel heap leak** (from type confusion)
- Once H5 type confusion achieved, read ConnectRequest fields that contain
  kernel heap addresses (+0x68, +0x70)
- This gives us a heap address but NOT the kernel text base directly

**Phase C: Text base from heap pointer** (requires one more step)
- From a heap address, walk to a kernel object that contains a text pointer
  (vtable, function pointer, etc.)
- OR: use sysctl to read a node that leaks text addresses

**Phase D: Offset computation**
- kernel_base = leaked_text_ptr & ~0xFFFF (page-aligned)
  OR: leaked_text_ptr - known_function_offset
- All globals = kernel_base + offset_from_14.22_table

## For the First 14.00 Boot

The simplest approach:
1. Get code-exec → POC_BATCH runs → kernel_exploit() runs
2. Phase 1-3 probes give us IPMI reachability
3. Phase 5 signal probe tells us if H5 is viable
4. **If H5 works:** the type confusion itself leaks kernel heap addresses
5. From heap addresses, search for kernel text pointers
6. Compute KASLR slide
7. All globals now known → ucred patch → jailbreak

The KASLR defeat is INTEGRATED into the exploit — it's not a separate step.
