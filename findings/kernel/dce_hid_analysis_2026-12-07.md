# DCE + HID Ioctl Deep Analysis — 2026-12-07

## /dev/dce — Decompiled from 14.22 kernel

### dce_open (0x808a1a40, 667 bytes)
- Allocates **0x98 (152) bytes** for device context via `malloc(0x98, type=0x22, ...)`
- Zeroes the allocation via `bzero`
- Calls `FUN_806a4ca0` to SET the context in thread-local storage
- If another context with the SAME PID already exists in the global list (at ctx+0x80 = PID), **reuses it**
- Links new contexts into a global linked list (ctx+0x70 = next)
- Context+0x68 = linked list HEAD for ioctl-created objects
- Context+0x80 = PID of creating process

### dce_close (0x808a1ce0, 8 bytes)
```asm
xor eax, eax
ret
```
**Frees NOTHING.** Context persists in global list and TLS.

### dce_ioctl dispatch (0x808a1cf0, 461 bytes)
Ungated ioctls (no ucred_caps0_bit62 check):
| Ioctl | Handler | Size | Notes |
|-------|---------|------|-------|
| 0x80088209 | FUN_80e755c0 | 25B | Takes proc ptr, writes one field |
| 0x80288208 | FUN_80e752f0 | 325B | Takes device ctx |
| 0xc0588212 | FUN_808a0ee0 | **1157B** | Ring buffer manager (analyzed below) |
| 0x80208218+ | FUN_80a751e0 | **3184B** | Uses ctx+0x18 sub-object (NOT analyzed) |

### FUN_808a0ee0 — Ring Buffer Manager (fully decompiled)

Three commands via param_3[0]:

**cmd=0 (CREATE)**:
1. Allocates 0x840-byte object + 0x18-byte ring buffer controller
2. Ring buffer: capacity=64 entries × 32 bytes = 2048 bytes data at obj+0x30
3. Controller at obj+0x830: [+0]=capacity(64), [+4]=read_idx, [+8]=write_idx
4. Stores device context at obj+0x08
5. Under LOCK: inserts at HEAD of ctx+0x68 linked list (obj+0x838 = next ptr)
6. Copies 0x170 bytes from device via copyin to obj+0x18
7. If copyin fails: UNLINKS and FREES both objects

**cmd=1 (REMOVE)**:
1. Under LOCK: searches linked list by ID (obj+0x10)
2. If ring buffer has data (read_idx != write_idx): falls through to ring buffer read
3. If ring buffer empty: UNLINKS from list, UNLOCKS
4. Reads obj+0x08 (ctx ptr) + fields, calls cleanup function
5. FREES sub-object (0x18 bytes) then main object (0x840 bytes)
6. Returns 0

**cmd=2 (READ)**:
1. Under LOCK: searches linked list by ID
2. If ring buffer empty: UNLOCK, zero user output, return 0
3. If data: reads 32 bytes from ring buffer at write_idx, advances index
4. UNLOCK, copies 32 bytes to user output

### Analysis: NO obvious UAF in the ring buffer manager
- All operations are properly locked
- Objects are unlinked before free in cmd=1
- The lock serializes concurrent access
- ctx is never freed (persists in global list)

### FUN_80a751e0 — GPU/Display Dispatch (3184 bytes, PARTIALLY DECOMPILED)

**110 sub-commands** dispatched via two jump tables:
- ioctl 0x80308217: param_3[0] - 1 ≤ 0x43 (68 commands) → jump table at [rip + 0xf4c4e9]
- ioctl 0xc0208219: param_3[0] - 2 ≤ 0x29 (42 commands) → jump table at [rip + 0xf4c2c1]

**Key observations:**
- Reference count at sub_obj+0x58: `inc dword ptr [r15 + 0x58]` on entry
- Reads 48 bytes of user data: param_3[0x00-0x28]
- Uses a DIFFERENT credential check (call 0x80811680) — NOT ucred_caps0_bit62. May be a weaker check that our sandbox credentials pass.
- For ioctl 0x80308217 cmd=1 with all-zero user fields: calls FUN_80a79710 (unknown — potential cleanup/reset function)
- For ioctl 0xc0208219 cmd≥2: some paths write to param_3[0x18] output field

**Status: too large to fully analyze in one pass. Priority sub-commands to investigate:**
1. Any that DON'T check credentials at all (pure dispatch, no call to 0x80811680)
2. Any that decrement the reference count at +0x58 (potential refcount underflow → UAF)
3. Any that allocate/free sub-objects (potential lifetime bugs)
4. Any that use user data as array indices without bounds checking

## /dev/hid — FUN_80c75230 (fully decompiled)

### HID ioctl 0x80084803 (UNGATED, 209 bytes)
- Takes (arg1, arg2, pid) from user
- arg1 (0-7) selects a jump table entry → category value
- Looks up object by pid via FUN_80668040
- Calls FUN_80668730(object, category, arg2) → result
- result+0x14 = secondary index (checked ≤ 23)
- Based on category (0, 1, or 3): selects one of 3 arrays
- Looks up array[secondary_index] → event ID
- Calls notification function with event ID

### Analysis: NOT an OOB
Both bounds checks are present:
- arg1 ≤ 7 (8 entries)
- secondary index ≤ 0x17 (24 entries)

The function is a device event notification system. No exploitable bug found.

## workspace_ctrl(722) — FULLY ANALYZED (1114 lines)

### Access control: NO capability check
Two initial check functions (0x80d2f920, 0x80d2f940) check GLOBAL STATE (subsystem initialized), NOT credentials. All 14 commands accessible from sandbox.

### Commands analyzed:
- **cmd 1-6**: Filesystem lookups with copyin/copyout. copyout addresses validated (userland only). malloc sizes bounded (count ≤ 1024). No arbitrary kernel write.
- **cmd 7-9**: Similar filesystem queries. copyout metadata only.
- **cmd 10**: WORKSPACE CREATION. Allocates 1024-byte buffer, copies user path string, looks up vnode. Stores vnode pointer at GLOBAL `puRamffffffff83a25d88`. Returns 8-bit generation counter to user. Vnode pointer NEVER returned to userland.
- **cmd 11-14**: Use workspace vnode from global. Synchronized with mutex + condvar (0x83a25db0, 0x83a25d98). Proper wait pattern, no race condition.

### Result: NO exploitable bug found
- Mutex serialization prevents races
- copyout addresses validated (no arbitrary kernel write)
- Vnode pointer internal only (not leaked to userland)
- malloc sizes bounded
- 8-bit generation counter not useful for KASLR

## pn_fileno (0x80811680) — NOT a weaker check
```asm
mov rax, [rdi + 0x60]   ; sceCaps0
shr rax, 0x3e            ; bit 62
and eax, 1               ; return 1 if set
```
Checks bit 62 of sceCaps[0] (ucred+0x60) — the SAME system capability gate as ucred_caps0_bit62 (which checks sceCaps[1] at +0x68). Both require capabilities we don't have. The 110-command GPU dispatch (FUN_80a751e0) is GATED by pn_fileno.

## Sources
- `M:\PS5\V14.22\PS5_kernel_1422.elf` — raw disassembly via capstone
- `M:\PS5\V14.22\kernel_analysis\decomp_ioctl\ioctl__dce.c` — dispatch decompilation
- `M:\PS5\V14.22\kernel_analysis\decomp_usbhid\sceUsbHidGetDeviceInfo.c` — array pattern
