# 14.22 H5 and AIO assembly follow-up

Date: 2026-12-04. Read directly from `M:\PS5\V14.22\PS5_kernel_1422.elf` with `llvm-objdump`; addresses below are unslid 14.22 virtual addresses. Static evidence only.

## H5: saved pointer and unlock/free interval

- At `0xffffffff8059e412`, the connect handler stores its request pointer on the stack; at `0xffffffff8059e460` it passes the same register value to `conn_wait` (`0xffffffff8059f760`). The wait return is tested at `0xffffffff8059e484`; the zero-return branch reaches the finish path. The finish function starts by reading flags at request `+0x14` and requires the linked bit (`0xffffffff8059fa9e`–`0xffffffff8059faa4`). This confirms a stale saved pointer is relevant only if the wake result and state checks select that path.
- In the disconnect handler, global unlock is called at `0xffffffff804a348a` and returns before cleanup at `0xffffffff804a34cf`. The request free is at `0xffffffff804a352f`–`0xffffffff804a3538`; its channel is freed first at `0xffffffff804a350e`–`0xffffffff804a351b`, and request `+0x70` is cleared at `0xffffffff804a3520`. A connector can therefore resume after unlink/unlock while the disconnect cleanup still holds a local request pointer. The exact interleaving is dynamic and cannot be established from the dump.
- A bare stale pointer will meet the finish linked-bit assertion. A successful same-zone reuse would need the replacement request to have bit 0 set and valid list links before finish inspects it. That is a narrower condition than simply “allocate after free.”

## AIO: error cleanup and generation barrier

- The copyout wrapper tail-jumps to `copyout` at `0xffffffff805bc86d`. The caller tests `eax` at `0xffffffff805bb41f`–`0xffffffff805bb424`, so the failure branch is real.
- Cleanup calls `id_wlock` at `0xffffffff805bb492`, saves its returned object pointer in `r14` at `0xffffffff805bb4a1`, and then calls `id_delete` using a separately stored slot pointer at `0xffffffff805bb4a4`. The later cleanup dereferences `r14` at `0xffffffff805bb4bc`. If `id_wlock` returns NULL, this is a likely kernel fault, not a controlled R/W primitive.
- `id_wlock` compares the complete ID, including its three-bit generation, with the table entry and also checks state and type. `id_delete` increments the generation. Thus one immediate delete/reallocate cycle is rejected. To select a different live object, the same slot must cycle through all eight generation values while the original call is between publishing its ID and the error lookup. The current evidence does not establish that such a schedule is possible or safe; the path is lower priority than H5.

## Updated decision

H5 survives as a conditional race candidate with a specific unlocked interval and a strict linked-list acceptance condition. AIO's error branch is reachable, but its useful cross-object outcome is gated by a full ID generation wrap in a short window. Neither gives verified kernel R/W. No live exploit chain was enabled by this audit.
