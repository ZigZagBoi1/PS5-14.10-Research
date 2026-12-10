// FUN_ffffffff808a0ee0 — DCE ring buffer queue manager
// PS5 kernel 14.22, decompiled from disassembly (capstone)
// Called by: ioctl__dce for cmd 0xc0588212 (INOUT 88 bytes, UNGATED)
//
// param_1 (rdi) = dce context object (from ioctl dispatcher local_40)
// param_2 (rsi) = user 0x58-byte INOUT buffer
//
// User buffer layout:
//   [0x00] u32  cmd        0=create, 1=destroy, 2=dequeue
//   [0x04] u32  flags_id   bits 12-13 must be set; bits 8-13 = 6-bit identifier
//   [0x08] u64  OUT        create: pool_addr; dequeue: ring_entry[3]
//   [0x10] u64  OUT        create: capacity (0x170); dequeue: ring_entry[0]
//   [0x18] u64  OUT        dequeue: ring_entry[1]
//   [0x20] u64  OUT        dequeue: ring_entry[2]
//
// Internal objects:
//   queue_obj: malloc(0x840), zeroed. Fields:
//     +0x08  = back-ptr to dce context
//     +0x10  = identifier (6-bit, from user_buf[4] bits 8-13)
//     +0x18  = allocated buffer addr (from pool[8] + slot*512) ← LEAKED TO USER
//     +0x20  = second addr (from pool[0] + slot*512)
//     +0x28  = capacity (0x170)
//     +0x30  = ring buffer start (64 entries × 32 bytes = 0x800)
//     +0x830 = ptr to ring_ctl sub-object
//     +0x838 = next ptr (singly-linked list via ctx+0x68)
//
//   ring_ctl: malloc(0x18), zeroed. Fields:
//     +0x00  = capacity (u32, init 0x40 = 64)
//     +0x04  = write_index (u32)
//     +0x08  = read_index (u32)
//     +0x0C  = u32 (zero)
//     +0x10  = u64 (zero)
//
// Alloc pool (at dce_handle+0x98):
//   pool+0x00  = base_kva (kernel buffer base, used for bzero)
//   pool+0x08  = base_addr2 (secondary base; value leaked to user)
//   pool+0x12  = init flag (must be 1)
//   pool+0x14..0x33 = 32 slot busy flags (1=busy, 0=free)
//   Slot size = 0x200 (512 bytes)
//   Slot alloc: find first free slot, out_ptr1 = pool[8]+slot*512, out_ptr2 = pool[0]+slot*512
//
// SECURITY NOTES:
//   CREATE (cmd 0): writes pool[8]+slot*512 to user_buf[8].
//     If pool[8] is a kernel virtual address → KERNEL POINTER LEAK.
//     If pool[8] is a physical/bus address → PHYSICAL ADDRESS LEAK.
//     Either way: an address the user should not see.
//
//   DEQUEUE (cmd 2): copies 32 bytes from internal ring to user_buf[8..0x28].
//     Ring entries are written by DCE hardware/completion handlers.
//     Likely contain kernel timestamps, buffer pointers, or hw state → potential kptr leak.
//
//   Both are SAFE TO PROBE (no panic risk, allocates/reads only).

undefined8
FUN_808a0ee0(long dce_ctx, undefined8 *user_buf)
{
    int cmd;
    uint flags_id;
    uint id_6bit;
    long queue_obj;
    long ring_ctl;
    long node;
    long prev;
    int alloc_ret;
    int notify_ret;

    flags_id = *(uint *)(user_buf + 4);        // user_buf[4]
    if ((flags_id & 0x3000) == 0)               // bits 12-13 must be set
        return 0x16;                            // EINVAL

    id_6bit = (flags_id >> 8) & 0x3F;           // BEXTR: 6 bits starting at bit 8
    cmd = *(int *)user_buf;                      // user_buf[0]

    if (cmd == 0) {
        // ===================== CREATE =====================
        queue_obj = malloc_tracked(0x840, dce_type, M_WAITOK);  // FUN_80e1c6e0
        bzero(queue_obj, 0x840);                                // FUN_80460c20
        ring_ctl = malloc_tracked(0x18, dce_type, M_WAITOK);
        bzero(ring_ctl, 0x18);
        *(long *)(queue_obj + 0x830) = ring_ctl;

        // Init ring: capacity=64, read=0, write=0
        *(int *)(ring_ctl + 4) = 0;              // write_idx
        *(int *)(ring_ctl + 8) = 0;              // read_idx
        *(int *)(ring_ctl + 0xc) = 0;
        *(long *)(ring_ctl + 0x10) = 0;
        *(int *)ring_ctl = 0x40;                 // capacity = 64

        *(long *)(queue_obj + 8) = dce_ctx;      // back-pointer
        LOCK();                                   // FUN_808a13b0

        // Check for duplicate id in ctx+0x68 linked list
        node = *(long *)(dce_ctx + 0x68);
        while (node != 0) {
            if (*(int *)(node + 0x10) == id_6bit) {
                // DUPLICATE: free and return EBUSY (0x10)
                UNLOCK();
                free_tracked(ring_ctl, dce_type, 0x18);
                free_tracked(queue_obj, dce_type, 0x840);
                return 0x10;                     // EBUSY
            }
            node = *(long *)(node + 0x838);      // next
        }

        // Insert at head
        *(int *)(queue_obj + 0x10) = id_6bit;
        *(long *)(queue_obj + 0x838) = *(long *)(dce_ctx + 0x68);
        *(long *)(dce_ctx + 0x68) = queue_obj;
        UNLOCK();

        // Allocate slot buffer from pool (handle+0x98)
        // pool_alloc writes: out1 = pool[8]+slot*512, out2 = pool[0]+slot*512
        *(long *)(queue_obj + 0x28) = 0x170;     // capacity
        alloc_ret = pool_alloc(*(long *)(dce_ctx + 0x18),   // FUN_80a74680
                               &queue_obj[0x18],             // &out_ptr → user gets this
                               &queue_obj[0x20],             // &out_ptr2
                               0x170);                       // size

        if (alloc_ret != 0) {
            // Alloc failed: unlink from list and free
            LOCK();
            // ... unlink queue_obj from ctx+0x68 ...
            UNLOCK();
            free_tracked(ring_ctl, dce_type, 0x18);
            free_tracked(queue_obj, dce_type, 0x840);
            return alloc_ret;
        }

        // SUCCESS: copy buffer addr + capacity to user
        *(long *)(user_buf + 8) = *(long *)(queue_obj + 0x18);   // ← POOL ADDRESS LEAKED
        *(long *)(user_buf + 0x10) = *(long *)(queue_obj + 0x28); // = 0x170
        notify_ret = FUN_80e755e0(*(int *)(dce_ctx + 0x80), id_6bit);
        if (notify_ret != 0) {
            // panic / ud2 (should-never-happen assertion)
        }
        return 0;
    }

    if (cmd == 1) {
        // ===================== DESTROY =====================
        LOCK();
        // Walk ctx+0x68 list, find node with matching id_6bit
        node = *(long *)(dce_ctx + 0x68);
        while (node != 0) {
            if (*(int *)(node + 0x10) == id_6bit) goto found_destroy;
            node = *(long *)(node + 0x838);
        }
        UNLOCK();
        return 0x16;                             // EINVAL (not found)

    found_destroy:
        // Unlink from list
        // ... standard singly-linked list removal ...
        UNLOCK();

        // Free slot buffer back to pool
        pool_free(*(long *)(*(long *)(node + 8) + 0x18),    // FUN_80a74740
                  *(long *)(node + 0x18),                    // buf addr
                  *(long *)(node + 0x28));                   // size

        // Free ring_ctl and queue_obj
        free_tracked(*(long *)(node + 0x830), dce_type, 0x18);
        free_tracked(node, dce_type, 0x840);
        FUN_80e75860(*(int *)(dce_ctx + 0x80), id_6bit);    // cleanup notify
        return 0;
    }

    if (cmd == 2) {
        // ===================== DEQUEUE =====================
        LOCK();
        node = *(long *)(dce_ctx + 0x68);
        while (node != 0) {
            if (*(int *)(node + 0x10) == id_6bit) goto found_dequeue;
            node = *(long *)(node + 0x838);
        }
        UNLOCK();
        return 0x16;                             // EINVAL

    found_dequeue:
        ring_ctl = *(long *)(node + 0x830);
        if (*(int *)(ring_ctl + 4) == *(int *)(ring_ctl + 8)) {
            // Ring empty (write_idx == read_idx)
            UNLOCK();
            *(long *)(user_buf + 8) = 0;
            *(long *)(user_buf + 0x10) = 0;
            *(long *)(user_buf + 0x18) = 0;
            *(long *)(user_buf + 0x20) = 0;
            return 0;
        }

        // Ring has data: read entry at read_idx
        int rd = *(int *)(ring_ctl + 8);         // read_idx
        long base = node + 0x30 + rd * 32;       // ring entry address
        long v0 = *(long *)(base + 0);            // entry qword 0
        long v1 = *(long *)(base + 8);            // entry qword 1
        long v2 = *(long *)(base + 0x10);         // entry qword 2
        long v3 = *(long *)(base + 0x18);         // entry qword 3

        // Advance read_idx (ring wrap: rd = (rd+1) % capacity)
        *(int *)(ring_ctl + 8) = (rd + 1) % *(int *)ring_ctl;
        UNLOCK();

        // Copy ring entry to user buffer (4 qwords → user_buf[8..0x28])
        *(long *)(user_buf + 8) = v3;             // ← RING DATA TO USER
        *(long *)(user_buf + 0x10) = v0;
        *(long *)(user_buf + 0x18) = v1;
        *(long *)(user_buf + 0x20) = v2;
        return 0;
    }

    return 0x16;                                  // EINVAL (unknown cmd)
}

// Pool allocator FUN_80e1c300 (called indirectly via FUN_80a74680):
//   pool+0x00 = base_kva
//   pool+0x08 = base_addr2
//   pool+0x14..0x33 = 32 busy flags
//   Finds first free slot (byte != 1), zeros 512 bytes at base_kva+slot*512,
//   returns: out_ptr1 = pool[8]+slot*512, out_ptr2 = pool[0]+slot*512
//   Marks slot busy. Max 32 concurrent allocations.
//   If size > 0x200 or pool not init → returns 0xc (ENOMEM).
