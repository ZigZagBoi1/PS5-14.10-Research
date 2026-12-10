# PS5 Kernel Heap Grooming Strategy

Target: PS5 14.00–14.22, FreeBSD 11-based kernel with Sony UMA modifications.
Context: WebKit sandbox (uid=1, sandbox=1), code-exec established via FontFace UAF.

## 1. Target Objects

### ConnectRequest (IPMI H5 double-free target)

- **Zone:** `DAT_ffffffff8277e228` (type-specific UMA zone, not `malloc()`)
- **Allocation:** `uma_zalloc(DAT_ffffffff8277e228, 0, 0x102)` — flags 0x102 = M_ZERO | M_WAITOK
- **Object size:** Writes up to offset 0x1c0, so the zone item size is **~0x1c8** (likely 0x1d0 or 0x200 rounded)
- **Companion buffer:** ChannelBufCtrl at zone `DAT_ffffffff8277e230`, stored at request+0x70
- **Lifetime:** Freed via `uma_zfree(DAT_ffffffff8277e228, ptr, 0)` in:
  - `conn_remove_request` (timeout/reject/cancel)
  - disconnect handler (H5 path — the bug)
  - `destroyClient` / client cleanup
- **Controllable fields at free time:** Name string at +0x28 (0x20 bytes, from client config), various IDs/flags

### ChannelBufCtrl (companion to ConnectRequest)

- **Zone:** `DAT_ffffffff8277e230`
- **Freed alongside ConnectRequest** (at request+0x70)
- **Contains:** Channel buffer management, 0x200-byte message blocks

### AIO Group Objects

- **ID table type:** 0x160
- **Allocation:** Via `aio_submit_cmd` (669), count 1–128 slots
- **Lifetime:** Freed via `aio_multi_delete` (662) under exclusive ID-table lock
- **Status:** No exploitable bug found in AIO family (passes 7–8 confirmed safe)
- **Use for grooming:** AIO groups could be spray objects if the size matches a target

## 2. FreeBSD UMA Zone Allocator (as applies to PS5)

### Architecture

```
Zone → Keg → Slab → Items
```

- **Zone:** Named allocation cache. Each zone has a keg that defines item size, alignment, and per-slab count.
- **Keg:** Backing store. Multiple zones can share a keg if items are the same size.
- **Slab:** Contiguous page(s) of memory, divided into equal-size items. Items within a slab are physically contiguous.
- **Per-CPU cache:** Each zone has per-CPU buckets (alloc bucket + free bucket). Fast path: grab from local bucket without locking.

### Key behaviors for exploitation

1. **Type-specific zones are isolated:** `ConnectRequest` has its own zone. Objects from `malloc(size, M_IP6OPT)` go to a *different* zone/keg. You cannot directly reclaim a ConnectRequest slot with an M_IP6OPT allocation.

2. **HOWEVER — same-size keg sharing:** If two zones have the same item size and alignment, FreeBSD MAY share the backing keg (via `uma_zcache_create` or if `UMA_ZONE_SECONDARY` is used). We don't know if Sony's zones share kegs. This needs empirical testing.

3. **Page recycling:** When a slab is fully freed, its pages return to the page allocator. A new slab for ANY zone of the same order can reclaim those pages. This is the **cross-zone reclaim** path, but it requires the entire slab to be freed, not just one item.

4. **Bucket cache:** Freed items go to the per-CPU free bucket first, then to the zone's bucket cache, then back to the slab. Items in buckets are reused LIFO within the same zone.

### Implications for H5

The double-free in H5 frees a ConnectRequest back to its own zone. To reclaim it with controlled data, we need either:

**Option A: Same-zone reclaim** — Allocate another ConnectRequest of the same type. This gives us a ConnectRequest with attacker-controlled fields but limited control over content.

**Option B: Cross-zone page reclaim** — Free ALL ConnectRequests in a slab, force page return to the page allocator, then reclaim with a different zone's allocation. This is the classic approach but requires draining a slab.

**Option C: Reclaim via the same zone but type-confused** — The double-free means the zone has the same slot on its free list twice. First alloc gets the slot for a new ConnectRequest. Second alloc gets it AGAIN, overlapping with the first. Now two "live" ConnectRequests share the same memory — classic type confusion within the same type, controllable via the second allocation while the first is in use.

**Option C is the strongest path for H5.**

## 3. Spray Primitives from WebKit Sandbox

### A. IPv6 Socket Options — `setsockopt` via `ip6_setpktopt`

All allocate from `M_IP6OPT` via `malloc(len, &M_IP6OPT, 1)` (M_WAITOK).

| Option | Constant | Stored at | Size range | Content control | Free control |
|--------|----------|-----------|------------|-----------------|--------------|
| IPV6_RTHDR | 0x33 | pktopts+0x70 | 0x10–0x800+ (must be `byte[1]*8+8`, byte[1] even & non-zero) | Full (bcopy from user) | Yes: `setsockopt(fd, ..., NULL, 0)` or `close(fd)` |
| IPV6_DSTOPTS | 0x32 | pktopts+0xb8 (or +0x68) | `byte[1]*8+8`, min 0x10 | Full (bcopy) | Yes: set again or close |
| IPV6_HOPOPTS | 0x31 | pktopts+0x18 | `byte[0]` bytes, min 0x10 | Full (bcopy) | Yes: set again or close |
| IPV6_NEXTHOP | 0x30 | pktopts+0x60 | `byte[1]*8+8`, min 0x10 | Full (bcopy) | Yes |
| IPV6_PKTINFO | 0x2e/0x13 | pktopts+0x10 | Fixed 0x14 | Mostly (20 bytes) | Yes |

**Key properties:**
- Full content control (user data bcopy'd directly)
- Precise size control (within the `segments*8+8` formula)
- Instant free-on-demand (set option to NULL/0, or close socket)
- Each socket can hold ONE of each option type at a time
- Scale: create many sockets (up to fd limit) for mass spraying
- **Zone: `M_IP6OPT`** — this is a `malloc` type, so allocations go to the general-purpose `malloc` zones sized by power-of-2 (or similar UMA buckets)

**Useful sizes:**
- 0x18: byte[1]=2 → alloc 0x18
- 0x28: byte[1]=4 → alloc 0x28
- 0x38: byte[1]=6 → alloc 0x38
- 0x48: byte[1]=8 → alloc 0x48
- 0x58: byte[1]=0xa → alloc 0x58 (already proven in kernel.js Phase 2)
- 0x68: byte[1]=0xc → alloc 0x68
- 0x78: byte[1]=0xe → alloc 0x78
- 0x88: byte[1]=0x10 → alloc 0x88
- ...up to arbitrary sizes

### B. Pipe Buffers

- **Syscall:** `pipe(2)` → `write(fd, data, len)`
- **Allocation:** Pipe buffer allocated when first written. Default pipe size is 16KB (FreeBSD).
- **Zone:** `pipe_zone` for the pipe struct (~0x100 bytes), then `malloc` for the buffer.
- **Content control:** Full (write data directly)
- **Free control:** `close()` both ends
- **Sandbox concern:** `pipe()` should work from sandbox (it's a basic POSIX syscall). **Needs verification.**
- **Size:** Buffer sizes are typically page-sized (0x1000). Less useful for small-object grooming.

### C. SHM / Mmap

- **Syscall:** `mmap(477)` with MAP_ANON
- **Allocation:** Page-granularity (0x4000 on PS5)
- **Content control:** Full (write directly)
- **Use:** Thread stacks, large buffers. Already proven reachable (kernel.js Phase 1).
- **Not useful for small-object heap grooming** — page allocator, not UMA.

### D. Sysctl

- **Syscall:** `sysctl(202)` — read-only from sandbox perspective
- **Known reachable:** 8 nodes under CTL_KERN (from KRECON)
- **No spray value:** Doesn't allocate controllable kernel memory

### E. IPMI Client/Session Creation

- **Syscall:** `ipmimgr_call(622)`, commands 2 (create_client), 0x400 (connect)
- **Client object:** Zone allocation (type 0x8004 in ID table)
- **ConnectRequest:** Zone `0xffffffff8277e228`, ~0x1c8 bytes
- **Content control:** Name string (0x20 bytes), timeout, various config fields
- **Free control:** `disconnect` (0x520) or `destroy_client` (3)
- **No auth gate needed** for commands 2, 3, 0x400, 0x520
- **This is both the bug trigger AND a spray primitive**

### F. Named Objects

- **Syscall:** `namedobj_create` (557), `namedobj_delete` (558)
- **Allocation:** 0x18-byte object in the per-process ID table
- **No auth gate**
- **Small fixed size** — useful only for 0x18-byte targets
- **Content control:** Name (0x20 bytes, but that's in the ID table entry, not the object)

### G. Event Flags (evf)

- **Syscalls:** `evf_create` (538), `evf_delete` (539)
- **No auth gate**
- **Object size:** Unknown from current analysis, but likely small (flags + mutex + name)
- **Could be useful** if size matches a target

### H. Semaphores (osem)

- **Syscalls:** `osem_create` (549), `osem_delete` (550) (numbers from ID table type 0x120)
- **No auth gate assumed** (not in the reviewed handlers)
- **Object size:** Unknown

### I. Sony-specific candidates NOT useful

| Syscall | Why not |
|---------|---------|
| `jitshm_create` (533) | Two credential checks — blocked from sandbox |
| `budget_create` (568) | Caps bit 62 required |
| `mdbg_service` (601) | Possibly blocked by per-process filter (untested) |
| `opmc_set_hw` (625) | No auth gate but writes MSRs, doesn't allocate controllable heap data |
| `aio_get_data` (665) | DEAD STUB — returns 0x4e, sends SIGTRAP |

## 4. Decision Matrix

### For ConnectRequest reclaim (~0x1c8 bytes, type-specific zone)

| Strategy | Primitive | Feasibility | Control | Notes |
|----------|-----------|-------------|---------|-------|
| **Same-zone double-alloc (Option C)** | IPMI connect (0x400) | HIGH | Partial (name 0x20 bytes, IDs) | Double-free gives same slot to two live objects. Best path. |
| Cross-zone page reclaim | IPV6_RTHDR spray | LOW | Full | Requires draining entire slab of ConnectRequests. Zone is Sony-specific, slab size unknown. |
| Adjacent allocation | Multiple IPMI connects | MEDIUM | Partial | Fill slab to get adjacent ConnectRequests, then free one and reclaim with controlled data |

### For arbitrary kernel R/W after type confusion

| Primitive | Size | Zone | Content control | Free control | Best for |
|-----------|------|------|-----------------|--------------|----------|
| **IPV6_RTHDR** | 0x18–any (8n+8) | M_IP6OPT (malloc zones) | Full | Yes (set to NULL or close) | Reclaiming malloc-zone objects, pipe-like spray |
| **IPV6_DSTOPTS** | 0x10–any | M_IP6OPT | Full | Yes | Same, different pktopts slot |
| **IPV6_HOPOPTS** | 0x10–any | M_IP6OPT | Full | Yes | Same, different pktopts slot |
| **IPMI connect** | ~0x1c8 (zone) | ConnectRequest zone | Partial | Yes (disconnect) | Reclaiming ConnectRequest slots specifically |
| **Pipe struct** | ~0x100 | pipe_zone | None (kernel-filled) | close() | Not useful for content spray |
| **Named objects** | 0x18 | per-process table | Minimal | delete | Tiny objects only |

## 5. Recommended Grooming Strategy for H5

### Phase 0: Heap defragmentation
1. Create N IPMI clients (command 2) to warm up the allocator
2. Create M ConnectRequests (connect to non-existent servers with long timeouts)
3. Free some to create holes, then fill them — this packs the slab

### Phase 1: Trigger the double-free
1. Thread A: `connect(client_X, "nonexistent_server", timeout=long)` — sleeps in `conn_wait`
2. Thread B: `disconnect(client_X)` — frees A's ConnectRequest, resets state to idle
3. Now: ConnectRequest is freed but A still holds a stale pointer to it
4. The zone's free list has this slot available

### Phase 2: First reclaim
1. Thread C: `connect(client_Y, "nonexistent_server", timeout=long)` — allocates a NEW ConnectRequest
2. If the zone reuses the freed slot (LIFO), this new request overlaps with A's stale pointer
3. Now TWO ConnectRequests logically exist at the same address

### Phase 3: Exploitation
- **If we can read through A's stale pointer:** We can read C's ConnectRequest fields, leaking kernel pointers (session pointers, lock addresses, etc.)
- **If we can write through A's stale pointer:** When A wakes up and `conn_finish` runs, it modifies fields that C's ConnectRequest owns — corrupting C's state
- **The panic path** (`conn_finish` checks "linked" bit): We need to avoid this. Either:
  - Ensure A takes the error path (re-acquire fails) rather than the `conn_finish` path
  - Or arrange the overlapping object so the "linked" bit check passes

### Alternative: Cross-zone pivot via IPV6_RTHDR

If same-zone reclaim is insufficient for full R/W:

1. Trigger H5 double-free → ConnectRequest freed
2. Exhaust all ConnectRequest slots in the slab (create many clients + connects)
3. Force slab return to page allocator
4. Spray IPV6_RTHDR allocations of matching page order
5. Some RTHDR data lands in the former ConnectRequest pages
6. A's stale pointer now points into RTHDR data with full content control
7. Use getsockopt to read back (proving overlap), then craft fake objects

**This is harder** but gives full content control over the overlapping memory.

## 6. What We Still Need to Know (Console Testing)

1. **ConnectRequest zone item size**: Is it 0x1c8, 0x1d0, 0x200, or something else? Run `kern.uma.zone` sysctl or probe empirically.
2. **Slab layout**: Items per slab, page order. Determines how many allocations to drain.
3. **Can `pipe()` be called from sandbox?** If yes, pipe buffers are another spray option.
4. **Per-CPU bucket sizes**: How many items are cached per CPU before hitting the slab.
5. **Is `mdbg_service(601)` reachable from sandbox?** If yes, command 0x11 allocates 0x480 bytes without zeroing — potential info leak primitive.
6. **Thread scheduling control**: Can we pin threads to cores or adjust priority from the sandbox? Critical for winning the H5 race.
7. **FD limit**: Maximum open file descriptors — determines how many sockets we can open for IPv6 spray.
8. **IPMI client/connect limits**: Maximum concurrent clients and pending connects.

## 7. Probe Code Additions for kernel.js

When Phase 1 reachability probes return results, add these grooming probes:

```
// Probe: how many IPv6 sockets can we open?
// Probe: how many IPMI clients can we create?
// Probe: does pipe() work?
// Probe: what size does ConnectRequest zone report via kern.uma?
// Probe: can we call namedobj_create?
// Probe: can we call evf_create?
```

These will tell us which spray primitives are actually available from the sandbox, which is the first step before implementing the grooming.
