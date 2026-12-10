# GitHub & Web Research Findings — PS5 Kernel Exploitation

**Date:** 2026-11-29. Compiled from public GitHub repos, write-ups, and research pages.
**Purpose:** Extract concrete offsets, techniques, and code patterns for the 14.00/14.10 kernel exploit.

---

## 1. ucred Structure (Cross-Firmware, Stable 7.00–13.60)

From wooluo/ps5-firmware-research: ucred layout is **single-epoch** — identical from FW 7.00 to 13.60.

| Offset | Field | Size | Notes |
|--------|-------|------|-------|
| +0x00 | cr_ref | 4 | Reference count |
| +0x04 | cr_uid | 4 | Effective UID |
| +0x08 | cr_ruid | 4 | Real UID |
| +0x0C | cr_svuid | 4 | Saved UID |
| +0x10 | cr_ngroups | 4 | Number of groups |
| +0x14 | cr_rgid | 4 | Real GID |
| +0x18 | cr_svgid | 4 | Saved GID |
| +0x58 | sceAuthId | 8 | Sony auth ID (replaces FreeBSD MAC/jail fields) |
| +0x60 | sceCaps[0] | 8 | Sony capabilities word 0 |
| +0x68 | sceCaps[1] | 8 | Sony capabilities word 1 |
| +0x80 | sceAttrs | 8 | Sony attribute flags |

**Jailbreak target values:**
- `sceAuthId` = `0x4800000000000010` (system process, lo=7 hi=0x48000000)
- `sceCaps[0]` = `0xFFFFFFFFFFFFFFFF` (all capabilities)
- `sceCaps[1]` = `0xFFFFFFFFFFFFFFFF`
- `cr_uid` = 0, `cr_ruid` = 0

**Verification against our decomps:** Matches perfectly with verified_offsets_14.22.md:
- cred_475510.c checks `*(cred+0x58) == 0x4800000000000010` ✓
- cred_811f80.c checks `*(cred+0x80) & 0x1000000` ✓
- sys_getuid reads `*(cred+0x08)` for ruid ✓
- jailed.c checks `*(cred+0x30) != &prison0` ✓

**Note:** wooluo says Sony replaced FreeBSD MAC/jail/audit fields starting at +0x1C with Sony-specific fields. The `cr_prison` field at +0x30 (from our jailed.c decomp) is in this replaced region but still functions as a jail pointer.

Source: https://github.com/wooluo/ps5-firmware-research

## 2. proc Structure (Stable)

| Offset | Field | Source |
|--------|-------|--------|
| +0x40 | p_ucred | wooluo + our sys_setuid.c decomp |
| +0x48 | p_fd (filedesc) | wooluo + our set_rootvnode.c decomp |
| +0xBC | p_pid | wooluo + our pfind.c decomp |
| +0x3E8 | p_dynlib | wooluo (not verified in our decomps) |
| +0xC38-0xC48 | p_aioInfo | wooluo (varies by FW epoch) |

**Note:** wooluo reports `p_ucred` at 0x40 and `p_fd` at 0x48 are "not compile-verified" but match our independent verification from decomps.

## 3. filedesc Structure (Stable)

| Offset | Field | Source |
|--------|-------|--------|
| +0x00 | fd_files | wooluo |
| +0x08 | fd_cdir | wooluo + our set_rootvnode.c decomp |
| +0x10 | fd_rdir | wooluo + our set_rootvnode.c decomp |
| +0x18 | fd_jdir | wooluo |

## 4. Kernel Global Addresses by Firmware

From wooluo/ps5-firmware-research (these are offsets from kernel base, NOT absolute addresses):

| Firmware | kernelData | allproc | rootvnode | securityFlags |
|----------|------------|---------|-----------|---------------|
| 7.00–7.61 | 0xC50000 | 0x34A9D50 | 0x3D17510 | 0x1718064 |
| 8.00–8.60 | 0xC70000 | 0x34E5D50 | 0x3D6B510 | 0x1733064 |
| 9.00–9.60 | 0xCA0000 | 0x33F5D50 | 0x3C7B510 | 0x1A12064 |
| 10.00–10.60 | 0xCC0000 | 0x3425D70 | 0x3C63510 | 0x1A39064 |
| 11.00–11.60 | 0xD30000 | 0x35A5D70 | 0x3DE7510 | 0x1ABC064 |
| 12.00–12.70 | 0xD50000 | 0x35D5E00 | 0x3E27510 | 0x1AD3064 |
| 13.00–13.20 | 0xCB0000 | 0x3575E00 | 0x3DE3510 | 0x1A49064 |
| 13.40–13.42 | 0xCB0000 | 0x3579E80 | 0x3DE7510 | 0x1A49064 |
| 13.60 | 0xCC0000 | 0x3589E80 | 0x3E0B510 | 0x1A5C064 |

**14.00/14.10: NOT IN THIS TABLE.** Our 14.22 static analysis found:
- `pidhashtbl` = 0xffffffff837c9e38
- `rootvnode` = 0xffffffff8404b510
- `prison0` = 0xffffffff82e36fe0

These are absolute (unslid) addresses from the 14.22 image. With KASLR, we need the slide first.

**securityFlags sub-offsets** (stable across FW):
- `targetId` at securityFlags+0x09
- `qaFlags` at securityFlags+0x24
- `utokenFlags` at securityFlags+0x8C

## 5. IPV6 Socket R/W Primitive (Cryptogenic/PS5-IPV6-Kernel-Exploit)

The technique for <=4.51 FW:
1. **Bug:** UAF on `ip6_pktopts` via `IPV6_2292PKTOPTIONS` setsockopt race
2. **Overlap:** Free pktopts on master socket, refill with `ip6_rthdr` spray containing tagged tclass
3. **Info leak:** Overlapping pktopts and rthdr leak kqueue from 0x200 slab and pktopts from 0x100 slab
4. **R/W primitive:** Re-fake pktopts, use `IPV6_PKTINFO` for reads (getsockopt) and writes (setsockopt). Point pktinfo pointer at target kernel address → read/write 8 bytes
5. **Limitation:** Write has constraint — bytes 0x10-0x14 must be zero or valid interface index
6. **Upgrade:** Later work used pipe buffers for unconstrained R/W

**Key insight for us:** The `IPV6_RTHDR` spray is used to reclaim freed pktopts objects. The spray allocates controlled data into the M_IP6OPT malloc zone. This confirms our heap_grooming_strategy.md approach.

Source: https://github.com/Cryptogenic/PS5-IPV6-Kernel-Exploit

## 6. Relapse Exploit (aio_multi_wait Race, FW 7.00–13.60)

From wooluo's analysis of the Relapse mechanism:

1. **KASLR leak:** `rtmsg2` mode — sockaddr length-alignment leaks kernel base
2. **aio race:** `aio_multi_wait` UAF race with heap layouts:
   - `waiterSize` = 0x38
   - `requestSize` = 0x28
3. **R/W primitive via sysctl OID corruption:**
   - `flipOidKind()` decrements the kind byte of sysctl OID nodes
   - Original kind: `0x80048002` → writable kind: `0x70048002`
   - Two nodes (a, c) form low/high 32-bit halves of the R/W window
   - `aimWindow` corrupts `oid_arg1` to target a kernel address
   - Exploited nodes route to `sysctl_handle_int` for the actual read/write
4. **sysctl_oid layout:** next@0x00, name@0x08, number@0x10, kind@0x14, arg1@0x18, arg2@0x20, desc@0x28, handler@0x30
5. **Patched on 14.00+** — the AIO race and sysctl kind-flip are both fixed

Source: https://github.com/ntfargo/Relapse-Exploit (archived), wooluo analysis

## 7. FreeBSD UMA Double-Free Technique (umtx LPE)

From accessvector.net FreeBSD-SA-24:14.umtx write-up (affects FreeBSD 11.0–14.1):

1. **Bug:** Race in `UMTX_OP_SHM` with `UMTX_SHM_DESTROY` — two concurrent destroys each drop refcount, leaving a dangling pointer
2. **Double-free mechanism:** Close the dangling fd → frees shmfd → lookup gets new fd to freed memory → close again → double free
3. **LIFO exploitation:** Heap allocator is LIFO, so freeing same address twice means next two allocs from same bucket return same pointer
4. **Target bucket:** `malloc256` (shmfd is 208 bytes, ucred is 256 bytes — BOTH in same bucket on FreeBSD general heap)
5. **Reclaim primitive:** `cap_ioctls_limit` — user-chosen size, user-chosen content, kernel malloc. Perfect for UAF reclaim:
   - Allocate: `cap_ioctls_limit(fd, ioctls, count)` → `malloc(count * 8)`
   - Read back: `cap_ioctls_get(fd, ...)` → reads the buffer
   - Free: `cap_ioctls_limit(fd, NULL, 0)` → frees
6. **Privilege escalation:** Allocate cap_ioctls_limit buffer in freed slot → allocate ucred over it via `setuid(getuid())` → read back ucred → modify `cr_uid` to 0, raise `cr_ref` → free and re-allocate → process now has root credential
7. **Stability:** Thread synchronization is critical. Replacing thread create/reap with barrier-style sync eliminated panics.

**Key insight for us:** `cap_ioctls_limit` is an excellent reclaim primitive IF reachable from the PS5 sandbox. Need to check if it's available (it's a FreeBSD standard syscall, not Sony-custom).

Source: https://accessvector.net/2024/freebsd-umtx-privesc

## 8. PS5SDK Kernel R/W API

From PS5Dev/PS5SDK kernel_hacking.md:

```c
// Setup
kernel_init_rw(args->rwpair[0], args->rwpair[1], args->rwpipe, args->kpipe_addr);

// Read
kernel_copyout(uint64_t ksrc, void *dest, size_t length);

// Write
kernel_copyin(void *src, uint64_t kdest, size_t length);

// ucred patch example
kernel_copyin(&tagged_uid, cur_proc_ucred_addr + OFFSET_KERNEL_UCRED_CR_UID, sizeof(tagged_uid));

// Proc lookup
kernel_copyout(kdata_base + OFFSET_KERNEL_DATA_BASE_ALLPROC, &cur_proc_addr, sizeof(cur_proc_addr));
```

**Uses pipe-based R/W internally.** The `rwpair`, `rwpipe`, and `kpipe_addr` are pre-established by the WebKit exploit stage.

Source: https://github.com/PS5Dev/PS5SDK

## 9. P2JB Exploit (FW 11.00–12.70)

From DuskFal1/p2jb:
- Bug: `sys_kqueueex` holds crhold() on calling thread's ucred, error path never calls crfree(), leaking a reference per call
- Exploitation: Wrap the reference counter to zero via repeated calls → UAF on the ucred
- Patches curproc ucred to gain root (SYSTEM authid, full SCE caps)
- Patched in FW 13.00

Source: https://github.com/DuskFal1/p2jb

## 10. Key Takeaways for 14.00/14.10

### What's confirmed stable across all public PS5 jailbreaks:
1. **ucred layout** — identical from 7.00 to 13.60 (and matches our 14.22 decomps)
2. **proc→p_ucred at +0x40** — every public exploit uses this
3. **filedesc layout** — fd_cdir at +0x08, fd_rdir at +0x10
4. **Jailbreak pattern** — always: find proc → read p_ucred → patch uid/caps/authid/prison → patch filedesc for rootvnode

### What we need that's firmware-specific:
1. **KASLR slide** — every FW needs a new leak. Relapse used rtmsg2 (patched). We need a new info leak or brute force.
2. **Global addresses** — allproc, rootvnode, prison0 move with each FW build
3. **Gadget addresses** — if we need ROP in kernel space

### New primitive to investigate:
- **`cap_ioctls_limit`** as a reclaim spray — size-controlled, content-controlled, free-on-demand. If reachable from WebKit sandbox, this is better than IPV6_RTHDR for general heap reclaim.
- **`setuid(getuid())`** forces ucred allocation — useful for aliasing ucred with controlled data

### What's NOT available on 14.00+:
- Relapse AIO race (patched)
- sysctl OID kind-flip R/W (patched)
- P2JB kqueueex ucred leak (patched)
- PPPwn (PS4 only, PS5 up to 8.20 at most)

---

## Source URLs

- https://github.com/Cryptogenic/PS5-IPV6-Kernel-Exploit
- https://github.com/wooluo/ps5-firmware-research
- https://github.com/PS5Dev/PS5SDK
- https://github.com/DuskFal1/p2jb
- https://github.com/ntfargo/Relapse-Exploit
- https://github.com/jaigaresc/Poops-PS5-Java
- https://github.com/EchoStretch/etaHEN
- https://accessvector.net/2024/freebsd-umtx-privesc
- https://argp.github.io/public/binding-the-daemon-wp.pdf
- https://gist.github.com/Gezine/89581201a9c1da80317ffff1de519294
