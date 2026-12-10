# PS5 Jailbreak Endgame — What to Patch After Kernel R/W

> **Offset update (2026-12-05):** `debug_settings_1400_offset_audit_2026-12-05.md` records published 14.00/14.10 security-flags and QA-flags candidates from ps5-payload-dev SDK. The old open question below about finding `qa_flags` is historical. These offsets do not establish kernel R/W or validate a write on this console.

**Status:** Offline roadmap. Nothing here has been run on a console.

This document covers everything from "we have kernel read/write" to "jailbroken PS5". All offsets are from the 14.22 static analysis (`kernel_14.22_analysis.md`); 14.00 offsets will differ but the structure is the same.

---

## 1. ucred Structure Layout (confirmed from 14.22 decomps)

The kernel's credential structure (`struct ucred`) controls all privilege decisions. Every process has one at `proc+0x40` (p_ucred), and every thread caches a copy at `thread+0x140` (td_ucred).

| Offset | Field | Size | Purpose | Source |
|--------|-------|------|---------|--------|
| 0x00 | cr_ref | 4 | Reference count | sys_setuid (malloc size 0x168) |
| 0x04 | cr_uid | 4 | Effective UID | sys_geteuid |
| 0x08 | cr_ruid | 4 | Real UID | sys_getuid: `*(*(td+0x140)+8)` |
| 0x0C | cr_svuid | 4 | Saved UID | sys_setuid pattern |
| 0x10 | cr_ngroups | 4 | Group count | p_cansee: `*(param_1+0x10)` |
| 0x18 | cr_rgid | 4 | Real GID | FreeBSD layout |
| 0x30 | cr_prison | 8 (ptr) | Jail pointer. `== &prison0` means unjailed | jailed(): `*(param_1+0x30) != &prison0` |
| 0x58 | cr_sceAuthId | 8 | Sony auth ID (e.g. 0x4800000000000007) | 34 sites compare `[reg+0x58]` with 0x48... constants |
| 0x60 | cr_sceCaps[0] | 8 | Sony capability bits (bit 62 = most common gate) | helper 0x80811680 tests bit 62 of [rdi+0x60] |
| 0x68 | cr_sceCaps[1] | 8 | More Sony caps (bits 63, 57 checked) | helpers test [rdi+0x68] |
| 0x83 | cr_sceAttr | 1 | Sony attribute byte (bit 7 checked) | helper tests bit 7 of [rdi+0x83] |
| 0x118 | cr_groups[] | ptr | Group list pointer | p_cansee: `*(param_2+0x118)` |

**Total ucred size: 0x168** (from sys_setuid's `malloc(0x168, ...)`).

## 2. Finding Our Process in Kernel Memory

### Strategy A: curthread → proc → ucred (PREFERRED)

From KRECON, we know our PID (115). The fastest path:

1. **Read `allproc`** (`0xffffffff837c9ea0` on 14.22) — this is a global pointer to the head of the process list.
2. **Walk the hash table** — `pfind` uses `pidhashtbl` at `0xffffffff837c9e38`. Each entry at `(pidhashtbl + (pid & pidhashmask) * 8)` is a linked list of proc structs. Walk with `proc+0xc0` as the next pointer, compare `proc+0xbc` (p_pid) to our PID.
3. **Read `proc+0x40`** — this is `p_ucred`, the pointer to our ucred.

### Strategy B: Direct from KRECON proc data

KRECON's `sysctl KERN_PROC` returns 6576 bytes of our proc record, but with NO kernel pointers (they're zeroed by the copyout sanitizer). So we can't use it directly.

### Strategy C: curthread from kstack

If we can find our thread struct (e.g. via `thr_self` returning a thread ID, then scanning the thread list), `thread+0x08` = proc, `thread+0x140` = td_ucred.

**Recommended: Strategy A.** We have sysctl working, we know our PID. With kernel read we can:
```
pidhashtbl_base = kread64(pidhashtbl_addr)
pidhashmask = kread64(pidhashmask_addr)  // at 0xffffffff837c9e30
bucket = pidhashtbl_base + (our_pid & pidhashmask) * 8
proc = kread64(bucket)
// walk: while proc != 0, check kread32(proc+0xbc) == our_pid
ucred = kread64(proc + 0x40)
```

## 3. What to Patch in ucred

### Minimum viable jailbreak (5 writes):

| Write | Offset | Old value | New value | Effect |
|-------|--------|-----------|-----------|--------|
| 1 | ucred+0x04 | 1 (uid=1) | 0 | cr_uid = root |
| 2 | ucred+0x08 | 1 | 0 | cr_ruid = root |
| 3 | ucred+0x30 | <jail_ptr> | prison0 addr | Escape jail (unjailed) |
| 4 | ucred+0x60 | 0 | 0xFFFFFFFFFFFFFFFF | All Sony caps[0] (incl. bit 62) |
| 5 | ucred+0x68 | 0 | 0xFFFFFFFFFFFFFFFF | All Sony caps[1] |

### Additional patches for full access:

| Write | Offset | New value | Effect |
|-------|--------|-----------|--------|
| 6 | ucred+0x58 | 0x4800000000000007 | Auth ID = highest-privilege Sony identity |
| 7 | ucred+0x83 | set bit 7 | cr_sceAttr flag checked by some helpers |

### Key addresses (14.22, subtract KASLR slide):

| Symbol | Address |
|--------|---------|
| `prison0` | `0xffffffff82e36fe0` |
| `rootvnode` | `0xffffffff8404b510` |
| `allproc` | `0xffffffff837c9ea0` |
| `pidhashtbl` | `0xffffffff837c9e38` |
| `pidhashmask` | `0xffffffff837c9e30` |
| `allproc_lock` | `0xffffffff837c9e80` |

**KASLR:** PS5 uses KASLR. We need a kernel text leak to compute the slide. Options:
- If the IPMI H5 double-free gives us a type-confused read, we can read a vtable pointer from an overlapped object and subtract the known static address.
- Alternatively, some kernel heap objects contain function pointers at known offsets.

## 4. Sandbox Escape — Is ucred Enough?

### FreeBSD MAC framework

PS5 uses FreeBSD's MAC (Mandatory Access Control) framework on top of ucred checks. Sony's MAC policy is loaded as a kernel module. Patching ucred handles:
- All `jailed()` checks (cr_prison = prison0)
- All `priv_check()` calls (uid=0 + caps)
- All Sony auth-ID and capability-bit gates

### Filesystem access (rootvnode)

Even with uid=0 and unjailed, the process's root vnode may still be a chroot. For full filesystem access:
- Patch `proc+0x48` (p_fd, the filedesc pointer) → within that struct, the `fd_rdir` and `fd_cdir` fields should point to the real `rootvnode`.
- Read the global `rootvnode` (`0xffffffff8404b510` on 14.22), then:
  ```
  fd = kread64(proc + 0x48)
  kwrite64(fd + 0x08, rootvnode_value)   // fd_rdir = rootvnode
  kwrite64(fd + 0x10, rootvnode_value)   // fd_cdir = rootvnode
  ```

### MAC policy override

If Sony's MAC module still blocks operations after ucred + rootvnode patches, the nuclear option is to find and disable the MAC policy entry. On prior PS5 firmwares (<=11.00), jailbreaks patched:
- The security.mac.xxx sysctl nodes
- The MAC policy ops struct (zeroing the check functions)

This is a last resort. The ucred + rootvnode + caps approach has been sufficient on every public PS5 jailbreak to date.

## 5. Prior PS5 Jailbreak References

### bd-jb (SpecterDev, PS5 <=4.51 / <=7.55)

Patches applied after kernel R/W:
1. **ucred patches:** uid=0, caps=all 1s, auth ID = privileged, prison = prison0
2. **rootvnode escape:** fd_rdir and fd_cdir set to real rootvnode
3. **QA flags:** Set `qa_flags` global to 0xFFFFFFFF (enables debug settings, dev kit features, internal browser, etc.)
4. **Kernel .text write:** Disable write protection on kernel text pages (CR0 WP bit or page table modification) to patch code
5. **Syscall installation:** Install custom syscalls (kexec, mmap with kernel access, etc.) at unused sysent slots
6. **Dynamic linker patch:** Allow loading unsigned code (bypass SceAuthModule checks)

### PPPwn (TheFlow, PS5 <=11.00)

Used the PPPoE vulnerability for kernel code execution. Post-exploit:
1. Same ucred/rootvnode/caps patches
2. Installed a payload loader (ELF loader in kernel)
3. No persistence — tethered exploit run at each boot

### Relapse (public, patched in 14.00)

Used aio_multi_wait race for kernel R/W on <=13.60. Same post-exploit pattern.

### Common pattern across ALL PS5 jailbreaks:

```
1. Leak KASLR slide
2. Find our proc (via allproc walk or PID hash lookup)
3. Read ucred pointer from proc+0x40
4. Patch ucred: uid=0, prison=prison0, caps=0xFFFFFFFF..., authid=privileged
5. Patch filedesc: fd_rdir/fd_cdir = rootvnode
6. (Optional) Set qa_flags for debug features
7. (Optional) Install custom syscalls for persistent kernel access
8. (Optional) Disable kernel text write protection for code patching
```

## 6. Post-Jailbreak Payload

After privilege escalation, the standard PS5 jailbreak flow:

### Immediate (from WebKit process):
1. **Verify privilege:** `getuid() == 0`, can open `/dev/console`, can read `/`
2. **Mount devfs:** Mount `/dev` if not already accessible
3. **Enable debug settings:** Write to `qa_flags` or the equivalent sysctl
4. **Install payload loader:** A minimal ELF loader that can be triggered via a network socket or USB

### Full payload (loaded by the loader):
1. **FTP server:** Filesystem access over network
2. **Package installer:** Install .pkg files (homebrew, backups)
3. **Debug settings:** Enable the internal browser, rest mode payload, etc.
4. **Webkit redirect:** Point the User's Guide to a local/custom page for persistent trigger

### Notification to user:
Current code in boot.js shows: `'PS5 14.xx Jailbreak - Ziggy, cxt99, mart.fyi'`

## 7. Persistence Considerations

### PS5 jailbreaks are TETHERED (no persistence across reboot)

**Why:**
- PS5 Secure Boot chain: boot ROM → encrypted bootloader → signed kernel → signed modules
- The kernel is verified by the bootloader before execution
- No known bypass of the Secure Boot chain on any PS5 firmware
- The hypervisor (which runs above the kernel) also validates kernel integrity

**What this means:**
- Every boot requires re-running the exploit chain (WebKit → kernel R/W → patches)
- The User's Guide (or other browser entry point) must be loaded each time
- DNS redirect or similar mechanism needed to serve the exploit page

**Partial persistence options:**
- **Rest mode:** PS5 in rest mode preserves memory state. If the console doesn't fully reboot, the jailbreak persists through rest mode cycles.
- **Webkit cache:** The exploit page can be cached in the browser, reducing the need for a server on subsequent runs (but this is unreliable).
- **USB payload:** Boot payload from USB after the initial WebKit trigger, so only the trigger needs network access.

### goldhen-style persistence (PS4 precedent)

On PS4, GoldHEN achieved "semi-persistence" by:
1. Installing a payload at a known filesystem path
2. Hooking the kernel's module loader to load it at boot
3. This still required the initial exploit to run once per boot, but the full payload was loaded from disk automatically

The same approach is viable on PS5 once we have kernel R/W + filesystem access.

## 8. Implementation Order (for kernel.js)

Once kernel R/W is confirmed working via the IPMI H5 race:

```
Phase 5: KASLR defeat
  - Read a known kernel object's vtable pointer
  - Compute slide = leaked_ptr - static_addr

Phase 6: Process lookup
  - Read pidhashtbl via kread64
  - Walk hash bucket for our PID
  - Read ucred pointer from proc+0x40

Phase 7: Privilege escalation
  - kwrite32(ucred+0x04, 0)        // cr_uid = 0
  - kwrite32(ucred+0x08, 0)        // cr_ruid = 0
  - kwrite64(ucred+0x30, prison0)  // escape jail
  - kwrite64(ucred+0x60, -1)       // all caps[0]
  - kwrite64(ucred+0x68, -1)       // all caps[1]
  - kwrite64(ucred+0x58, 0x4800000000000007) // auth ID

Phase 8: Filesystem escape
  - Read rootvnode global
  - fd = kread64(proc+0x48)
  - kwrite64(fd+0x08, rootvnode)   // fd_rdir
  - kwrite64(fd+0x10, rootvnode)   // fd_cdir

Phase 9: Verification
  - getuid() should return 0
  - Try opening /dev/console or /
  - Beacon results

Phase 10: Payload delivery
  - Load and execute the jailbreak payload
  - Show notification to user
```

## 9. Open Questions

1. **KASLR slide leak:** How do we get the first kernel pointer? The IPMI H5 double-free gives us a type-confused object, but we need to identify what type we overlap with and where its vtable or function pointers are.

2. **Thread-local ucred:** `sys_getuid` reads `td_ucred` (thread+0x140), not `p_ucred` (proc+0x40). We should patch both, or at least the thread's cached copy. Some operations re-read p_ucred, so patching it is essential. The td_ucred should update automatically on the next syscall that refreshes it, but to be safe, patch both.

3. **MAC policy details:** We haven't fully mapped Sony's MAC module. If ucred patching alone doesn't grant full access, we'll need to find the MAC ops struct and zero the relevant hooks.

4. **14.00 vs 14.22 offset differences:** All addresses here are 14.22. The 14.00 kernel needs its own offset pass. The structure layouts should be identical (same FreeBSD base, same Sony additions), but global addresses and function addresses will differ.

5. **qa_flags location:** Not yet found in the static analysis. It's a global that enables debug/dev features. On prior firmwares it was near other system configuration globals.

---

*This document is a roadmap only. Nothing here has been tested on a console. The implementation lives in `src/native/kernel.js` (phases 1-4 built) and will be extended with phases 5-10 when kernel R/W is confirmed.*
