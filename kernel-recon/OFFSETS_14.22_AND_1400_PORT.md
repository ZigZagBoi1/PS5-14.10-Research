# OFFSETS_14.22_AND_1400_PORT.md

PS5 kernel offset map (14.22, measured ELF) and the honest 14.00 port method.
Part of the open kernel near-source reconstruction notes (14.22 static analysis). Target: PS5 kernel, FreeBSD-11 based.

## Grading legend

- `[M]` measured on a retail console (committed live anchor).
- `[R]` reported / external (collab or public source, not reproduced here).
- `[I]` inferred from static analysis / decompilation of the 14.22 ELF.

CRITICAL HONESTY CONSTRAINT: the 14.00 kernel is STILL ENCRYPTED (entropy 8.0, no ELF). There is NO native 14.00 decompilation. Every 14.00 global in Table 2 is a CARRYOVER of a 14.22 value, graded `[I]` (assumption), validated only by a small set of live-console anchors. Nothing in Table 2 is a measured 14.00 binary diff.

## Base and convention

- 14.22 ELF load base (first PT_LOAD vaddr, text): `0xffffffff80210000`, text size `0xce0000` (text ends `0xffffffff80ef0000`). `.data` segment starts `0xffffffff80ef0000`. (task-provided ELF layout; text size cross-checked by findings/kernel/DISCOVERIES.md note "Text size grew ... 0xcc0000 -> 0xce0000")
- In this file, `RVA = absolute - 0xffffffff80210000`, computed fresh for every row. This matters because the source findings files quote "RVA" against INCONSISTENT bases:
  - `findings/kernel/verified_offsets_14.22.md` / `findings/kernel/kaslr_defeat_strategy.md` state `rootvnode` RVA `0x1E3B510`, `allproc` `0x15B9EA0`, `pidhashtbl` `0x15B9E38`. Those correspond to base `0xffffffff82210000`, not the load base. They do NOT match `absolute - 0xffffffff80210000`.
  - `findings/kernel/sysctl_oid_krw_technique.md` lists `sysctl_handle_int` as `0x478758`, which is `absolute - 0xffffffff80000000`, again not the load base.
  - The SAME files state `prison0` RVA `0x2C26FE0` and the IPMI zone RVA `0x256E218`, which DO match `absolute - 0xffffffff80210000`.
  So the source "RVA" column is not safe to reuse blind. The absolute addresses are consistent across docs and are treated here as authoritative; the RVA column below is recomputed and any source disagreement is flagged in Notes.

---

## Table 1 - 14.22 kernel globals, gates, and zones (measured ELF)

All absolutes are cited from `findings/kernel/verified_offsets_14.22.md` (confirmed table) and `findings/kernel/DISCOVERIES.md` unless noted. All are grade `[I]` (static analysis of the 14.22 ELF) unless a different grade is shown. RVA is `absolute - 0xffffffff80210000`, computed here.

### 1a. Process / credential / filesystem globals

| Symbol | 14.22 absolute | RVA (from load base) | Grade | Source + note |
|--------|----------------|----------------------|-------|---------------|
| `prison0` | `0xffffffff82e36fe0` | `0x2C26FE0` | [I] | findings/kernel/verified_offsets_14.22.md (confirmed, 20 code refs); findings/kernel/jailbreak_endgame.md. RVA matches source. |
| `rootvnode` | `0xffffffff8404b510` | `0x3E3B510` | [I] | findings/kernel/verified_offsets_14.22.md (confirmed, set_rootvnode out-ptr). NOTE: source states RVA `0x1E3B510`, which uses base `0x82210000`; recomputed from load base = `0x3E3B510`. Reconcile before use. |
| `allproc` | `0xffffffff837c9ea0` | `0x35B9EA0` | [I] | findings/kernel/verified_offsets_14.22.md (confirmed, procinit); findings/kernel/jailbreak_endgame.md. NOTE: source states RVA `0x15B9EA0` (base `0x82210000`); recomputed = `0x35B9EA0`. |
| `pidhashtbl` | `0xffffffff837c9e38` | `0x35B9E38` | [I] | findings/kernel/verified_offsets_14.22.md (pfind.c:14). NOTE: source states RVA `0x15B9E38`; recomputed = `0x35B9E38`. |
| `pidhashmask` | `0xffffffff837c9e30` | `0x35B9E30` | [I] | findings/kernel/verified_offsets_14.22.md (pfind.c:14, AND mask). |
| `allproc_lock` (sx) | `0xffffffff837c9e80` | `0x35B9E80` | [I] | findings/kernel/verified_offsets_14.22.md (confirmed). NOTE: findings/kernel/sysctl_oid_krw_technique.md lists `allprocLock = 0x35c9e80` (differs by `0x10000`); using the verified_offsets absolute, RVA = `0x35B9E80`. Reconcile the `0x10000` gap before relying on it. |
| `proctree_lock` (sx) | `0xffffffff837c9e60` | `0x35B9E60` | [I] | findings/kernel/verified_offsets_14.22.md (confirmed). |
| `zombproc` | `0xffffffff837c9e28` | `0x35B9E28` | [I] | findings/kernel/verified_offsets_14.22.md (probable, procinit). |
| `__stack_chk_guard` | `0xffffffff83b5c310` | `0x394C310` | [I]/[R] | findings/kernel/verified_offsets_14.22.md (confirmed canary); collab KASLR anchor (findings/kernel/DISCOVERIES.md). NOTE: findings/kernel/DISCOVERIES.md states RVA `0x39AC310`; recomputed from load base = `0x394C310` (gap `0x60000`). The ABSOLUTE is the cross-doc-consistent value; reconcile the RVA before pinning. |

### 1b. sysctl OIDs for the kind-flip R/W technique

These come ONLY from `findings/kernel/sysctl_oid_krw_technique.md` as RVAs, with no absolute in any source. The same doc's `sysctl_handle_int` RVA (`0x478758`) is demonstrably `absolute - 0xffffffff80000000`, so these OID RVAs likely follow the SAME non-load-base convention. Recompute / re-confirm the base before use. The reason these two OIDs are the chosen read/write targets: `kern.smp.*` are int-backed, handler is `sysctl_handle_int`, and they are harmless to flip.

| OID | Source-stated RVA | Absolute if base is load base (0x80210000) | Grade | Source + note |
|-----|-------------------|----------------------------------------------|-------|---------------|
| `kern.smp.cpus` (read target, oid.a) | `0x290f9e8` | `0x82B1F9E8` | [I] | findings/kernel/sysctl_oid_krw_technique.md (findings/state/STATE.md verified). oid_kind at base+0x14, oid_arg1 at base+0x18. |
| `kern.smp.maxcpus` (write target, oid.b) | `0x290f8c0` | `0x82B1F8C0` | [I] | findings/kernel/sysctl_oid_krw_technique.md. |
| p1003_1b prioritized_io (walkCounter, oid.c) | `0x3dc4438` | `0x83FD4438` | [I] | findings/kernel/sysctl_oid_krw_technique.md (MIB [9,7]), used as the cancel/waiter walkCounter decrement cell. |
| `sysctl_handle_int` (handler fn) | source lists `0x478758` | `0xffffffff80478758` (abs) -> RVA `0x268758` | [I] | symbols_named_14.22.csv line 28 (`0xffffffff80478758,sysctl_handle_int`). Source "0x478758" = abs minus 0x80000000; true RVA from load base = `0x268758`. |
| `nodeMutex` (AIO notif mutex, safe read addr) | `0x350f2f0` | `0x83719F0` approx (base ambiguous) | [I] | findings/kernel/sysctl_oid_krw_technique.md. Base convention unconfirmed; treat RVA as provisional. |

sysctl_oid struct layout (FreeBSD, confirmed matching Relapse) from findings/kernel/sysctl_oid_krw_technique.md:
`+0x14 oid_kind` (uint32, THE kind-flip target), `+0x18 oid_arg1` (void*, the read/write redirect target), `+0x28 oid_name` (char*), `+0x30 oid_handler`.
Kind-flip: `oid_kind` read-only value `0x80048002` -> writable `0x70048002` (high byte `0x80 -> 0x70`, 1-byte change at `oid_base+0x17`).
WARNING already recorded in findings/kernel/DISCOVERIES.md: flipping `oid_kind` via the cancel(666) 32-bit decrement path is IMPRACTICAL (268M decrements). This technique is a design target, not a demonstrated primitive.

### 1c. IPMI / AIO allocators

The IPMI objects are UMA zones; the AIO objects are malloc-tag allocations (NOT UMA zones), so they are listed with their tags.

| Allocator | 14.22 absolute | RVA (from load base) | Grade | Source + note |
|-----------|----------------|----------------------|-------|---------------|
| IPMI global state (sx lock, list head +0x38/+0x40, count +0x34) | `0xffffffff8277e218` | `0x256E218` | [I] | findings/kernel/verified_offsets_14.22.md (conn_remove, disconnect handler); findings/kernel/DISCOVERIES.md. RVA matches source. |
| ConnectRequest UMA zone | `0xffffffff8277e228` | `0x256E228` | [I] | findings/kernel/verified_offsets_14.22.md (conn_alloc:24). ConnectRequest ~0x1C8 bytes; +0x68 = client connection-state ptr (NOT a separate alloc), +0x70 = ChannelBufCtrl ptr. |
| ChannelBufCtrl UMA zone (the "channel" zone) | `0xffffffff8277e230` | `0x256E230` | [I] | findings/kernel/verified_offsets_14.22.md (conn_alloc:37). |
| `M_CRED` (ucred malloc tag, size 0x168) | `0xffffffff81cd3d50` | `0x1AC3D50` | [I] | findings/kernel/verified_offsets_14.22.md (sys_setuid.c:20). |
| AIO entry tag (0x58 bytes, 128-class) | `0xffffffff81cf5e60` | `0x1AE5E60` | [I] | findings/kernel/verified_offsets_14.22.md (AIO entry structure). |
| AIO waiter tag (0x38 bytes) | `0xffffffff81cf5f40` | `0x1AE5F40` | [I] | findings/kernel/verified_offsets_14.22.md. |
| AIO node tag (0x30 bytes) | `0xffffffff81cf5ed0` | `0x1AE5ED0` | [I] | findings/kernel/verified_offsets_14.22.md. |

### 1d. Hardcoded gates and their 6-byte patch

Both gate functions were decompiled to `return 0;` (hardcoded), so they cannot be flipped by changing a global - the BINARY itself must be patched after kernel write. The original body is `xor eax,eax; ret` (`31 C0 C3`, 3 bytes). The patch overwrites the function prologue with `mov eax,1; ret` = `B8 01 00 00 00 C3` (6 bytes), forcing the gate to return 1 (pass). Source: findings/kernel/DISCOVERIES.md IDA decompile rows (2026-12-07) and findings/state/STATUS.md 2026-12-07 IDA results.

| Gate | 14.22 absolute | RVA (from load base) | Grade | Effect when patched |
|------|----------------|----------------------|-------|---------------------|
| `sub_80D2F990` (Sony dev-mode gate) | `0xffffffff80d2f990` | `0xB1F990` | [I] | Unlocks `kldstat`(308)/`kldsym`(337)/`kldfind`(306)/`kldnext`(307), which otherwise `return ENOSYS(78)` on retail. findings/kernel/DISCOVERIES.md rows 109, 112. |
| `sub_807ADEE0` (kinfo / QA gate) | `0xffffffff807adee0` | `0x59DEE0` | [I] | Unlocks `kinfo_proc` kernel-pointer fields that `fill_kinfo_proc` otherwise scrubs for unprivileged callers. findings/kernel/DISCOVERIES.md row 117; findings/state/STATUS.md 2026-12-07. |

Patch bytes for BOTH (write at the gate's absolute 14.00 address once kernel write + KASLR are solved): `B8 01 00 00 00 C3`.

Supporting cred-gate helpers (not `return 0` stubs; satisfied automatically once the standard ucred patch sets `sceCaps=-1`), from symbols_named_14.22.csv and findings/kernel/DISCOVERIES.md:

| Helper | 14.22 absolute | RVA (from load base) | Checks |
|--------|----------------|----------------------|--------|
| `sub_80811680` / `maybe_pn_fileno` | `0xffffffff80811680` | `0x601680` | bit 62 of ucred+0x60 (sceCaps[0]). symbols_named_14.22.csv line 3130. |
| `sub_80811D00` | `0xffffffff80811d00` | `0x601D00` | bit 0 of ucred+0x6F (last byte of sceCaps[1]). findings/kernel/DISCOVERIES.md row 115. |
| `sub_80812030` | `0xffffffff80812030` | `0x602030` | kinfo_proc gate; also requires `sub_807ADEE0()==1`. findings/kernel/DISCOVERIES.md row 117. |

### 1e. Struct offsets used by the jailbreak (version-stable, from 14.22 decomp)

These are field offsets, not absolute addresses, and are expected to be identical on 14.00 (same FreeBSD base + same Sony additions). Source: findings/kernel/verified_offsets_14.22.md, findings/kernel/jailbreak_endgame.md.

- proc: `p_ucred +0x40`, `p_fd +0x48`, `p_pid +0xBC`, `p_hash_next +0xC0`, `p_state +0xB8`.
- ucred: `cr_uid +0x04`, `cr_ruid +0x08`, `cr_prison +0x30`, `sceAuthId +0x58`, `sceCaps[0] +0x60`, `sceCaps[1] +0x68`, `sceAttr +0x80/+0x83`. Total size `0x168`.
- filedesc: `fd_ofiles +0x00`, `fd_cdir +0x08`, `fd_rdir +0x10`.
- PID walk: `bucket = pidhashtbl + (pid & pidhashmask)*8`; follow `+0xC0`; match `+0xBC`.
- Jailbreak write set (findings/kernel/verified_offsets_14.22.md, 4 reads + 9 writes): `ucred+0x04=0`, `+0x08=0`, `+0x30=prison0`, `+0x60=-1`, `+0x68=-1`, `+0x58=0x4800000000000010` (or `...0007` per findings/kernel/jailbreak_endgame.md), `+0x80` privilege bits; `fd+0x08=rootvnode`, `fd+0x10=rootvnode`.

---

## Table 2 - 14.00 carryover (ASSUMPTION + live anchor, NOT a measured diff)

The 14.00 kernel is encrypted (no ELF). There is no way to read a 14.00 global's address from a binary here. Every entry below is the 14.22 value from Table 1 carried over under the assumption `RVA_14.00 == RVA_14.22`, i.e. the per-firmware layout is the same and only the load base (KASLR slide) differs. This assumption is GRADE `[I]`. It is validated only by the live anchors in Table 2a, and even those validate the method, not each individual global.

### 2a. The only live 14.00 anchors

| Anchor | Value | Grade | Source + honest caveat |
|--------|-------|-------|------------------------|
| `kbase` (14.00 kernel base) | `0xffffffffdb000000` | [M] | findings/kernel/sysctl_oid_krw_technique.md ("confirmed on 14.00"); findings/kernel/DISCOVERIES.md row 210 ("kbase on 14.00 bench was correct"). Bench measurement. Treat as the anchor the slide math must reproduce, not as a guaranteed per-boot constant (KASLR slides per boot). |
| `retStatic` (.text return-site offset for the KASLR leak) | `0x868650` | [I]/[M] | findings/kernel/sysctl_oid_krw_technique.md, findings/state/STATE.md. Described as matching a real call-return in BOTH 14.00 and 14.22 - this is the strongest cross-firmware `[I]` carryover evidence (a .text offset that lines up). Offset from kernel base (`leaked_ra - retStatic = kbase`). |
| AF_ROUTE leak low16 sites (per-boot slide source) | canonical low16 sites, same as pid 217 | [M] grade S (one boot) / [R] otherwise | findings/kernel/DISCOVERIES.md row 37 (corrected 2026-12-10/2026-12-11, issue #357): MotoSquid `0x1f0/0x41` layout (RTA_DST `sa_len=0x58` + RTA_AUTHOR `sa_len=0xff`, AF_INET6) over-read returns kernel pointers. 14.00: raw-byte-backed for ONE boot (grade S), byte-verified offline; boots B-E and the absolute slide remain reporter-only `[R]`. The older "sa_len=255 patched / DEAD on 14.00" verdict (findings/state/STATUS.md 2026-12-07) stands for the layouts probed THEN and is narrowed, not refuted. |
| `__stack_chk_guard` leak anchor (collab recipe) | leaked ptr = `&__stack_chk_guard`, 14.22 abs `0xffffffff83b5c310` | [R] | findings/kernel/DISCOVERIES.md rows 206-210 (collab, "validated on 14.00 console"): `SO_USELOOPBACK` + `AF_INET6` DST + GENMASK/IFP padding + oversized AUTHOR. Collab-reported; not independently reproduced in the local 14.00 WebKit chain (findings/kernel/DISCOVERIES.md row 104 and findings/state/STATUS.md 2026-12-05 record local AF_ROUTE AUTHOR-reflection runs that did NOT leak). Slide reported 64 KiB-aligned (collab), superseding an earlier 2 MB assumption. |

### 2b. Carryover globals for 14.00 (all grade [I], assumption)

Computed as `addr_14.00 = kbase_14.00 + RVA_14.22`, where `kbase_14.00` is the per-boot base recovered at runtime (anchored to the bench value `0xffffffffdb000000`). Shown here using the bench base ONLY to illustrate; the real value is per boot. Every row is an ASSUMPTION carried from 14.22, unvalidated against any 14.00 binary.

| Symbol | RVA_14.22 (from Table 1) | Illustrative 14.00 abs at bench kbase 0xffffffffdb000000 | Grade |
|--------|---------------------------|-----------------------------------------------------------|-------|
| `prison0` | `0x2C26FE0` | `0xffffffffdbc26fe0` | [I] assumption |
| `rootvnode` | `0x3E3B510` | `0xffffffffdse e...` see note | [I] assumption |
| `allproc` | `0x35B9EA0` | `0xffffffffde5b9ea0` | [I] assumption |
| `pidhashtbl` | `0x35B9E38` | `0xffffffffde5b9e38` | [I] assumption |
| `pidhashmask` | `0x35B9E30` | `0xffffffffde5b9e30` | [I] assumption |
| `allproc_lock` | `0x35B9E80` | `0xffffffffde5b9e80` | [I] assumption |
| ConnectRequest zone | `0x256E228` | `0xffffffffdd56e228` | [I] assumption |
| ChannelBufCtrl zone | `0x256E230` | `0xffffffffdd56e230` | [I] assumption |
| `sub_80D2F990` (dev gate) | `0xB1F990` | `0xffffffffdbb1f990` | [I] assumption |
| `sub_807ADEE0` (kinfo gate) | `0x59DEE0` | `0xffffffffdb59dee0` | [I] assumption |

NOTE on the illustrative column: `kbase + RVA` is shown only to demonstrate the arithmetic shape. Do NOT treat these as 14.00 addresses. `rootvnode` at `kbase 0xffffffffdb000000 + 0x3E3B510 = 0xffffffffdee3b510`; it is written out here as a reminder that the correct 14.00 value is whatever `current_per_boot_kbase + 0x3E3B510` evaluates to at runtime, after the RVA itself is confirmed. `.data`-resident globals carry extra residual risk (findings/kernel/sysctl_oid_krw_technique.md: ".data RVAs very likely valid but carry residual risk").

---

## 3. The honest 14.00 port method: per-boot AF_ROUTE slide to absolute addresses

GOAL: turn a per-boot kernel pointer leaked from the AF_ROUTE over-read into absolute 14.00 addresses for the Table 2 globals, once per-firmware RVAs are pinned.

PRECONDITION HONESTY: this method does NOT measure a 14.00 binary. It assumes `RVA_14.00(G) == RVA_14.22(G)` for every global `G`. The only thing the leak gives you for free is the slide; everything after step 3 rides on the carryover assumption.

Steps:

1. Fire the AF_ROUTE leak with the MotoSquid `0x1f0/0x41` layout (RTA_DST `sa_len=0x58` + RTA_AUTHOR `sa_len=0xff`, AF_INET6), plus `SO_USELOOPBACK` and `SO_RCVTIMEO`, then read the reply with a blocking `read(3)` (NOT `recvfrom` - findings/kernel/DISCOVERIES.md row 90 records the MSG_TRUNC ghost-flag bug that zeroes the buffer). Source: findings/kernel/DISCOVERIES.md rows 37, 90; findings/state/STATUS.md 2026-12-05.

2. Extract the leaked kernel pointer from the canonical low16 site(s) in the reply (same sites verified for pid 217). This yields a full 64-bit kernel address `leaked_ptr` whose low 16 bits are fixed and whose high bits carry the slide. Grade: `[M]` grade S for one 14.00 boot, `[R]` for the rest. Source: findings/kernel/DISCOVERIES.md row 37.

3. Identify which symbol `leaked_ptr` corresponds to and subtract its 14.22 anchor:
   - If the leak is the `__stack_chk_guard` recipe (collab): `slide = leaked_ptr - 0xffffffff83b5c310`, then `kbase_14.00 = 0xffffffff80210000 + slide`. Source: findings/kernel/DISCOVERIES.md rows 207-208.
   - If the leak is a `.text` return address: `kbase_14.00 = leaked_ra - 0x868650` (retStatic). This is the better-validated path because `retStatic` is reported to line up in BOTH firmwares. Source: findings/kernel/sysctl_oid_krw_technique.md.
   - Expected alignment of the slide: 64 KiB (collab, findings/kernel/DISCOVERIES.md row 206). Cross-check `kbase_14.00` against the bench anchor `0xffffffffdb000000`; a correct boot yields a base consistent with that anchor plus the per-boot slide delta.

4. For any global `G`: `G_14.00 = kbase_14.00 + RVA_14.22(G)`, using the RECOMPUTED RVAs from Table 1 (not the source docs' mislabeled RVA column). This is the assumption-plus-anchor step: valid only if `G` sits at the same RVA on 14.00.

5. SAFETY NET before any write (findings/kernel/sysctl_oid_krw_technique.md): read back the candidate target first. For the sysctl-OID path, read the `oid_kind` value via MIB and confirm it equals the expected `0x80048002` before flipping. For the gate patches, read the 3 original bytes and confirm they are `31 C0 C3` (`xor eax,eax; ret`) before overwriting with `B8 01 00 00 00 C3`. If the readback does not match the 14.22 expectation, the RVA carryover is WRONG for that symbol on 14.00 and the write must be aborted. This readback is the only thing standing between the carryover assumption and a kernel panic.

Why this is assumption-plus-anchor and not a measured diff:
- `kbase=0xffffffffdb000000` `[M]` and `retStatic=0x868650` validate that SOME .text offset carries 14.00<->14.22. They do not prove that `prison0`, `rootvnode`, the sysctl OIDs, or the UMA zones sit at their 14.22 RVAs on 14.00.
- The `.data` globals (prison0, rootvnode, allproc, pidhashtbl, zones) are the highest risk: data-section layout can shift between builds independently of text. findings/kernel/sysctl_oid_krw_technique.md explicitly flags ".data RVAs ... carry residual risk."
- There is no 14.00 ELF to diff, so each `.data` RVA can only be confirmed at runtime via the step-5 readback, one symbol at a time. Until then, every Table 2 value is `[I]` (assumption), full stop.

## 4. Open reconciliation items (do not paper over)

1. Source "RVA" columns use at least three different bases (load base `0x80210000`, `0x82210000`, and `0x80000000`). Table 1 recomputes from the load base; `rootvnode`, `allproc`, `pidhashtbl`, and `__stack_chk_guard` RVAs here deliberately DIFFER from the source docs. Confirm which base the downstream code (kernel.js / payload.js, POCs/) actually uses before wiring these in.
2. `allproc_lock` absolute (`0xffffffff837c9e80`, verified_offsets) vs sysctl doc RVA (`0x35c9e80`) differ by `0x10000`. Unreconciled.
3. `__stack_chk_guard` RVA: `0x394C310` (recomputed) vs `0x39AC310` (findings/kernel/DISCOVERIES.md). The absolute `0xffffffff83b5c310` is cross-doc consistent; the RVA is not. Reconcile before using it as the slide anchor.
4. The AF_ROUTE leak is grade S for exactly one 14.00 boot. Multi-boot reproducibility and an absolute slide remain reporter-only `[R]`. Do not promote to `[M]` without more boots byte-verified offline.
5. No 14.00 kernel R/W primitive is demonstrated (findings/kernel/DISCOVERIES.md: races and dmem dead on 14.00; H5 is a 14.22 static candidate only). This offset map is the target for a primitive that does not yet exist on 14.00, not a drop-in for a working one.