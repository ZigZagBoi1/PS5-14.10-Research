# PS5 kernel diff: 13.60 vs 14.22

Analysis date: 2026-11-30.

## Inputs

| Build | File | Identifier | Notes |
| --- | --- | --- | --- |
| 13.60 | `13.60/kernel-13.60-live.bin.gz` | `r229358/releases/13.60 Jul 17 2026 02:16:29` | Flat live RAM capture, text at `0xffffffff9e3f0000` (slid), data at `0xffffffff9f0b0000`. SHA-256 verified against the JSON. 688 data pages are zero filled. |
| 14.22 | `14.22/kernel.elf` | `r230580/releases/14.22 Oct 27 2026 02:17:44` | ELF, text at `0xffffffff80210000` (unslid). |

Address convention in this document: `14.22 address <- 13.60 address`, both with the leading `ffffffff` dropped. To get a 13.60 text offset subtract `0x9e3f0000`; for 14.22 subtract `0x80210000`.

Neither image has symbols. Function names come from strings the function references, so some entries are unnamed.

## Method

1. Wrapped the 13.60 dump in a minimal ELF (`scripts/mk_elf.py`) and ran Ghidra auto analysis on both images.
2. Exported function bodies, callees and referenced strings (`scripts/ghidra/ExportFuncs.java`).
3. Matched functions with `scripts/match.py`: unique normalised instruction hash first, then call graph and address order propagation.
4. Decompiled every structurally changed pair (`scripts/ghidra/DecompList.java`) and diffed the pseudo-C after masking names, addresses and strings (`scripts/cdiff.py`).
5. Reviewed every changed pair that gained a net new conditional (474 functions). Review was split between direct reading and review agents.

### Numbers

| Stage | Count |
| --- | --- |
| Functions recovered | 25,913 (13.60), 25,991 (14.22) |
| Matched pairs | 25,627 |
| Identical after normalisation | 20,398 |
| Structurally changed | 3,710 |
| Constant only changes | 1,519 |
| Real pseudo-C logic changes | 3,289 |
| Logic changes with a net new conditional (all reviewed) | 474 |
| Unmatched | 286 (13.60), 364 (14.22) |

The compiler changed between the two builds, which accounts for most of the 3,289 logic changes (see "Noise patterns").

### Verification levels

- **Verified**: I read the masked diff for the function myself and the change is as described.
- **Agent confirmed**: a review agent checked the change against the full decompilations in `out/c1360` and `out/c1422`. Not independently read by me.
- **Diff only**: reported by a review agent from the masked diff alone.

Anything marked as inference is an interpretation, not something visible in the code.

## Fixes: high confidence

### 1. dynlib DAG refcount overflow and underflow

- `ref_dag`: `80d4fab0 <- 9ef17740`
- `unref_dag`: `80d51500 <- 9ef190e0`
- Status: verified.

13.60 walked the DAG list and incremented or decremented the int refcount at `obj + 0x20` unconditionally. 14.22 panics when the count is `0x7fffffff` before increment ("%s: refcount reached the limit.") and when it is below 1 before decrement ("%s: refcount underflowed."). Both strings are new in 14.22.

Bug class: refcount overflow or underflow leading to a premature free.

### 2. `sys_dynlib_process_needed_and_relocate` can only run once

- `805556a0 <- 9e73caa0`
- Status: verified.

14.22 adds a flag at `+0x158` of the dynlib state. If it is already 1 the call logs "this operation is not supported." and returns 1 (EPERM); otherwise it sets the flag and proceeds. 13.60 had no such guard.

Inference: this is related to fix 1, since repeated calls would re-run the reference path. The diff does not state that link.

### 3. Borrowed file pointer replaced by a held reference

- `80cf6000 <- 9eebe2b0`, `80cf6520 <- 9eebe6d0`, `80cf63f0 <- 9eebe600`
- Related: `80cf6fc0 <- 9eebf120`, `80cf62a0 <- 9eebe500`
- Status: `80cf6000` and `80cf6fc0` verified; the two remove paths agent confirmed.

Three slots at `obj + 0x570` used to hold a raw pointer that was compared directly. In 14.22 they hold a pointer to a refcounted object. `80cf6000` takes a reference under the mutex (`LOCK(); plVar[5] += 1`) and drops it after use through `FUN_80939110`, which carries the string "fdrop: count %d". The remove paths save the slot pointer before clearing the slot and drop the reference after unlocking. `80cf6fc0` gained NULL checks on the same indirection.

Bug class: use after free of a `struct file`. Subsystem not identified (no strings).

### 4. Budget table update without a lock

- `807b27d0 <- 9e999740` ("[BUDGET] builtin_budget[%d] Set")
- Status: verified.

14.22 takes an sx exclusive lock before reading the global table entry, and holds it across the lookup, the free of the old entry, the refcount increment and the store of the new id. Matching unlocks were added on the error and success paths. 13.60 did all of this unlocked.

Bug class: race leading to double free or use after free of the budget object.

### 5. `_get_aio_debug_request_info` index not bounded

- `805bbe50 <- 9e7a3090`
- Status: verified.

14.22 adds `if (index < *(obj + 8))` before `*(*(obj + 0x30) + index * 8)`, with a new error path. 13.60 indexed the table unconditionally. The neighbouring fields shifted by 8, consistent with a count field added for this check.

Bug class: out of bounds array index from a caller supplied id.

### 6. APPSWAP sysctl offset and size not validated

- `808f6400 <- 9ead9fa0` ("[APPSWAP:sysctl] unknown cmd(%d)")
- Status: verified.

Two commands now check caller supplied offset and size against a global total (`DAT >> 0x15`), written so the subtraction cannot wrap (`total - off < len`). One of them was previously an unconditional call with the caller values. The function also now returns an error where it returned void.

Bug class: missing bounds validation.

### 7. Directory entry repacker: uninitialised buffer and unchecked records

- `80b0bbc0 <- 9ecebbe0`
- Status: verified.

The 0x10000 byte temporary buffer is now allocated with `M_ZERO` (malloc flag `2` became `0x102`). 14.22 computes the number of valid bytes returned and checks each record header and record length against it, with a new failure path that frees the buffer and returns EIO. 13.60 read record headers without those checks.

Bug class: uninitialised heap disclosure to the caller, plus out of bounds read of record headers.

### 8. `MSG_PEEK` of `SCM_RIGHTS` control messages

- `80712580 <- 9e8f9560` (socket receive path, looks like `soreceive_generic`; name inferred)
- Status: agent confirmed.

In the peek branch 13.60 copied every control mbuf, then for `SOL_SOCKET`/`SCM_RIGHTS` overwrote the copy with `0xff` in a loop bounded only by the control message's own length field, not by the mbuf length. 14.22 no longer copies such messages at all and the scrub loop is gone.

Bug class: out of bounds write if the length field and mbuf length disagree, and exposure of in-kernel file pointers on peek.

### 9. Credential used without lock or reference

- `809c7250 <- 9eba7890` ("NetSocketConnection", "APP_EXIT", "isMediaProcess")
- Status: agent confirmed.

13.60 passed `*(proc + 0x40)` straight to a check function. 14.22 locks the process mutex, calls a hold function on the credential, unlocks, uses it, then calls a release function.

Bug class: use after free race on another process's credential. That the two helpers are `crhold`/`crfree` is inferred from their use elsewhere.

### 10. `_aio_multi_delete` drop and re-lookup

- `805b86a0 <- 9e79f920`
- Status: agent confirmed (14.22 side only).

The AIO object gains a new 8 byte field at offset 0. 14.22 saves it before dropping its reference and re-looking the object up, and only proceeds with teardown if the re-looked-up object has the same value. 13.60 freed the queue entries and the object unconditionally after the re-lookup.

Bug class: use after free or double free through id reuse. That the field is a generation id is inferred.

### 11. dmem multi-mapping check leaks on failure

- `805d4340 <- 9e7bb450` ("[KERNEL] multiple VA mappings are detected. va:[%lx,%lx)")
- Status: agent confirmed.

13.60 skipped a release call on the failure path of the multi-mapping check; 14.22 makes it unconditional. The sibling mprotect path already released before the check in 13.60.

Bug class: leaked lock or reference on an error path. Whether it is a lock or a reference was not determined.

## Fixes: medium confidence

| # | Function | Change | Bug class | Status |
| --- | --- | --- | --- | --- |
| 12 | `809982b0 <- 9eb79110` (pslink manager) | Stops and drains an existing callout before re-initialising it | Timer reuse | Verified |
| 13 | `80b7d400 <- 9ed5d520` (unnamed) | New `if (0x8000 < len) return 0x803b0001` before the existing length comparison | Missing length check | Verified |
| 14 | `8059a760 <- 9e781b40` (unnamed) | New NULL check on an argument before use | NULL dereference | Verified |
| 15 | `80c49c60 <- 9ee26e80` `debug_rwmem`, `80c4a270 <- 9ee27390` `proc_rwmem_safe` | Pages with flag bit 4 at `+99` are released and refused (EFAULT, or copy skipped) | Page state validation | Diff only |
| 16 | `80c46f00 <- 9ee24230`, `80c49fa0 <- 9ee27150` | Write path checks page flag `0x400` under the page lock and returns EFAULT; new pre-fault call | Page state validation | Diff only |
| 17 | `80ac08a0 <- 9eca0a70` (bfs metadata sync) | After dropping the lock and freeing an entry, restarts from the list head instead of using a saved `next` | Use after free in list walk | Diff only |
| 18 | `8087f160`, `8087f600`, `8087fd10` `<- 9ea62ff0`, `9ea63410`, `9ea639f0` (devstat) | Id field copied out by the sysctl is now a counter instead of a kernel pointer; intrusive list link removed | Kernel pointer disclosure (inferred) | Diff only |
| 19 | `80b9de90 <- 9ed7e480` (unnamed) | New NULL check on a per-connection pointer before locking it, with cleanup and return `0x36` | NULL dereference, likely teardown race | Diff only |
| 20 | `80c1a790 <- 9edf7a00` (debug register set) | New gate at entry on two mode predicates; otherwise clears the in-use flag and returns | Capability gate | Diff only |
| 21 | `80c1dde0 <- 9edfb010`, `80c1dfe0 <- 9edfb1e0` | Same two mode predicates added at entry | Capability gate | Verified |
| 22 | `80cf4570 <- 9eebc820` (id filter) | Id `0xe2` must now pass an extra check instead of returning true | Capability gate | Agent confirmed |
| 23 | `80596b50 <- 9e77dfe0` ("RX->XO / XO->RX loading") | Gate constant changed from `0xa1` to `0xe2` | Capability gate (related to 22) | Diff only |
| 24 | `80aa65d0 <- 9ec867a0` `bnet_epollinfo` | Flag `0x10000` no longer skips the reserved flag and privilege check | Input validation | Diff only |
| 25 | `8099f9c0 <- 9eb801b0` (HID descriptor table) | Per-slot count clamped to 2 before a copy loop into a global table | Out of bounds write (loop bound inferred) | Agent confirmed (the store) |
| 26 | `80df7710 <- 9efbb850` (unnamed) | After copying 0xa8 bytes of caller data, per-entry bytes are clamped to 2 | Input validation | Diff only |
| 27 | `805f8460 <- 9e7df4c0` ("The application directly issues a syscall instruction") | Three unguarded pointer dereferences are now NULL checked; alternate base added | NULL dereference in syscall gate | Diff only |
| 28 | `804d0eb0 <- 9e6b8ee0` ("MLOCK limit exceeded") | Panic on wire failure replaced by rollback of entry flag and wired count | Kernel panic | Agent confirmed |
| 29 | `808b6690 <- 9ea9a2a0` (ioctl `0xc0284501`) | Store through an argument moved so early exits no longer write through it | NULL write (label targets inferred) | Diff only |
| 30 | `80a54aa0 <- 9ec352b0` (pslink) | New NULL check before a dereference | NULL dereference | Diff only |
| 31 | `80e43430`, `80e42fb0`, `80e431e0` `<- 9f006f80`, `9f006f10`, `9f006f30` (`hv_iommu_dfspm_start`, `hv_unmap_pt_tmr`, `hv_restore_pt_tmr`) | Bare `vmmcall` wrapped in a lock or busy flag, shared state cleared afterwards | Unserialised hypercall | Diff only |

## Fixes: low confidence

| Function | Change | Status |
| --- | --- | --- |
| `805b8fa0 <- 9e7a0210` `_aio_multi_wait` | Mode argument check tightened; mode 0 accepted only with count 1 | Diff only |
| `807028f0 <- 9e8e9a70` (IOMMU fault dump) | Both output structures zeroed on entry | Diff only |
| `80e92d30 <- 9f055570` (bfs atom allocation) | Atom entry invalidated after its block is freed | Diff only |
| `804cd720`, `804cd820`, `804cd8a0`, `804cd950`, `804cd9e0` (VM budget accounting) | Set ids 5 to 7 remapped to rows 1 to 3 before indexing a table. Either an index fix or a new alias | Verified (change), meaning unknown |
| `809023d0 <- 9eae5f50` | New zero length check before building command words | Diff only |
| `80804b40 <- 9e9ec3a0` (audio mode) | Busy bit cleared and waiters woken on the no-change path | Diff only |
| `80edb650 <- 9f09dfd0` (NSID1) | `0x3fffffff` sentinel entries no longer passed to the free routine | Diff only |
| `80d28ae0`, `80d258f0` (block allocator) | Saturating subtract on a counter at `+0x1b0` | Diff only |
| `8075d990 <- 9e944990` | New consistency check before indexing a 0x78 stride array | Diff only |
| `80c41560 <- 9ee1e850` | Table scan changed from sentinel terminated to count bounded (`0x88`) | Diff only |
| `80b7e5b0 <- 9ed5e6e0` | New `0x8000` upper bound on a copied field | Diff only |
| `809f8f90 <- 9ebd8bd0` | Return value of a call is now checked | Diff only |
| `80c63220 <- 9ee40340` (pslink) | Copy source moved by one byte for 0x3e bytes; off by one fix or layout change | Diff only |
| `80db63e0 <- 9ef7b9e0` `vm_page_reclaim_run` | Wakeup address index corrected, one wakeup added | Diff only |
| `80775d60 <- 9e95cbc0` (pfs mount) | Field reset and cleanup added on an error path | Diff only |
| `80a53ae0`, `80a530f0` (pslink headset) | Device pointer chosen from three slots with NULL checks; mostly feature work | Diff only |
| `80c084a0 <- 9ede8290` `begin_app_mount` | Flag cleared under lock on the error path | Diff only |
| `8093a930 <- 9eb1cbd0` | New assert "budget type expected to be zero" | Verified |
| `80db4a40 <- 9ef7a1a0` `vm_page_alloc` | New assert that an execute-only text page never reaches the allocator | Diff only |
| `8083a490 <- 9ea21250` (SELF block pager) | Pages zeroed before load, read-ahead pages validated, new segment index bound. Part of a redesign | Diff only |

## Feature work that looked like fixes

- **dynlib RELR relocations**: new in 14.22 with their own validation ("Bad relr", "illegal value in DT_RELRENT entry", new DT tags 0x22 to 0x25). Functions `80d53a60`, `80d5acc0`, `80d5afe0`, `80d4ca50`, `80d4fb60`, `80d50280`, `80d50ac0`.
- **Execute-only text and NPT protection**: large rework across the VM, SELF pager and app memory code ("Access XO text area in user process", `application_nptprot_*`, `vm_fault_wire_xo`).
- **New in 14.22 with no 13.60 counterpart**: `allocate_napr_cache`, `apr_name_trace_dump_all_fd` ("devpfs ioctl path is too long"), `ufs_pre_rsv`, `sigtramp_alias`, pslink pairing-data service.
- **Multi-mapping policy**: mprotect rework `804d4170` with a warn-only mode.

## Checked and rejected

| Candidate | Why it is not a fix |
| --- | --- |
| exFAT buffer offset checks in `8096fba0`, `8097f180`, `8098ce70`, `80977ee0`, `809797c0`, `8096d770`, `8096d580`, `809807a0`, `80989010`, `80988810`, `80980060`, `80984b30`, `80975050`, `80989ce0` | `_read_cluster_chunk` (`8097daf0`) was inlined into its callers; 13.60 already had the check in the helper |
| `sblServiceRequest` "rlen %u > %u" (`809c0610`) | Old callee inlined; the string exists in 13.60 |
| "mDBG: Too many event descriptors" (`80ecdbf0`) | Old callee inlined; the string exists in 13.60 |
| In-kernel ioctl wrapper `805926f0` | Equivalent logic after rearrangement |
| nullfs `80e5fdb0`, transactionfs `8079bcd0` | Tail duplication of existing cleanup |
| ipfw control `808899a0` | Tail duplication (checked against 13.60) |
| IPv6 multicast options `80b0faa0` | 13.60 already releases on that path |
| `_apr_ctrl` `8084efd0` | Same free duplicated |
| `ffs_balloc_ufs2` `80a65e40` | `brelse` was already at the old goto target; new checks are a reservation feature |
| Text record parser `80d1a270` | Range check equivalent (checked against 13.60) |
| gc ioctl `80926970` | Tail duplication; new branch is a workaround flag |
| `sys_workspace_ctrl` `8085cc40` | New privileged command only; copy sizes unchanged |
| `_aio_multi_poll` `805b9db0` | Register and stack reshuffle |
| `gctl_get_param`, `gctl_get_asciiparam` | Condition merge only |

## Present in 14.22, not fixed (unverified)

Two review agents flagged spots in Bluetooth pslink handlers that look weak rather than fixed. Neither was verified by me and exploitability was not assessed.

- `80a530f0 <- 9ec33f10` (`pslinkService_v2Headset_reqHdlr`): in one case an upper bound check appears to come after a write into a global table. Present in both builds.
- `80de0fe0` (`pslinkService_v2Pd_cbHdlr`, new in 14.22): one case appends report fragments without a bound on the accumulated offset, while a sibling path does check. Destination size and caller validation were not confirmed.

## Could not classify

| Function | Observation |
| --- | --- |
| `80e7b6f0 <- 9f03e330` (bfs block allocation) | Loop rewritten with a pre-pass and new rollback calls; possible accounting or leak fix |
| `80903b00 <- 9eae76d0` | New clamps in 64-bit shift arithmetic |
| `80bba190 <- 9ed9a8d0` | copyin loop filling an on-stack array; count and bound checks reordered. Worth a full read for an off by one |
| `8081f7a0 <- 9ea06930` | New refcounted object with decrement and free |
| `804c5e90 <- 9e6adff0` `resume_process` | Failure paths now unlock explicitly; possible lock leak fix |
| `805f40e0 <- 9e7db730` | New `memset(local, 0, 0x200)` in a rewritten request loop |
| `809849a0 <- 9eb65f50` | Unmatched old helper inlined, with locking |
| `80e89130`, `80694f50` | Same clamp rewrite; possible underflow fix |
| `80b40760` `pfs_cmp_breada` | Clamp moved |
| `80d56c80` | New call in the relocation path |
| `80701d00` | Mutex replaced by a different lock pair |
| `809770f0` | Pointer range check added in a diagnostic |
| `80d27510`, `80d1fe80`, `8064e1c0`, `8077d450` | Small changes that are probably codegen |
| `80b950a0` (GPU command buffer parser) | Operand validation expressed over differently split fields; equivalence not proven |
| `80c15350` (VM page free to DFQ) | Substantial rewrite; fix or feature unclear |
| `80dd0690` | Large validator; too big to rule out a subtle bound change |
| `80ecdbf0` (GPU debug ioctl) | Inlined old callee has no 13.60 decompilation to compare |
| `80ddb460` | Probably a bad match |

## Coverage and limits

- **Reviewed**: all 474 changed functions with a net new conditional.
- **Not reviewed**: about 2,800 changed functions with no net new conditional (lock, copy size or reordering changes) and the 1,519 constant only changes. Fixes of those shapes will have been missed.
- **Function recovery**: Ghidra covered about 76% of the text section in each build. Code reached only through pointers it did not resolve is absent from both sides.
- **Unmatched functions**: 286 in 13.60 and 364 in 14.22, including most of the `dpfs2m` module. Changes inside them were not compared.
- **Missing data**: 688 zero filled pages in the 13.60 data region.
- **Decompiler noise**: masked diffs hide variable identity, so some "diff only" entries may be misread.
- **Scope**: this is static comparison only. Nothing was executed and no finding was tested for reachability or exploitability.

## Noise patterns

These account for most changed functions and were ignored:

- `switch` on power of two values lowered as `POPCOUNT(x) == 1` plus a shift loop.
- Compound conditions split into nested ifs or reordered; tail duplication of shared cleanup.
- Struct offset shifts, line number constants in log and assert calls, raw addresses.
- Stack canary epilogue added or removed.
- Helpers inlined or outlined with the same logic.
- Register allocation differences.

## Files

| Path | Contents |
| --- | --- |
| `bin/` | `k1360.bin`, `k1360.elf` (wrapped dump), `k1422.elf` |
| `ghidra_proj/` | Ghidra projects `p1360` and `p1422` |
| `out/funcs1360.tsv`, `out/funcs1422.tsv` | Per-function ranges, callees, strings |
| `out/match.json` | Matched pairs, changed functions, unmatched lists |
| `out/c1360/`, `out/c1422/` | Full decompilations named by entry address |
| `out/diffs/<14.22 address>.diff` | Masked pseudo-C diff per changed pair |
| `out/cdiff.json` | Index of diffs with change counts |
| `scripts/` | Pipeline scripts |

To look at a finding: open `out/diffs/ffffffff<14.22 address>.diff`, then the two files named in its first line under `out/c1360` and `out/c1422`.

## Reproduce

Run from `work/scripts`, with `W` set to the `work` directory and `K` to its parent:

```sh
python3 -I mk_elf.py $K/13.60/kernel-13.60-live.bin.gz $W/bin/k1360.bin $W/bin/k1360.elf
cp $K/14.22/kernel.elf $W/bin/k1422.elf
/opt/ghidra/support/analyzeHeadless $W/ghidra_proj p1360 -import $W/bin/k1360.elf -processor x86:LE:64:default -cspec gcc -scriptPath $W/scripts/ghidra -postScript ExportFuncs.java $W/out/funcs1360.tsv
/opt/ghidra/support/analyzeHeadless $W/ghidra_proj p1422 -import $W/bin/k1422.elf -scriptPath $W/scripts/ghidra -postScript ExportFuncs.java $W/out/funcs1422.tsv
python3 -I match.py $W/out/funcs1360.tsv $W/out/funcs1422.tsv $W/out/match.json $W/bin
python3 -I mklists.py $W/out
/opt/ghidra/support/analyzeHeadless $W/ghidra_proj p1360 -process k1360.elf -noanalysis -readOnly -scriptPath $W/scripts/ghidra -postScript DecompList.java $W/out/dec_a.txt $W/out/c1360
/opt/ghidra/support/analyzeHeadless $W/ghidra_proj p1422 -process k1422.elf -noanalysis -readOnly -scriptPath $W/scripts/ghidra -postScript DecompList.java $W/out/dec_b.txt $W/out/c1422
python3 -I cdiff.py $W/out
```

The two import steps and the two decompile steps can each run in parallel. The whole pipeline takes about 15 minutes on 16 cores and reproduced identical counts and addresses on a second run.
