# POC 05: Per-boot kernel image base and slide via the fault-code oracle (14.10)

## Summary

On PS5 firmware 14.10, a userland script recovers the kernel image's base, size, and
per-boot KASLR slide by reading the x86 page-fault error code out of the faulting-thread
context handed to a SIGSEGV handler. This is a *presence* measurement (mapped vs. not
mapped), not a kernel read: the kernel image bytes remain unreadable.

## What it proves

- The kernel image base and size can be measured each boot from userland with no syscall
  that returns information. [M]
- The slide is genuinely per boot: two boots placed the 98 MB image at different
  2 MB-aligned bases, and the pre-reboot window read as empty afterward. [M]
- The kernel half visible in this process's page table is the image plus one 2 MB stub
  page; the direct map is not present (no KPTI-style separation for the image range). [M]
- 17 other KASLR-defeat techniques were tested on 14.10 and all failed; this oracle is
  the one surviving base-recovery path. [M]/[R]

## What it does NOT prove

- **It is NOT an arbitrary kernel read.** A child thread executing a read chain
  (`pop rax; target; mov rax,[rax]; pop rdi; out; mov [rdi],rax`) against the stub page
  and three image addresses left the `0xDEADBEEF` sentinel intact for every kernel
  address — the supervisor bit is enforced and only presence is reported. [M]
- It does not read kernel data structures. The data map is absent from this process's
  page table, so the oracle cannot locate objects or the sysent table. [M]
- It yields no kernel read, no kernel write, no controlled kernel corruption, and no
  jailbreak. What the exploit chain still lacks is a kernel read at a known address — not
  the base. [M] (see `findings/PROGRESS_AUDIT.md`, `findings/STRATEGY.md`)

## Method and tools

- The Lua loader installs a `SIGSEGV` handler that pivots the stack to `0xFB000000` and
  runs a ROP chain rebuilt from `signal.setup_pivot_handler`. The kernel passes the
  faulting-thread context in `RDX`. [M]
- Dumping `0x100` bytes from `ctx+0xC0` exposes the page-fault error word at `ctx+0x130`.
  The byte above trap 14 (`0x0E`) carries bit 0 = `P`: nibble `(value >> 8) & 0xF` is
  `5` = present/supervisor-only, `4` = not present. Compare the nibble, not the whole
  qword (absolute values drift between main-thread and child faults). [M]
- Scanner form: a `thr_create` child faults at the candidate kernel address, the rebuilt
  chain writes its marker, `thr_exit(431)` ends the child, and the parent keeps the same
  pid — so one connection classifies a whole address range. [M]

## Steps to reproduce

1. Spawn the Lua loader (save-file entry, TCP 9026) on a 14.10 console.
2. Confirm the signal globals are visible and the handler chain rebuilds (probes
   `992a`/`993b`).
3. Run the range sweep (`1001a`): base `0xFFFFFFFF80000000`, step `0x200000`, count 512,
   each step faulted by a short-lived child thread.
4. Read `(ctx+0x130 >> 8) & 0xF` per step; mapped steps (`5`) mark the image, unmapped
   (`4`) the gaps.
5. Resolve the edges at 4 KB (`1002a`) to get exact base/last page and image size.
6. Reboot and repeat to observe a different base (per-boot slide).

## Evidence

- `findings/FAULT_CODE_ORACLE_14_10.md` — full technique, error-code table, per-boot
  slide table, and the explicit "Is not: a read primitive" result. [M]
- `details/phase17_new_vectors/1001a_kernel_map_sweep_20261103_164811.txt` (and sibling
  `1001a` captures) — 512-step sweep, `spawned=512 failed=0 alive pid=171`. [M]
- `details/phase17_new_vectors/1002a_kernel_base_edges_20261103_165031.txt` — edge
  resolution: first present page `0xFFFFFFFF91800000`, last `0xFFFFFFFF979FF000`, 98 MB
  (`0x6200000`), 2 MB aligned. [M]
- `details/phase17_new_vectors/1004a_kernel_half_sweep_20261103_165726.txt` — kernel-half
  sweep showing the direct map absent. [M]
- `details/phase17_new_vectors/1006a_kernel_read_probe_20261103_170042.txt` — the read
  attempt that leaves the `0xDEADBEEF` sentinel intact for every kernel address
  (proves presence-only, NOT a read). [M]
- `findings/ATTACK_SURFACE.md` — "17 KASLR techniques tested, all dead; the fault-code
  oracle measures the kernel image base and slide per boot (presence, not a read)." [M]/[R]
- `findings/STRATEGY.md` — "A kernel read is missing — the base is known; reading memory
  at a known kernel address is what the chain still needs." [M]
- `findings/PROGRESS_AUDIT.md` — scores kernel read/write at 0/4 verified and states the
  base is measured (presence, not a read); "what is missing is a kernel read, not the
  base." [M]

## Scope and limits

- Firmware 14.10 only; identity is as reported by the captured session. Boot A and Boot B
  bases differ by `+0x46800000`; treat the base as session-specific, not a constant. [M]
- Measured across two boots, not a large statistical denominator. [M]
- Presence-only: it classifies an address as mapped/not-mapped and recovers image
  base/size/slide. It does not read or write kernel memory and does not advance the chain
  past the missing kernel-read primitive. [M]
- The scanner survives (same pid across faults) only in the child-thread form; a main-
  thread fault still terminates the loader process. [M]
