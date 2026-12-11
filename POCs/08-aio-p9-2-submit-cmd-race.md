# POC 08: AIO P9-2 - aio_submit_cmd (669) error-path teardown race (static hypothesis, unverified)

**Status: [ANALYSIS] - static analysis only, never run on a console.**

## Summary

P9-2 is a candidate bug in the PlayStation 5 asynchronous-I/O syscall `aio_submit_cmd`
(syscall 669), found by static analysis of a decompiled 14.22 kernel dump. The handler
allocates and publishes an AIO group, releases its lock, then copies the group identifier
out to userspace. If that `copyout` faults, the error path re-looks the identifier up in
the per-process ID table, does not check the lookup for NULL, and tears down whatever
object the lookup returns without comparing it to the group this call created. [I]

The interesting-but-unproven reading is that a *different* live group could occupy the
freed identifier slot before cleanup runs, turning the teardown into a use-after-free of
another group's allocations. The conservative reading of the same decompiled window is
that this is ordinary same-object cleanup that at most leaves a dangling identifier, not a
use-after-free. On hardware, only the fact that the error path can be *reached* has been
reported; no corruption, no dangling worker reference, and no exploitable primitive has
been observed. This document records the hypothesis and, deliberately, its downgrade. [I]

The conclusion the repository reaches is: static-only, unverified as an exploitable
primitive. Treat P9-2 as a lead to be disproved, not as a working or likely bug.

## What it (the analysis) establishes

- On the 14.22 decompiled image, the result-identifier `copyout` in `aio_submit_cmd`
  happens *after* `id_set` publishes the group and `id_unlock` releases it, so there is a
  window where the group is visible in the ID table but its creator holds no lock. [I]
- On the copyout-failure branch, the error path re-looks the identifier up, and the return
  of that lookup is used without a NULL test, whereas the sibling handler `aio_multi_delete`
  does test the same lookup for NULL and also compares a serial/identity field before
  freeing. The absence of that check on this path is what the static review flags. [I]
- The torn-down object's per-request mutexes are destroyed and its request array, state
  array, pointer array, command array and the group header are freed, with none of the
  state-word checks that `aio_multi_delete` applies. [I]
- The second route into the same error tail (a failure of the queueing call after partial
  work) is assessed as dead code on this image, because the queueing routine's only failure
  is rejected earlier by the handler. So only the copyout-failure branch is reachable in
  the static model. [I]
- Reported, not measured here: on a 14.00 console the AIO path is reachable from the WebKit
  sandbox - `aio_init` (670) and `aio_submit_cmd` (669) are reported to return 0 - and the
  P9-2 error path itself is reported reachable, but with the copyout occurring before the
  queue step so the sequential path produced no dangling worker reference and no
  use-after-free. These are summary notes in `findings/state/STATUS.md` with no committed
  raw capture in this repository, so they are graded reported, not measured. [R]

## What this does NOT prove

- **Not demonstrated on hardware as a bug.** The exploitable "wrong-object teardown"
  reading was never run on a console. It is a reading of decompiled code. [I]
- **No kernel read, no kernel write, no controlled kernel corruption, no jailbreak.** None
  of these was produced by P9-2. The analysis stops at a bug class. [I]
- **No confirmed use-after-free.** The conservative decompilation reads the same tail as
  same-object cleanup - a dangling identifier at worst, not a use-after-free. The
  wrong-object reading is contingent on a different live group occupying the freed
  identifier slot before cleanup, which is explicitly an open question and has not been
  shown. [I]
- **Reachability from the WebKit/loader sandbox is not a free pass.** Even though AIO
  syscalls are reported reachable on 14.00, the specific exploitable sequence is untested; a
  per-dispatch syscall filter, credential routing, or allocator behaviour could block it.
  On the single reported on-console attempt, the sequential error path produced no dangling
  reference at all. [R]/[I]
- **Win rate and reliability are unknown.** The race window between publish and copyout is
  described as tiny, and the identifier slot carries a 3-bit generation that would have to
  wrap (reported as eight cycles) for cross-object confusion. No timing, win-rate, or
  reliability figure exists. [I]
- **Panic is a real outcome.** If the re-lookup returns NULL (or the slot is not reused),
  the most likely result is a NULL dereference, which means a kernel panic / console crash,
  not a primitive. [I]
- Nothing here implies P9-2 is close to working. The repository ranks it below the IPMI H5
  candidate and labels it a low-reliability fallback. [I]

## The bug / mechanism

Entry point: `sys669_aio_submit_cmd`. The untrusted inputs are the result-identifier output
pointer supplied by the caller, plus timing from a second thread of the same process. [I]

Sequence as read from the decompilation: [I]

1. The handler allocates the identifier, builds the group, fills every request slot.
2. `id_set` publishes the group in the per-process ID table; `id_unlock` releases it.
3. The handler copies the identifier(s) to the caller's output pointer.
4. On copyout success it calls the queueing routine; on copyout failure it branches to the
   error tail (the static review labels these the queue-failure and copyout-failure codes).
5. The error tail re-looks the identifier up with a write lock, then calls delete and
   unlock, then dereferences the lookup result.

The three missing checks the static review names:

- The re-lookup result is not tested for NULL before use, unlike `aio_multi_delete`.
- On a NULL return, delete and unlock are still invoked with the stale lock handle left
  over from the original allocation.
- The returned object is not compared with the group this call built, so if the identifier
  now names a different group, that other group is torn down with none of the state checks
  the normal delete path applies.

Object shape, from the allocation code as summarized in the cited analysis: the group
header is a small fixed-size allocation plus per-request state blocks, a request pointer
array and a command array, spread across several allocations. These sizes are read from the
decompiled handler and are not re-derived or extended here. [I]

Why the conservative reading matters: the identifier copyout succeeds *before* queue setup
finishes, so a later error can leave a dangling identifier that no longer names a live
object - a dangling ID, which is not the same as a use-after-free of a live object. The
wrong-object teardown only becomes a use-after-free if another live group has taken the
freed identifier slot, and the 3-bit generation on the slot makes immediate reuse hard
(reported as needing a full generation wrap). The clarification dated 2026-12-10 at the top
of the cited analysis states this downgrade directly. [I]

## Exploitation plan (as analyzed)

This plan is reproduced only as the upper-bound hypothesis already written in the cited
documents. It holds *only if* slot reuse by another live group is first demonstrated, which
it is not. No runnable code, offsets, or timings beyond what the committed docs publish are
added. [I]

As analyzed, the hypothetical trigger uses at least two threads of the same process:

1. Thread A enters `aio_submit_cmd` with a result-identifier output pointer that is mapped
   now but can be unmapped at the right moment, allocates the group, publishes and unlocks.
2. A second thread unmaps the page backing A's output pointer so A's copyout faults.
3. Thread A takes the copyout-failure branch.
4. For the wrong-object reading, another thread must cause the freed identifier slot to be
   occupied by a different live group before A's error tail re-looks the identifier up; the
   3-bit generation must wrap for the slot to be reused.
5. A's error tail then re-looks the identifier up and tears down whatever it finds.

Two outcomes follow, both as analyzed, neither observed:

- If the re-lookup returns NULL (slot empty), the error tail dereferences NULL - a panic,
  not a primitive. [I]
- If a different live group occupies the slot (generation wrapped), that group's
  allocations are freed while still live - the hypothesized use-after-free. This outcome is
  the upper bound and is unproven. [I]

Any read/write bridge after such a use-after-free (for example an IPv6 or pipe overlap) is
explicitly a separate, later proof obligation in the cited track document and follows only
from an already-confirmed leak and a controlled corruption, neither of which exists. [I]

## Method & tools

- Static reverse engineering of a decompiled PS5 14.22 kernel image. The findings are
  expressed as decompiler output plus, for the specific error tail and the missing NULL
  check, a disassembly cross-check, both quoted inside the cited analysis and syscall-pass
  documents. The tooling is static disassembly/decompilation (Ghidra/IDA-class) over the
  firmware kernel dump; nothing was executed. [I]
- The kernel bugs in this family were found by static analysis of a decompiled firmware
  kernel dump. They were never run on a console. Consequently the bug mechanics, struct
  layouts, exploitation plan, object sizes, and the named function addresses and error
  codes are all inferred from source, graded [I]. [I]
- The only on-device facts touching P9-2 are the reported reachability notes recorded in
  the status file, graded reported because no raw capture backing them is committed in this
  repository. [R]

## Evidence

Each file below was opened and verified in this repository.

- `findings/kernel/aio_deep_analysis.md` - section 1 is the P9-2 analysis, including the
  2026-12-10 clarification that the wrong-object reading is a hypothesis contingent on
  slot-reuse, that the conservative decompilation reads it as same-object cleanup (a
  dangling identifier, not a use-after-free), and that on hardware only error-path
  reachability is confirmed. The section also records the MEDIUM exploitability rating as an
  upper bound that holds only if slot reuse is demonstrated. [I]
- `findings/kernel/agent_syscalls_pass9.md` - the P9-2 entry in the ninth syscall pass:
  the publish-before-copyout sequence, the decompiled error tail, the disassembly snippet
  showing the re-lookup result used without a NULL test, and the explicit note that the
  concurrent-removal step and the queue-failure route are inferred and were not followed to
  a conclusion. [I]
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - lists P9-2 as an independent fallback
  candidate whose gate is proving the error path can reselect a *different live* object,
  states that NULL reselection may only panic and that generation reuse is unproven, and
  notes this is a static audit of the 14.22 image, not a demonstrated primitive on any
  console. [I]
- `findings/state/STATUS.md` - records that on a 14.00 console `aio_init` (670) and
  `aio_submit_cmd` (669) are reported to return 0 from the sandbox, that `aio_multi_cancel`
  (666) and `aio_multi_delete` (662) are reported to return -1 for groups created by submit,
  and the P9-2 note that the error path is reported reachable but the copyout happens before
  the queue step so the sequential path produced no dangling worker reference and no
  use-after-free. These are summary notes with no committed raw capture, graded reported. [R]

## Scope and limits

- 14.22 kernel image for the static analysis; the reported on-console reachability notes are
  for 14.00. Applying 14.22 function addresses, offsets, or object sizes to a 14.00 or 14.10
  console is unverified. [I]
- The exploitability rating is an upper bound only. It holds solely if slot reuse by another
  live group is first demonstrated. Until then P9-2 is labelled unverified, not "real" and
  not "likely". [I]
- The conservative decompilation reading (same-object cleanup, dangling identifier) and the
  hypothesis reading (wrong-object teardown, use-after-free) are both on the table; the
  repository has not resolved which is correct, and the single reported on-console attempt
  favoured the harmless sequential path. [I]/[R]
- No kernel read, no kernel write, no controlled corruption, and no jailbreak follow from
  this document. The most probable concrete outcome of the untested path is a NULL
  dereference and console crash. [I]
- This document adds no new offsets, shellcode, or runnable exploit; it summarizes only what
  the cited committed documents already publish. [I]
