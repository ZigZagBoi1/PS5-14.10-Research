# H5 ConnectRequest free/reuse audit (14.22)

Date: 2026-12-04. Static decompilation only. Image: `M:\PS5\V14.22\PS5_kernel_1422.elf`. All function names below refer to files in `M:\PS5\V14.22\kernel_analysis\decomp_ipmi\`. Ghidra output may misidentify parameters or branch conditions; verify critical edges in disassembly before a live test.

Assembly checks of the saved pointer, finish flag test, and disconnect unlock/free interval are in `kernel-exploits/assembly_followup_1422_2026-12-04.md`.

## Confirmed control-flow facts in this image

1. `conn_alloc_request_f0b0.c` allocates a request from `DAT_ffffffff8277e228` and a separate channel object from `...e230`; the request stores the client's own connection-state pointer at `+0x68` and channel pointer at `+0x70`. The `+0x68` target is not an independently reclaimable allocation (see `verified_offsets_14.22.md`).
2. `ipmicmd_8059de50.c` keeps a request pointer (`plVar15` / `local_110`) in its stack frame. It links a new request, passes that pointer to `conn_wait_f760`, and later passes it to `conn_finish_fa70` without an observed pointer refresh on that path.
3. `conn_wait_f760.c` releases the connection lock, releases the client ID reference, and sleeps with flags `0x3000`. On wake it reacquires the client, global, and connection locks and checks connection state. The decompilation does not show a request generation comparison before the caller invokes `conn_finish`.
4. `ipmicmd_804a24e0.c` is identified in `verified_offsets_14.22.md` as the disconnect path. It unlinks a matching request under locks, releases the locks, then frees its channel object and request later. `conn_remove_request_74b640.c` and `ipmicmd_805a13a0.c` contain other list-removal/free paths. The unlocked interval before the disconnect free is a separate race window.
5. `conn_finish_fa70.c` requires the request's linked bit. It checks list neighbors before unlinking. If the saved request was removed and its slot is still free, this path may terminate in a kernel assertion; that is not a useful R/W primitive.
6. `conn_link_request_f670.c` detects an existing request with matching owner identifiers; the caller in `ipmicmd_8059de50.c` treats a positive result as a fatal condition. A fresh connection must therefore follow the old request's removal, not merely overlap it while both are linked.

## Outcomes of the proposed race

| State when first waiter resumes | Static implication | R/W status |
|---|---|---|
| Old request remains linked | Normal finish or normal error handling; no observed corruption. | None. |
| Old request unlinked/freed, slot not reused | Saved pointer is stale; linked-bit/list checks can assert. | Crash risk, not R/W. |
| Old slot reused for a new request from the same zone | Saved pointer can refer to the new request. Whether finish accepts and later frees it depends on flags, owner state, list links, and caller cleanup. | Candidate type confusion; **not proven double free or R/W**. |
| Slot reused by an unrelated allocation | Dedicated zone allocation makes cross-type reuse unsubstantiated by the current dump. | Do not assume attacker-controlled bytes. |

## Claims corrected from earlier plans

- `ipmi_h5_exploitation_plan.md` describes the same slot being returned twice after a double free. The static path does not establish the second free. A successful new allocation between the first free and waiter wake is also not guaranteed by UMA behavior.
- The earlier plan treats `request+0x68` as a separate connection allocation that can be reclaimed by a socket buffer. It is the client's connection-state pointer; that cross-zone bridge is unsupported.
- A linked-list unlink is not automatically an arbitrary write: the decompilation checks both neighbor links and can panic on inconsistent pointers.
- The request has a dedicated UMA zone; an IPv6 RTHDR allocation is not shown to reclaim that request slot directly. The separate large connection-object zone is likewise not shown to recycle into generic socket allocations.
- `kernel.js` remains outside the active load chain and relies on `native_call`, which the project reports broken after the POC pivot. Its H5 routine is a research sketch, not a console-ready race implementation.

## Remaining offline checks, ordered

1. Confirm the existing `cmd 0x520 -> ipmicmd_804a24e0` mapping at the dispatcher/assembly level; distinguish disconnect from client destroy and event cleanup.
2. Verify the saved-pointer, linked-bit, and second-free branches against assembly around `0xffffffff8059e434`, `0xffffffff8059fa70`, and the selected disconnect handler. Resolve Ghidra's ambiguous local variables.
3. Trace all writes to request flags at `+0x14` and the connection state at `+0x20` through the wake window. This determines whether a reused request can pass `conn_finish`.
4. Determine the actual UMA zone item size and whether the same address can be reissued before the first waiter runs, using allocator implementation and any available image metadata.
5. Only if these checks survive: define a small console observation with a harmless success signal. Do not attempt pointer redirection or Debug Settings writes as the first test.

## Current verdict

The 14.22 dump supports a **conditional stale-pointer race candidate**. It does not yet support a claim of stable double free, arbitrary kernel read, arbitrary kernel write, or applicability to 14.00/14.10. The highest-value next offline step is dispatcher mapping plus assembly verification of the finish/cleanup branch.
