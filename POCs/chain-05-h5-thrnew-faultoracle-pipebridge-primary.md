# FULL CHAIN 05: H5-thrnew-faultoracle-pipebridge (candidate, ends at jailbreak - kernel half is analysis)

**Status: [CANDIDATE] - this is one proposed composition of existing primitives, not a working exploit. Stages 1 through 6 are demonstrated userland/browser work (mostly on 14.10; the 14.00 end-to-end code-exec run is externally reported, not locally measured). EVERY kernel stage in this chain - the IPMI H5 corruption, the thr_new concurrency, the retail-14.00 KASLR, the pipe-buffer kernel R/W, and the jailbreak patch - is static analysis of a decompiled 14.22 firmware dump and has NEVER been run on a console. No kernel read, no kernel write, no controlled corruption, and no privilege raise has been shown on any firmware.**

Grades, as used across this repo (`POCs/METHODOLOGY.md`):

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not committed here.
- **[I] inferred** - reasoned from source/decompilation/static analysis, not directly observed.

This document composes existing committed primitives into one named candidate chain. It introduces no new offsets, no shellcode, and no runnable exploit code. Where it describes kernel mechanics it summarizes what the cited committed docs already publish.

---

```
+-------------------------------------------------------------------+
|  ODDS THIS CHAIN REACHES A WORKING JAILBREAK:  ~3%                 |
|                                                                   |
|  Reasoning: userland code-exec is real, but the entire kernel     |
|  half is unrun static analysis, and its load-bearing step (the    |
|  H5 double-free) is NOT established - the audited dominant         |
|  outcome of the stale pointer is a kernel-assertion PANIC, not a   |
|  usable overlap. Several independent conditional steps stack on    |
|  top of it, each able to zero the result on its own.              |
|                                                                   |
|  SINGLE BIGGEST BLOCKER: the IPMI H5 disconnect-vs-connect         |
|  double-free / stable type confusion is unproven; the most        |
|  likely result on hardware is a panic (console crash), not a       |
|  primitive.                                                        |
|                                                                   |
|  CONDITIONAL: this ~3% is itself conditional on an untested hard   |
|  gate - whether syscall 622 (IPMI) is even reachable from the      |
|  WebKit sandbox. If 622 is filtered pre-dispatch, the chain's      |
|  odds are ~0%.                                                    |
+-------------------------------------------------------------------+
```

The ~3% is already generous to the chain. The project's own H5 plan estimates a 1 to 5 percent per-attempt win rate just for the race to land a usable overlap (`findings/kernel/ipmi_h5_exploitation_plan.md`), and that figure sits in front of an undesigned reclaim-to-R/W bridge, an untested syscall gate, an unported concurrency mechanism, a KASLR axis whose base oracle is measured on 14.10 only (retail-14.00 base recovery is itself unsolved, see below), and a jailbreak patch that is a roadmap only. Multiplying these independent conditional steps - and adding the unsolved-retail-14.00-KASLR gate - drives the real figure into the low single digits; this is why the figure sits below the ideation estimate, not above it. Do not read this as "almost working."

## The candidate, in one line

Enter via WebKit userland code-exec; use real threads from `thr_new` to run a three-thread IPMI H5 race (A sleeps in `conn_wait`, B frees, C reclaims) for a stale-pointer type confusion; recover the kernel base with the fault-code oracle (measured on 14.10 only; retail-14.00 base recovery is unsolved); build a 4-byte kernel R/W by corrupting a `pipe_buffer` pointer through the overlapped request; patch `ucred`/rootvnode. Everything from the IPMI race onward is paper.

## Why this particular composition

- **Corruption:** IPMI H5 is the repo's highest-ranked kernel-corruption candidate (`findings/kernel/rw_candidates_1422_2026-12-04.md`, `POCs/07-ipmi-h5-double-free.md`), with no auth gate on the four commands it uses and a wide unlocked race window.
- **Concurrency:** `thr_new` is the cleanest path *if* it ports, because it needs no stack-hijack engineering. It is reported working on the 14.00 bench and dead on the 14.10 sandbox (`findings/kernel/concurrency_options_ranked.md`), so it is chosen over the Worker-stack hijack backup (`findings/kernel/worker_hijack_plan.md`).
- **KASLR:** the fault-code oracle is the only KASLR axis in the repo that is actually measured, but it is measured on 14.10 only - retail-14.00 base recovery is an open problem (`POCs/05-kaslr-base-oracle.md`, `POCs/09-sysctl-oid-krw-delivery.md`, `findings/kernel/af_route_leak_status.md`). The AF_ROUTE stack-leak alternative is assessed sanitized on 14.00, so this chain does not rely on it; that leaves this chain without a demonstrated way to obtain kbase on the target firmware.
- **R/W delivery:** the IPv6 RTHDR / pipe-buffer bridge is used here as one option; the alternative `cancel(666)`-driven sysctl OID kind-flip (`POCs/09-sysctl-oid-krw-delivery.md`) can itself be fed by a won IPMI H5 race or an AIO entry refcount race. Neither delivery is demonstrated.

None of that reasoning changes the grade. The composition is a plan.

## Stage-by-stage

| # | Stage | Mechanism | Grade | Demonstrated or analysis |
|---|---|---|---|---|
| 1 | FontFace UAF heap leak | `FontFaceSet::load()` frees a `CSSFontFace`; a 192-byte `ArrayBuffer` reclaims it; engine writes two live WebProcess-heap pointers at `+0x58`/`+0x68`, read from script | [M] 14.10 / [R] 14.00 | Demonstrated (userland address disclosure, not a kernel read) |
| 2 | Canvas2D UAF R/W channel | `getContext('2d')` reentrancy UAF (CVE-2026-43720) aliases Canvas2D numeric fields; bidirectional in-process R/W; DAZ zeroes any leaked pointer | [M] 14.10 | Demonstrated (WebProcess-only, no pointer leak) |
| 3 | Userland RIP control | `CSSFontFace` UAF reclaimed by attacker buffer; forged vtable dispatch redirects RIP in WebContent | [M] walk / [R] redirect | Demonstrated (RIP control; absolute-VA landing still blocked) |
| 4 | Native exec + ROP syscalls | `thr_create`/`thr_new` start real ring-3 threads; child issues BSD syscalls through the loader trampoline; `fcall_with_rax` | [M] 14.10 | Demonstrated (ring-3 syscalls only; no privilege raise, no landed race) |
| 5 | KASLR base oracle | SIGSEGV handler reads the x86 page-fault error code to classify kernel pages; recovers image base, size, per-boot slide | [M] 14.10 only | Demonstrated on 14.10 (PRESENCE only, NOT a kernel read; no 14.00 datapoint) |
| 6 | WebKit code-exec on 14.00 | galberik-derived forged-vtable ROP path; 14.00 offset/calibration files; vtable geometry matches 14.10 | [R] end-to-end / [M]-in-repo geometry | Demonstrated-in-repo geometry; full `VERDICT 88` run externally reported |
| **=** | **THE LINE** | **Everything above is demonstrated userland/browser work. Everything below is [I] static analysis of a 14.22 kernel dump, never run on a console.** | **-** | **boundary** |
| 7 | IPMI H5 corruption | disconnect (cmd `0x520`) frees a ~0x1C8-byte `ConnectRequest` while connect (cmd `0x400`) still holds a stale pointer across the `conn_wait` sleep; three-thread race aims for type confusion | [I] | Analysis only (double-free NOT established; dominant outcome is panic) |
| 8 | Concurrency: thr_new race | Thread A connects and sleeps (flags `0x3000`, non-interruptible), B disconnects/frees, C reconnects to reclaim the slot | [I] | Analysis only (thr_new reported on 14.00 bench, dead on 14.10, untested on the retail chain; not built in the live harness) |
| 9 | KASLR for the kernel half | reuse the stage-5 fault-code oracle to pin kbase/slide; optionally bootstrap a heap pointer from the H5 overlap | [M] 14.10 presence only / [I] for retail-14.00 and the H5-leak idea | Analysis for the kernel application (oracle gives base not content; retail-14.00 base recovery UNSOLVED) |
| 10 | Kernel R/W: pipe bridge | use the overlapped `ConnectRequest` to corrupt a `pipe_buffer.buffer` pointer, then read/write 4 bytes via pipe I/O | [I] | Analysis only (not an independent bug; needs corruption + leak first) |
| 11 | Jailbreak patch | walk to `ucred`, zero uid/ruid, point `cr_prison` at prison0, set Sony caps, repoint filedesc root at rootvnode | [I] | Analysis only (roadmap; sits behind a kernel R/W that does not exist) |

Stages 7 through 11 have no committed POC document and no committed capture. They are linked to the `findings/kernel/` analysis docs because there is nothing demonstrated to document.

## The chain, as analyzed

1. **Userland entry and code-exec.** Enter through the User's Guide WebView, trigger the FontFace UAF for a heap-pointer disclosure (stage 1), reclaim and forge a vtable for RIP control (stage 3), and run the galberik-derived ROP path to native execution (stages 4, 6). This part is real on retail hardware (14.10 measured; 14.00 end-to-end externally reported). It does not touch kernel memory. (`POCs/01-fontface-uaf-heap-leak.md`, `POCs/03-userland-rip-control.md`, `POCs/04-native-exec-rop-syscalls.md`, `POCs/06-webkit-codeexec-14.00.md`)

2. **Reach the IPMI dispatcher - UNTESTED.** Whether syscall 622 and commands create (`2`), destroy (`3`), connect (`0x400`), disconnect (`0x520`) are reachable from the WebKit sandbox has never been checked on a console. The dispatcher decompilation shows no auth-ID check on those four commands, but that says nothing about a pre-dispatch syscall filter. This is the plan's own open question #1 and a potential hard stop. (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`)

3. **Stand up concurrency with thr_new.** The race needs two to three real threads in one process. `conn_wait` sleeps with flags `0x3000` (no PCATCH), so a signal cannot interrupt it and the single-thread trick is dead. `thr_new` is reported working on the 14.00 bench and returning -1 on the 14.10 sandbox; whether it ports to the retail 14.00 galberik chain is untested, and the batch harness is a single linear ROP chain that cannot currently run a two-thread race. If `thr_new` is blocked, the fallback is hijacking a pre-existing Worker thread (stack-RA methodology bench-proven on 14.00, but the syscall-from-hijacked-worker step was never completed). (`findings/kernel/concurrency_options_ranked.md`, `findings/kernel/h5_readiness.md`, `findings/kernel/worker_hijack_plan.md`)

4. **Run the H5 race for a type confusion.** Thread A connects to a non-existent server and sleeps holding a stale `ConnectRequest` pointer; Thread B disconnects and frees the request and its channel object; Thread C reconnects hoping UMA reissues the freed slot; Thread A wakes and operates on the stale pointer. The desired outcome is one of three, and it is the least likely: a later audit found the second free is not established by the static path, same-zone reuse before the waiter wakes is not guaranteed, and the most probable outcome is a linked-bit-assertion panic. The cross-zone reclaim and the list-unlink-as-arbitrary-write ideas from the earlier plan were both retracted. (`POCs/07-ipmi-h5-double-free.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`, `findings/kernel/ipmi_h5_exploitation_plan.md`)

5. **Defeat KASLR.** The stage-5 fault-code oracle recovers the kernel image base, size, and per-boot slide. It is a presence measurement, not a read, and it is an [M] result on 14.10 only - the repo has no 14.00 KASLR datapoint, so base recovery on the target firmware is itself unsolved. A base (if one could be obtained on 14.00) would be enough to slide the 14.22 target addresses, but the pipe bridge below also needs a kernel heap pointer, which this chain would have to bootstrap from the H5 overlap itself - an [I] idea that depends on the unproven overlap. The AF_ROUTE stack-RA leak is not used because it does not fire on 14.00 (the RTM_GET reply is rebuilt from the matched route and carries no kernel pointer; the underlying over-read is assessed sanitized). (`POCs/05-kaslr-base-oracle.md`, `findings/kernel/af_route_leak_status.md`)

6. **Build kernel R/W via the pipe bridge.** With a corruption primitive and a leak, corrupt a `pipe_buffer.buffer` pointer so that ordinary pipe reads/writes move bytes at a chosen kernel address. This is explicitly not an independent vulnerability; it is a construction that presupposes the aliasing from stage 4 and the addresses from stage 5. A pointer leak is not an arbitrary read, and an arbitrary read is not an arbitrary write - each is a separate, unmet proof obligation. (`findings/kernel/rw_candidates_1422_2026-12-04.md`)

7. **Jailbreak.** With a general R/W, walk to the process `ucred` and perform the credential/jail writes, then repoint the filedesc root at `rootvnode`. Every offset is from the static 14.22 decompilation and the endgame is a roadmap on paper. (`POCs/10-jailbreak-endgame-ucred.md`, `findings/kernel/verified_offsets_14.22.md`)

Steps 4 through 7 are a design. The transition from step 3 to step 4 is the dividing line in the table above.

## What this chain does NOT prove

This is the load-bearing section. Read it before quoting anything above.

- **Not run on hardware past code-exec.** Nothing from the IPMI race onward (stages 7 through 11) has been executed on a PS5 or an emulator. There is no committed capture for any kernel stage. The demonstrated work stops at userland code execution. (`POCs/CHAIN.md`, `findings/PROGRESS_AUDIT.md`)
- **No kernel read, no kernel write, no controlled corruption.** The project's weighted rubric scores demonstrated kernel read/write at 0/4 verified read and 0/4 verified write with no independent evidence, and the separate complete-exploit bucket is likewise unmet; every on-device kernel-R/W verification check is 0. The H5 audit states plainly that the dump does not support a claim of stable double-free, arbitrary kernel read, or arbitrary kernel write. (`findings/PROGRESS_AUDIT.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)
- **Reachability is untested.** Whether syscall 622 can even be issued from the sandbox is unknown and may be a hard stop. The whole ~3% is conditional on this. (`POCs/07-ipmi-h5-double-free.md`)
- **Retail-14.00 KASLR base recovery is UNSOLVED.** The fault-code oracle (stage 5) is a 14.10-only result, and the AF_ROUTE stack leak is assessed sanitized on retail 14.00, so this chain has no demonstrated way to obtain the kernel base on the target firmware. Stage 9 depends on it, which is a second load-bearing gate alongside the unestablished double-free. (`POCs/05-kaslr-base-oracle.md`, `POCs/09-sysctl-oid-krw-delivery.md`, `POCs/CHAIN.md`, `findings/kernel/af_route_leak_status.md`)
- **A panic / console crash is the realistic outcome.** The race frees kernel objects and the stale pointer runs into linked-bit and list-neighbor assertions; the dominant audited result is a kernel panic, meaning a crash or reboot, not a clean retry. There is no measured win-rate, no success/failure denominator, and no recovery record for any kernel stage. (`findings/kernel/ipmi_h5_exploitation_plan.md`, `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md`)
- **The concurrency mechanism is unbuilt and may be blocked.** `thr_new` is untested on the retail chain, the batch harness cannot run a two-thread race, and the Worker-hijack fallback never completed a syscall from a hijacked worker. (`findings/kernel/h5_readiness.md`, `findings/kernel/concurrency_options_ranked.md`, `findings/kernel/worker_hijack_plan.md`)
- **No jailbreak.** No privilege raise was achieved. The `ucred`/rootvnode patch is a roadmap sitting behind a kernel R/W primitive that does not exist. (`POCs/10-jailbreak-endgame-ucred.md`)
- **14.22 offsets, asserted not confirmed for 14.00/14.10.** Every kernel address, zone, and struct offset comes from the 14.22 image and is asserted, not measured, to carry to the target firmware. (`findings/kernel/verified_offsets_14.22.md`, `findings/kernel/rw_candidates_1422_2026-12-04.md`)
- **Even stages 1 through 6 do not compose into kernel corruption on their own.** The demonstrated primitives are an address disclosure, an in-process R/W channel, RIP control, ring-3 syscalls, and a presence-only base oracle. The path from any of them to controlled kernel corruption is not established. (`POCs/README.md`)

## Method and tools

- **Userland stages (1 through 6):** probes run against the researcher's own retail PS5 on an isolated LAN, captured through the host tooling and a beacon channel, dated and retained. On-device results are graded [M] only when the raw capture is committed here; otherwise [R]. (`POCs/METHODOLOGY.md`)
- **Kernel stages (7 through 11):** static reverse engineering only - Ghidra/IDA decompilation of the 14.22 firmware image, FreeBSD symbol matching, and struct/offset derivation. No console was contacted for these stages. All conclusions are [I] inferred.
- This document is an offline composition pass. It runs no console and introduces no new offsets, shellcode, or runnable exploit beyond what the cited committed docs already publish.

## Evidence (committed files, each graded)

- `POCs/CHAIN.md` - the honest full-chain status and the demonstrated/analysis boundary. [M-in-repo]
- `POCs/README.md` - the POC index and the statement that stages 1 through 5 do not compose into kernel corruption. [M-in-repo]
- `POCs/METHODOLOGY.md` - how results are produced and graded. [M-in-repo]
- `POCs/01-fontface-uaf-heap-leak.md` - stage 1. [M] / 14.00 [R]
- `POCs/02-canvas-uaf-rw-primitive.md` - stage 2. [M]
- `POCs/03-userland-rip-control.md` - stage 3. [M] walk / [R] redirect
- `POCs/04-native-exec-rop-syscalls.md` - stage 4. [M]
- `POCs/05-kaslr-base-oracle.md` - stage 5, presence not a read. [M]
- `POCs/06-webkit-codeexec-14.00.md` - stage 6, end-to-end externally attributed. [R] / [M]-in-repo
- `POCs/07-ipmi-h5-double-free.md` - stage 7, the H5 corruption candidate and its retractions. [I]
- `POCs/08-aio-p9-2-submit-cmd-race.md` - the AIO fallback corruption candidate, static-only. [I]
- `POCs/09-sysctl-oid-krw-delivery.md` - the alternative sysctl R/W delivery this chain does not use. [I]
- `POCs/10-jailbreak-endgame-ucred.md` - stage 11, ucred/rootvnode patch roadmap. [I]
- `findings/kernel/ipmi_h5_exploitation_plan.md` - the three-thread race model, the 1-to-5-percent estimate, the panic failure mode, the untested-622 open question. [I]
- `findings/kernel/h5_free_reuse_audit_1422_2026-12-04.md` - the corrective audit: double-free not established, three-outcome table, 14.00/14.10 not shown. [I]
- `findings/kernel/h5_readiness.md` - verified zone/offset addresses and the architectural gaps (KASLR first, broken post-pivot call, single-threaded harness, non-interruptible sleep). [I]
- `findings/kernel/concurrency_options_ranked.md` - thr_new vs Workers vs hijack ranking; the pre/post-sandbox thread-creation model. [I]
- `findings/kernel/worker_hijack_plan.md` - the Worker-stack hijack fallback, bench-proven methodology, syscall step not completed. [I]
- `findings/kernel/rw_candidates_1422_2026-12-04.md` - the pipe/IPv6 bridge as a post-corruption construction, not an independent bug. [I]
- `findings/kernel/af_route_leak_status.md` - AF_ROUTE leak does not fire on 14.00; no kernel pointer in the reply. [I] / [M] for the on-device "no kptr" observation
- `findings/kernel/verified_offsets_14.22.md` - 14.22 struct offsets for the pipe bridge and the ucred patch. [I]
- `findings/PROGRESS_AUDIT.md` - the weighted rubric: kernel read/write verification checks at 0; what is missing is a kernel read, not the base. [M-in-repo]

## Scope and limits

- **The honest bottom line:** there is no working jailbreak here. This is a candidate composition whose userland half is demonstrated and whose kernel half is unrun static analysis.
- **No POC files exist for the kernel stages.** The stage numbering in the table does not imply demonstrated POCs beyond `POCs/01` through `POCs/06`; `07` through `10` are analysis write-ups of static leads.
- **Odds are ~3% and conditional.** The figure assumes syscall 622 is reachable; if it is filtered, the chain is dead. Two load-bearing uncertainties stack: the H5 double-free itself (dominant outcome a panic) and the unsolved retail-14.00 KASLR base recovery.
- **Reachability, reliability, and recovery are unmeasured** for every kernel stage, and the 14.22 offsets are asserted, not confirmed, for the target firmware.
- No runnable exploit, new offsets, or shellcode are introduced beyond what the cited committed documents already publish.
