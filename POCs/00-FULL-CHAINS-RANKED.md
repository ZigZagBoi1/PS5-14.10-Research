# Full-chain exploitation candidates - ranked by honest odds

**Status: NONE of these is a working jailbreak.** Each document below composes the repo's
committed primitives into one candidate end-to-end chain (WebKit code execution all the way to a
tethered jailbreak) and estimates, honestly, the odds it would actually reach a jailbreak. Every
chain shares the same hard truth: the userland/browser half (stages 1-6) is demonstrated on retail
hardware (mostly 14.10; the 14.00 end-to-end code-exec run is externally reported), and **every
remaining kernel stage - the memory-corruption primitive, the kernel read/write, and the jailbreak
patch - is static analysis of a decompiled 14.22 kernel dump that has never been run on a console.**
The one KASLR primitive that has actually run on-console is a read-only per-boot *slide* leak (the
AF_ROUTE RTA_AUTHOR over-read, [R] on 14.00 / [M] on 14.10, MotoSquid layout); it is not a full
KASLR defeat, because converting the slide into usable absolute addresses still needs per-firmware
RVAs the repo does not hold (see the odds notes below). Per
[`../findings/PROGRESS_AUDIT.md`](../findings/PROGRESS_AUDIT.md), every on-device kernel read/write
verification check is 0.

So read the odds column literally: the best candidate is about 6 percent, and that figure is itself
conditional on an untested gate (whether the IPMI syscall is even reachable from the sandbox). This
is a ranked research agenda - which lead to try first and why - not a menu of working exploits.

Grades: **[M]** measured on retail hardware with a committed capture; **[R]** reported/external or
uncommitted; **[I]** inferred from static analysis. All kernel corruption and read/write stages are
[I]; the sole exception is the read-only AF_ROUTE KASLR slide leak, graded [R] on 14.00 and [M] on
14.10.

## The ranking

| # | Odds | Candidate chain | Single biggest blocker |
|---|---:|---|---|
| 1 | ~6% | [Fault-oracle base + H5 self-leak](chain-01-fault-oracle-base-h5-self-leak.md) | The H5 corruption primitive is not proven: the static 14.22 path does not establish the second free, the dominant modeled outcome of the stale pointer is a linked-bit-assertion ker... |
| 2 | ~5% | [thr_new(14.00) -> IPMI H5 double-free -> sysctl OID R/W](chain-02-thr-new-14-00-ipmi-h5-double-free-sysctl.md) | No demonstrated second free and no demonstrated R/W bridge: on real hardware the dominant H5 outcome is a conn_finish linked-bit-assertion panic (crash/reboot), not a clean double-... |
| 3 | ~5% | [Pre-sandbox Worker-stack hijack -> IPMI H5](chain-03-pre-sandbox-worker-stack-hijack-ipmi-h5.md) | No demonstrated path from the IPMI H5 corruption to kernel R/W: the second free and timely same-zone slot reuse are unproven by static analysis, so even a perfectly hijacked, perfe... |
| 4 | ~4% | [Forge-SGDT KASLR + IPMI H5 double-free + Worker-stack hijack](chain-04-forge-sgdt-kaslr-ipmi-h5-double-free-wor.md) | H5's second free and the reclaim-to-R/W bridge are entirely unproven (static reading is a conditional stale-pointer race whose dominant failure mode is a conn_finish linked-bit-ass... |
| 5 | ~3% | [H5-thrnew-faultoracle-pipebridge (primary)](chain-05-h5-thrnew-faultoracle-pipebridge-primary.md) | The IPMI H5 disconnect-vs-connect double-free / stable type confusion is unproven. A corrective static audit found the second free is not established and same-zone slot reuse befor... |
| 6 | ~3% | [Loader-entry native threads -> IPMI H5 / AIO](chain-06-loader-entry-native-threads-ipmi-h5-aio.md) | The IPMI H5 race never starts on 14.00: the live-console sessions report that connect (cmd 0x400) does not enter conn_wait without an initialized IPMI server, and server creation (... |
| 7 | ~3% | [H5 integrated self-leak (bootstrap)](chain-07-h5-integrated-self-leak-bootstrap.md) | The circular KASLR bootstrap: corrupting the correct ConnectRequest field needs the zone's absolute (slid) address, but the only leak the H5 bug yields is a raw kernel-heap pointer... |
| 8 | ~3% | [H5-selfleak-only-integrated (no external oracle)](chain-08-h5-selfleak-only-integrated-no-external.md) | The H5 overlap must survive being used twice - read for the heap-pointer leak AND then for a controlled corruption - while even a single confused access is unproven and panic-domin... |
| 9 | ~3% | [Web Workers -> IPMI H5](chain-09-web-workers-ipmi-h5.md) | `new Worker(...)` is post-sandbox thread creation and very likely hits the same gate that blocks thr_new/pthread_create on the sandboxed browser process (the repo's own concurrency... |
| 10 | ~2% | [AIO-entry-refcount-cancel666-sysctlflip](chain-10-aio-entry-refcount-cancel666-sysctlflip.md) | On the 14.00 bench both aio_multi_delete(662) and aio_multi_cancel(666) are reported to return -1 for submit-created groups (STATUS.md). This chain needs 662-delete for the double-... |

## How to read the odds

- **~6% (best case)** still means: assuming the IPMI syscall is reachable from the sandbox (untested),
  assuming the H5 double-free lands instead of panicking (not established; a kernel panic is the
  dominant modeled outcome), assuming concurrency ports to retail 14.00 (untested), and assuming the
  14.22 offsets carry to the target firmware (asserted, not measured). KASLR is no longer the hard
  blocker it was once framed as: a read-only per-boot *slide* leak is available on-console (the
  AF_ROUTE RTA_AUTHOR over-read, [R] on 14.00 / [M] on 14.10, MotoSquid layout - rtm_type RTM_GET
  with an oversized RTA_DST sa_len that runs the copy past the request end so the AUTHOR region
  reflects kernel stack data), but it yields only a slide with cross-check sites, not an absolute
  base, so turning it into usable absolute addresses still needs a per-firmware RVA mapping nobody in
  the repo holds. (This supersedes the older "AF_ROUTE leak is dead" verdict in
  [`../findings/kernel/af_route_leak_status.md`](../findings/kernel/af_route_leak_status.md): issue
  #357, accepted on master in commit 8c533757 and re-verified in PR #365, establishes that the
  over-read fires for the MotoSquid layout; that doc's no-kptr result holds only for the discarded-
  AUTHOR request it tested. This is a read-only disclosure, not a kernel read, write, corruption, or
  jailbreak.) These remaining gates are independent; their product is small.
- **The common blocker across almost every chain is the same:** there is no demonstrated kernel
  memory-corruption primitive and no demonstrated kernel read/write. The IPMI H5 double-free is the
  strongest lead, and a corrective in-repo audit downgraded even that to a *conditional stale-pointer
  race* whose second free is not established.
- **A console crash (kernel panic) is a realistic outcome** of attempting the kernel stages, not a
  clean retry.

## The component POCs these chains reference

Demonstrated userland/browser stages: [01](01-fontface-uaf-heap-leak.md), [02](02-canvas-uaf-rw-primitive.md),
[03](03-userland-rip-control.md), [04](04-native-exec-rop-syscalls.md), [05](05-kaslr-base-oracle.md),
[06](06-webkit-codeexec-14.00.md).

Static kernel-bug analysis (never run on a console): [07 IPMI H5](07-ipmi-h5-double-free.md),
[08 AIO P9-2](08-aio-p9-2-submit-cmd-race.md), [09 sysctl OID R/W](09-sysctl-oid-krw-delivery.md),
[10 jailbreak endgame](10-jailbreak-endgame-ucred.md).

Full-chain map with the demonstrated/analysis dividing line: [CHAIN.md](CHAIN.md).
