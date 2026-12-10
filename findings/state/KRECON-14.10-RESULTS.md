# KRECON — Retail 14.10 Syscall-Surface Recon (live console)

*Executed 2026-11-29 20:06 EST, PS5 retail 14.10, WebKit chain (Galberik fork),
pid 115, verdict delivered before recon ran. All probes read-only, batched
into the pivot-pass ROP chain, results read back post-verdict from stage
memory. Zero kernel R/W used anywhere — every line below is kernel testimony
through the syscall interface alone.*

## Headline: the kernel build string, read from kernel memory

```
version = r230171/releases/14.10 Sep 28 2026 02:18:33
```

This satisfies the project's dump-verification law for any 14.10 kernel dump
offer: a real 14.10 kernel image must carry this exact build string. (The
14.22 reference dump reads `r230580/releases/14.22 Oct 27 2026 02:17:44` —
different revision, different date, consistent chain of custody.)

Also from kernel memory:
```
ostype     = FreeBSD
osrelease  = 0.0-prototype
osrevision = 199506
boottime   = 58c10c6b 00000000 71650a00 00000000
```

## Process identity (retail webprocess, as designed)

| Field | Value | Meaning |
|---|---|---|
| pid | 115 | verdict-consistent |
| uid | 0x1 | non-root |
| sandbox | 0x1 | sandboxed |
| fw (kern.sdk_version) | EPERM | the SDK sysctl is locked on retail |

## The permitted sysctl surface (CTL_KERN depth-2)

Readable nodes and sizes (everything else returned EPERM):

| MIB | size | note |
|---|---|---|
| kern.ostype {1,1} | 8 | string ✓ read back |
| kern.osrelease {1,2} | 14 | string ✓ "0.0-prototype" |
| kern.osrevision {1,3} | 4 | int ✓ 199506 |
| kern.version {1,4} | 44 | string ✓ **build string above** |
| {1,10} | 1 | value pending v4 read |
| {1,20} | 4 | value pending v4 read |
| {1,21} | 16 | struct ✓ boottime |
| {1,24} | 4 | value pending v4 read |

Depth-1 probes ({top} alone) = uniformly EPERM: the policy wall sits on the
top-level lookup, while the depth-2 kern tree is selectively open.

## KERN_PROC map ({1,14,x,0}, pid 0 = swapper)

**Every subnode = EPERM except x=8: `ok:sz6576`.** KERN_PROC_ALL (x=0) = EPERM.
Node 8 = the only permitted kernel proc-structure read on retail.

### proc8 full sparse decode (v5, two reproductions, byte-stable)

Node 8 ignores the pid argument and returns the CALLER's own process record:
the field at +0x48 tracked the verdict pid across runs (126/135). 53 nonzero
qwords total. Decoded fields:

| offset | value | interpretation |
|---|---|---|
| +0x0 | 0x448 | version/magic |
| +0x48 | 0x7e / 0x87 | **caller pid (matches verdicts 126/135)** |
| +0x50/+0x58 | 0x34 | fixed fields |
| +0x60 | 0x0 / 0xffffffff | flag/range pair |
| +0x88 | 0x18488000 | size/limit class value |
| +0x98 | 0xa0000000 | size/limit class value |
| +0x138–0x158 | run-varying | runtime counters; +0x150 = epoch time (0x6b0cce25 = 2026-11-29 20:13) |
| +0x170 | 0x10004081 | flags |
| +0x188–0x1d8 | ASCII | **"SceNKWebProcess" ×2, "root", "Native SLF"** |
| +0x1e0 | ASCII | "default" |
| +0x238–0x2f0 | run-varying | memory/stat counters (RSS-class) |
| +0x438/+0x440 | 1 / 4 | small fixed fields |

**No kernel pointers anywhere in the full 6576 bytes.** Every value is a
small integer, counter, size, or string. Conclusion: the sysctl surface
provides kernel *content* (build string, own-proc record) but zero kernel
*addresses* — the browser-only path cannot shortcut the kernel-base problem.
The four-write (via a verified 14.00/14.10 dump) or the private bug remain
the only doors to kernel R/W. Permitted small nodes: {1,10}=0, {1,20}=0,
{1,24}=0xDBBA0 (900000).

## Device nodes

`/dev/klog`, `/dev/kmem`, `/dev/mem` — all EPERM on open (never read).

## What this means for the kernel R/W path

1. **FW verification is now possible end-to-end from a browser-only console**:
   any claimed 14.10 kernel dump must match `r230171/releases/14.10 Sep 28
   2026 02:18:33` before its offsets touch `FW_TABLE`.
2. The sysctl wall = errno-mapped and complete: no kernel-memory read node
   beyond the 8 listed. The proc8 exception is the follow-up thread.
3. The three Ziggy kernel reads (image base, DATA_BASE+0xDA3E0, ALLPROC)
   remain ARMED — they need the kernel R/W primitive (four-write → primitive),
   which needs a live-verified offset set, which the build string now gates.

*ZigZag — Ziggy PS5 Community & MikePinku (pinkythegawd).*
