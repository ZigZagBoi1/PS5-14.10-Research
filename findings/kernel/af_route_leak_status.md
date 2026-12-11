# AF_ROUTE KASLR leak - status & correct-recipe hunt

> **UPDATE 2026-12-11 (supersedes the "dead / sanitized" conclusion below for the firing request).**
> Issue #357 (accepted on master, commit 8c533757) and the five-boot re-verification in PR #365 show the
> AF_ROUTE RTA_AUTHOR over-read DOES fire on 14.00 ([R], sanechkin79, 5 cold boots) and 14.10 ([M], this
> bench, 4 boots), as a read-only kernel-stack disclosure yielding a per-boot slide with cross-check
> sites. The firing request is MotoSquid's `payload.probe25.js` layout (`rtm_msglen=0x1f0`, `rtm_addrs=0x41`,
> RTA_DST `sa_len=0x58`, RTA_AUTHOR `sa_len=0xff`): the oversized DST `sa_len=0x58` is the one field this
> doc's request lacked, and it is what makes the copy run past the request so the AUTHOR region reflects
> kernel stack data. The analysis below is correct FOR THE REQUEST IT TESTED (oversized AUTHOR only, which
> RTM_GET discards), and it is not a kernel R/W - it is a read-only slide leak, not an absolute base
> (per-firmware RVAs are still needed). It is also distinct from CVE-2026-3038 (the PF_ROUTE overflow).

**Date:** 2026-12-01 (night session + offline loop)
**Context:** Built a working AF_ROUTE primitive in the batch model (poc/payload.js).
Socket/setsockopt/write/recv all succeed; we get a valid RTM_GET reply. But the
"oversized author sockaddr → stack return address at reply+0x1a8" recipe from
CLAUDE.md / kernel.js **does NOT fire** on 14.00.

## Empirical result (live 14.00, VERDICT 92, batch fire)
- socket(AF_ROUTE=17, SOCK_RAW=3, 0) = fd **16** (deterministic, confirmed r2=0x10)
- setsockopt(16, SOL_SOCKET=0xffff, SO_RCVTIMEO=0x1006, {1,0}, 16) = **0** (OK)
- write(16, rtm_msg, 496) = **0x1f0 / 496** (accepted - after fixing the header bug below)
- recvfrom(16, reply, 0x1000, 0 /*blocking*/, 0, 0) = **0xc8 / 200 bytes**
- reply = `040500c8 00000003 00000843 00000007 0000005c 00000001 00 ...`
  - rtm_msglen=0x00c8(200), rtm_version=5, rtm_type=4(RTM_GET), rtm_flags=0x843,
    **rtm_addrs=7 (DST|GATEWAY|NETMASK)**, rtm_pid=0x5c, rtm_seq=1, rmx_mtu=0x5dc(1500)
- **No 0xffffffff8xxxxxxx anywhere in the 200-byte reply. No kptr.**

## Two real bugs found & fixed in BOTH files (payload.js + kernel.js)
1. **rt_msghdr field swap.** FreeBSD layout is `rtm_version` @ offset 2, `rtm_type`
   @ offset 3. Both files had them reversed (version=4, type=5). Before the fix
   write() returned -1 (route_output rejected a bad version). After: write() = 496.
2. **netisr delivery race.** The RTM_GET reply is delivered via a deferred netisr,
   so a MSG_DONTWAIT recv right after write() gets EAGAIN (-1). Fix: SO_RCVTIMEO +
   a BLOCKING recv (bounded by the 1s timeout so it can't hang the WebProcess).

## Why the documented recipe can't work as written
RTM_GET **rebuilds the reply from the matched route's own addresses** - that's why
we got back rtm_addrs=7 (DST/GATEWAY/NETMASK) instead of our request's 0x41
(DST|AUTHOR). Our oversized AUTHOR sockaddr in the *request* is parsed by
rt_xaddrs and then **discarded**; it is never echoed into the reply. So the reply
stays ~200 bytes and there is nothing at reply+0x1a8 (424) to leak. The
"author+0x1a8 = stack RA" note in CLAUDE.md/kernel.js was a claim with no verified
construction behind it in this repo (not in STATE.md, STATUS.md, or any PoC here).

## Correct-recipe candidates (ranked) - NEXT ACTIONS
1. **Decompile `route_output` @ 0xffffffff80d0a0b0 (3593 bytes)** and
   `rtsock_routemsg` @ 0xffffffff80d08920 / `rt_msg2`. Find where a sockaddr is
   copied with a length the caller influences (SA_SIZE rounding / rt_addrinfo),
   i.e. the ACTUAL over-read site. This is the make-or-break: if route_output
   zero-inits its reply buffer, the request-echo class is dead for good.
2. **sysctl NET_RT_DUMP / NET_RT_IFLIST (`net.route.0.0.*`)** route-table dump.
   Classic FreeBSD leak: `sysctl_dumpentry` / rt_msg2 can emit uninitialized
   padding between the rt_msghdr and the sockaddrs (SA_SIZE rounding). Check
   `lltable_sysctl_dumparp` @ 0xffffffff8090f5d0 too. A sysctl dump is single-shot
   and sandbox-safe - a GOOD fit for the batch model if it leaks a text/heap ptr.
3. **Abandon routing entirely** if 1+2 show zero-init, and pivot KASLR to:
   - 642 get_map_statistics (heap-ptr XOR leak) - GATED on caps0 bit62 (need a cap first)
   - bootstrap from the IPMI H5 type confusion itself (needs threads; available on
     14.00 per CLAUDE.md, blocked on 14.10)

## Web research (2026-12-01, offline loop) - request-echo leak is likely DEAD
Searched FreeBSD sources/advisories for a route_output / rt_msghdr / sa_len
disclosure. Findings:
- **No FreeBSD-SA or bug report** describes an oversized-sockaddr info leak in
  route_output. The "author+0x1a8 stack RA" recipe is not a known public technique.
- A **2021 FreeBSD commit series reworked route_output reply-buffer sizing**:
  `alloc_len = roundup2(len, 1024)` + `update_rtm_from_info`, and route_output
  **validates sa_len** for AF_INET/AF_INET6 before use. I.e. the reply buffer is
  sized to the actual message and the header is rebuilt - matches our empirical
  clean 200-byte reply with zero stale bytes.
- Conclusion: on this hardened FreeBSD-11-based kernel the request-echo over-read
  is almost certainly sanitized. Not worth more live reloads chasing it.

## STRATEGIC PIVOT for KASLR (decided this session)
Per kaslr_defeat_strategy.md's own conclusion ("KASLR defeat is INTEGRATED into
the exploit - not a separate step"), stop hunting a standalone pre-bug text leak
and get KASLR from the **kernel bug itself**:
- **Primary:** IPMI H5 type confusion (syscall 622) leaks kernel HEAP pointers in
  the overlapped ConnectRequest (+0x68 connection-block ptr, +0x70). Needs threads
  - AVAILABLE on 14.00 (thr_new/thr_create work; only 14.10 blocks them). From a
  heap ptr, walk to an object holding a text ptr (vtable/fptr) → kbase.
- **Secondary (single-shot, batch-fit) still worth a cheap probe:** sysctl
  NET_RT_DUMP/NET_RT_IFLIST route-table dump (`sysctl_dumpentry`, and
  `lltable_sysctl_dumparp` @ 0xffffffff8090f5d0) - older FreeBSD leaks SA_SIZE
  padding here. ONE sysctl call, sandbox-safe; try it before committing to H5.
- Deprioritize: standalone AF_ROUTE recvfrom leak (this doc).

## Working asset
poc/payload.js now has a correct, reusable AF_ROUTE socket+setsockopt+write+recv
sequence (fd 16 hardcoded; deterministic). Swap the message/variant once the real
leak site is known - the plumbing is done and proven.
