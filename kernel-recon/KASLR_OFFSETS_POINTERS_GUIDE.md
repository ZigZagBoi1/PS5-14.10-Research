# KASLR, Offsets and Kernel Pointers - Derivation Guide (PS5 14.00 / 14.10 / 14.22)

Part of the open kernel near-source reconstruction notes (14.22 static analysis).

Target: PS5 kernel, FreeBSD-11 based. We hold the 14.22 kernel as a fully
analyzed ELF. The 14.00 kernel is STILL ENCRYPTED (entropy 8.0, no ELF), so
there is NO native 14.00 decompilation. Every 14.00 offset in this document is
a CARRYOVER from 14.22 plus a live-console anchor, never a measured 14.00 binary
diff. That limit is stated again at every point where 14.00 comes up.

This guide covers leaks and derivation only. None of it is kernel read/write.
A validated per-boot kernel base plus a controlled kernel R/W primitive remain
unproven on this target (findings/state/STATUS.md 2026-12-05 "Kernel R/W gap audit";
findings/state/DISCOVERIES.md "Dead ends").

## Fact grades used in this document

- [M] measured on a retail console in this tree (committed bytes).
- [R] reported or external (another person's console, a public repo, a scene report).
- [I] inferred from 14.22 static analysis or decompilation. All 14.00 carryover
  offsets are [I] (assumption) unless a live 14.00 anchor validates them.

Every hex value names its source file inline. Where two source docs disagree on
an arithmetic result, both are shown and the discrepancy is flagged rather than
silently "corrected".

## 14.22 image geometry (the fixed reference frame)

The 14.22 ELF load base is the frame all our offsets are expressed against:

- First PT_LOAD vaddr (text): `0xffffffff80210000`, size `0xce0000` (task brief;
  matches the text base used in findings/kernel/kaslr_defeat_strategy.md L10-L15) [I].
- `.data` segment: `0xffffffff80ef0000` (task brief) [I].

Note on "base" conventions. Two different base values appear in the sources and
they are not interchangeable:

- The function/global offset table in findings/kernel/verified_offsets_14.22.md and
  findings/kernel/kaslr_defeat_strategy.md expresses RVAs against the TEXT PT_LOAD base
  `0xffffffff80210000`.
- The working AF_ROUTE leak recipe (issue #357) expresses its "slide" against the
  IMAGE base `0xffffffff80000000`. The two differ by `0x210000`.

Mixing the two is the most common way to land a derived address `0x210000` off.
This guide derives slide from an absolute unslid pointer (base-independent) to
avoid the problem, then shows the base math explicitly.

---

## 1. What KASLR is: base vs slide vs RVA

Kernel Address Space Layout Randomization places the kernel image at a different
virtual address on every boot. The internal structure of the image does not
change - only where the whole thing starts.

- RVA (relative virtual address): an offset of a function or global from a fixed
  reference base inside the image. RVAs are a property of the BINARY and are the
  same every boot. Example: prison0 sits at RVA `0x2C26FE0` from the text base
  (findings/kernel/kaslr_defeat_strategy.md L12) [I].
- Base: the address the image was actually loaded at this boot. On 14.22 static
  analysis the unslid text base is `0xffffffff80210000` (findings/kernel/kaslr_defeat_strategy.md
  L10) [I]. At runtime the real base is base_unslid + slide.
- Slide: the per-boot random delta added to every address in the image.
  `slid_address = unslid_address + slide`, equivalently
  `slid_address = (base_unslid + slide) + RVA`.

The whole point of defeating KASLR is to learn the slide for THIS boot. Once you
have the slide, every unslid address from the 14.22 table maps to its live
address by a single add. KASLR does not hide the layout, only the offset.

The slide is per-boot and genuinely random. The five AF_ROUTE boots recorded in
issue #357 produced five different slides (`0xc5d0000`, `0x19ee0000`,
`0x5c9f0000`, `0x48e20000`, `0x92a0000`) (ISSUE_357 per-boot table) [R]. Do not
treat any single captured kernel base as a constant. The 14.00 bench value
`kbase = 0xffffffffdb000000` (project handoff notes; findings/state/DISCOVERIES.md L210, logged as
"DISPUTED" then reconciled) is one boot's sample, not a fixed base [R]/[I].

What a slide leak gives you, and what it does not:

- It gives you one slid kernel pointer whose unslid value you know, so you can
  subtract and recover the slide. That is a derivation primitive.
- It does NOT give you the ability to read or write kernel memory. On this target
  the slide leak and kernel R/W are separate problems, and R/W is unsolved
  (findings/state/STATUS.md "Kernel R/W gap audit"; findings/state/DISCOVERIES.md "Dead ends").

---

## 2. The AF_ROUTE RTA_AUTHOR read-only slide leak

This is the working KASLR primitive on this target. It is a read-only
kernel-stack disclosure: the kernel copies stack-resident data (which includes
image pointers) past the end of a route message into the reply, and you read it
back from a socket. No UAF, no race, no second thread. It is NOT kernel R/W.

### 2a. The WORKING MotoSquid 0x1f0/0x41 recipe

Source: findings/kernel/af_route_leak_status.md (2026-12-11 update header); byte-verified in
findings/kernel/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md; findings/state/DISCOVERIES.md L37.

Grade: [R] 14.00 (sanechkin79, raw request + boot-A reply byte-verified offline,
grade S, five-boot/absolute-slide claims still reporter-only) and [M] 14.10
(this bench, pid 217, four cold boots).

Socket and message plumbing (the parts proven live on 14.00, findings/state/DISCOVERIES.md
L22-L25):

1. `socket(AF_ROUTE=17, SOCK_RAW=3, 0)` returns fd `16` deterministically
   (findings/state/DISCOVERIES.md L22) [M].
2. `setsockopt(16, SOL_SOCKET=0xffff, SO_RCVTIMEO=0x1006, {1,0}, 16)` returns 0
   (findings/kernel/af_route_leak_status.md empirical block) [M].
3. The reply is delivered via a deferred NETISR, so a `MSG_DONTWAIT` recv returns
   EAGAIN. Use a BLOCKING recv bounded by `SO_RCVTIMEO` (findings/state/DISCOVERIES.md L25;
   findings/kernel/af_route_leak_status.md fix 2) [M].
4. Read the reply with `read(3-arg)` style, not `recvfrom`. `recvfrom`'s 4th arg
   (flags) is corrupted by the rcx to r10 translation in the syscall wrapper and
   can carry `MSG_TRUNC (0x20)`, which makes the kernel return the byte count but
   copy ZERO bytes (findings/state/DISCOVERIES.md L90) [M].

The firing request layout (this is what makes the over-read happen; verified
byte-for-byte in ISSUE_357):

- `rtm_msglen = 0x1f0` (496 bytes) at offset +0, bytes `f0 01` [R].
- `rtm_version = 5` at +2, `rtm_type = 4` (RTM_GET) at +3, bytes `05 04`. Note the
  rt_msghdr field order: version is at +2 and type at +3. Earlier code had these
  swapped, which made `write()` return -1 (findings/kernel/af_route_leak_status.md bug 1;
  findings/state/DISCOVERIES.md L23) [M].
- `rtm_addrs = 0x41` at +12, i.e. `RTA_DST | RTA_AUTHOR`, bytes `41 00 00 00` [R].
- `rtm_seq = 0x1234` at +20 (echoed back in the reply, a useful liveness check) [R].
- RTA_DST at +0x98: `sa_len = 0x58`, `AF_INET (2)`, address 127.0.0.1, bytes
  `58 02 aa aa 7f 00 00 01` [R].
- RTA_AUTHOR at +0xf0: `sa_len = 0xff`, `AF_INET6 (28)`, bytes `ff 1c ...` [R].
- 14 marker qwords (`0x0000dead0000000N`) after the AUTHOR header, then `0xaa`
  fill to the 496-byte end [R].

The single load-bearing field is the oversized RTA_DST `sa_len = 0x58`. That is
the one field the older recipe lacked. The oversized DST makes the copy run past
the request so the AUTHOR region reflects kernel stack data
(findings/kernel/af_route_leak_status.md update header) [R].

Reading the result (boot A, byte-verified in ISSUE_357):

- `recv` returns `0x1c8` (456) bytes into a 496-byte buffer.
- Reply `rtm_addrs = 0x47` (`DST | GW | NETMASK | AUTHOR`): the route is rebuilt
  by the kernel but the oversized AUTHOR is reflected [R].
- The AUTHOR echo starts at reply +0xc8 (24 bytes byte-identical to the request
  AUTHOR prefix). Kernel data begins at reply +0xe0 [R].
- Kernel pointers land at canonical reply-relative offsets +0x110, +0x138,
  +0x170 and +0x180 [R].

The site to use for the slide is reply +0x170. On boot A it held
`0xffffffff9012c310` (ISSUE_357 leaked-qwords table) [R]. Its low16 `c310`
matches `__stack_chk_guard` (see Section 5), and the same four low16 sites
(`3db7 / d910 / c310 / 8650`) reproduce on 14.10 pid 217 and across all five
reported 14.00 boots, differing only by a uniform per-boot slide (ISSUE_357
comparison and per-boot table) [M] 14.10 / [R] 14.00.

Worked slide derivation (base-independent, the robust method):

```
leaked  = reply[+0x170]                 = 0xffffffff9012c310   (boot A) [R]
guard   = __stack_chk_guard unslid (14.22) = 0xffffffff83b5c310  (findings/kernel/verified_offsets_14.22.md L246) [I]
slide   = leaked - guard                = 0x0c5d0000
kbase   = 0xffffffff80210000 + slide    = 0xffffffff8c7e0000
```

The `0x0c5d0000` result equals the slide sanechkin79 published for boot A
(ISSUE_357 boot-A note), which is the internal-consistency check that the
derivation is sound [R].

Warning on reply +0x180. Its low16 `8650` matches the `retStatic` carryover
anchor (Section 5), but ISSUE_357 records it as off by `-0x80000` against
MotoSquid's expected RVA and flags it "not a standalone anchor". Do NOT derive a
slide from +0x180 alone. Use +0x170 (guard) as the primary anchor and treat +0x180
as a cross-check only [R].

### 2b. Why the older 892-byte recipe returned route data with NO kernel pointers

Before the `0x1f0/0x41` layout was found, the recipe wrote an 892-byte RTM_GET
with an oversized AUTHOR but a NORMAL-sized DST. On live 14.00 and 14.10 it
produced a clean, short reply with route data only and zero kernel pointers:

- The reply came back at about 200 to 272 bytes with `rtm_addrs = 0x07` or `0x37`
  (DST/GATEWAY/NETMASK), gateway `203.0.113.10`, interface name `"wlan"`, and no
  `0xffffffff8...` value anywhere (findings/state/STATUS.md 2026-12-04 "KASLR via AUTHOR
  reflection NOT working"; findings/kernel/af_route_leak_status.md empirical result;
  findings/state/DISCOVERIES.md L36) [M].
- Root cause: `RTM_GET` REBUILDS the reply from the matched route's own
  addresses. The oversized AUTHOR in the request is parsed by `rt_xaddrs` and then
  DISCARDED. Without the oversized DST to run the copy long, nothing reflects the
  AUTHOR region, so there is nothing past the rebuilt addresses to leak
  (findings/kernel/af_route_leak_status.md "Why the documented recipe can't work as written";
  findings/state/DISCOVERIES.md L24) [M].

This is why STATUS.md once recorded AUTHOR reflection as "DEAD on 14.00". That
verdict is narrowed, not refuted: it holds for the layouts probed on 2026-12-04
and 2026-12-07 (including the plain `sa_len=255` write that returned -1), but it
does NOT cover the `0x1f0/0x41` layout, which is raw-byte-backed on 14.00 for one
boot at grade S (findings/state/STATUS.md L16/L363 narrowing; findings/state/DISCOVERIES.md L37; ISSUE_357
"Bottom line") [R]. Narrow the rule to the recipe, not to the technique.

Also distinct from CVE-2026-3038 (the PF_ROUTE stack overflow), which is a
separate write-path bug and is patched on 14.00 - `write()` with a plain
oversized sockaddr returns -1 (findings/state/DISCOVERIES.md L91; findings/kernel/af_route_leak_status.md
update header) [M]. The AUTHOR over-read is a read-only disclosure, not that
overflow.

---

## 3. The fault-code presence oracle (14.10, base not content)

A second, independent way to locate the kernel base that does NOT read kernel
memory at all. It only tells you whether a probed address is MAPPED.

- Mechanism: `thr_create(430)` plus SIGSEGV page-fault probing. For each candidate
  base the probe faults on a kernel-range load and reads back the fault status,
  which distinguishes mapped from not-mapped (findings/kernel/FAULT_CODE_ORACLE_14_10.md via PR
  #191; findings/state/DISCOVERIES.md L105; findings/state/STATUS.md 2026-12-05 "Kernel R/W gap audit") [R].
- Cost and scope: about 33 seconds, roughly a 98 MB search image, on tested 14.10
  Lua-loader boots (findings/state/DISCOVERIES.md L105) [R].
- What it returns: PRESENCE (base alignment), not CONTENT. Kernel-address loads
  faulted and left the readback sentinel intact, so no kernel bytes were disclosed
  (findings/state/STATUS.md 2026-12-05 "A known image base ... is a fault-code presence oracle,
  not kernel memory access") [R].
- 14.00 status: its operation has NOT been demonstrated in this 14.00 WebKit chain
  (findings/state/DISCOVERIES.md L105) [R]. It is a 14.10 result that has not been reproduced on
  14.00 here.

Use the oracle when you need base alignment and the AF_ROUTE leak is unavailable;
use AF_ROUTE when you need an actual slide value cheaply. Neither reads kernel
memory.

---

## 4. kinfo_proc pointer fields gated by sub_807ADEE0

`kinfo_proc` (FreeBSD process info, MIB `{1, 14, 8, 0}` on this build) contains
12+ kernel pointer fields (`ki_paddr` at +0x10, `ki_addr` +0x18, `ki_fd` +0x30,
`ki_vmspace` +0x38, `ki_wchan` +0x40, `ki_kstack` +0x388, `ki_tdaddr` +0x398).
Any surviving pointer would be a kernel heap address and would defeat KASLR for
heap-anchored work without the AF_ROUTE leak (findings/state/DISCOVERIES.md L99) [I].

They are scrubbed for sandboxed callers. From 14.22 decompilation of
`fill_kinfo_proc` (findings/state/DISCOVERIES.md L127; findings/state/STATUS.md 2026-12-07 IDA results):

- `fill_kinfo_proc` zeroes 5 kernel pointer fields (proc +2576 / +848 / +832 /
  +72 / +512) when the caller is unprivileged [I].
- The gate is `sub_80812030() != 0 && sub_80475518(cred) != 0` (both must pass) [I].
- `sub_80812030` resolves to `sub_807ADEE0() == 1`, and `sub_807ADEE0` is
  `return 0;` hardcoded on retail (findings/state/STATUS.md 2026-12-07 "sub_807ADEE0 (QA gate) =
  return 0 hardcoded"; findings/state/DISCOVERIES.md L117) [I].

So on a sandboxed WebContent process the pointer fields are always 0 and give no
leak. This matches the live result that `KERN_PROC_FILEDESC (33)` and the other
`kern.proc.*` nodes come back all zeros (findings/state/DISCOVERIES.md L82; findings/state/STATUS.md 2026-12-05)
[M]. The earlier blanket "NO kernel pointers" claim was from a scan that only
looked for `0xffffffff8x` values and is formally UNVERIFIED for the non-text
pointer fields (findings/state/STATUS.md 2026-12-07 key finding 5), but the gate decompilation
explains why the fields are dead for us regardless. The fix is to flip
`sub_807ADEE0` (Section 6), which is only possible AFTER kernel R/W exists.

Caution: these are 14.22 static facts. The gate addresses and the field offsets
are carryover [I] until a live 14.00 anchor confirms them.

---

## 5. From slide to absolute address: the 14.22 RVA table plus carryover

Once you have the slide (Section 2), every live address is one add. The robust
form adds the slide to an absolute UNSLID address, which is base-independent and
sidesteps the base-convention trap in Section 0:

```
slid_address = unslid_address_14.22 + slide
```

### Anchor and globals (unslid, 14.22)

| Symbol | Unslid VA (14.22) | Source | Grade |
|---|---|---|---|
| `__stack_chk_guard` (slide anchor) | `0xffffffff83b5c310` | findings/kernel/verified_offsets_14.22.md L246 | [I] |
| `prison0` | `0xffffffff82e36fe0` | findings/kernel/verified_offsets_14.22.md L234; findings/kernel/kaslr_defeat_strategy.md L12 | [I] |
| `rootvnode` | `0xffffffff8404b510` | findings/kernel/verified_offsets_14.22.md L235; findings/kernel/kaslr_defeat_strategy.md L13 | [I] |
| `pidhashtbl` | `0xffffffff837c9e38` | findings/kernel/verified_offsets_14.22.md L236; findings/kernel/kaslr_defeat_strategy.md L14 | [I] |
| `pidhash_mask` | `0xffffffff837c9e30` | findings/kernel/verified_offsets_14.22.md L237 | [I] |
| `allproc` | `0xffffffff837c9ea0` | findings/kernel/verified_offsets_14.22.md L242; findings/kernel/kaslr_defeat_strategy.md L15 | [I] |
| `set_rootvnode` (named fn) | `0xffffffff80ebbc30` | symbols_named_14.22.csv | [I] |

### The same globals as RVAs from the text base (for tooling that wants RVAs)

findings/kernel/kaslr_defeat_strategy.md L10-L15 lists these RVAs against text base
`0xffffffff80210000`:

| Symbol | RVA (as stated in kaslr_defeat_strategy.md) | Note |
|---|---|---|
| `prison0` | `0x2C26FE0` | matches direct subtraction `0x82e36fe0 - 0x80210000` |
| `rootvnode` | `0x1E3B510` | DISCREPANCY: direct subtraction `0x8404b510 - 0x80210000` gives `0x3E3B510`. The doc's stated RVA does not match its own two addresses. Re-derive before use; prefer the absolute-VA-plus-slide form above. |
| `pidhashtbl` | `0x15B9E38` | matches subtraction `0x837c9e38 - 0x80210000` |
| `allproc` | `0x15B9EA0` | matches subtraction `0x837c9ea0 - 0x80210000` |

The rootvnode row is exactly why this guide derives from absolute unslid VAs: the
VA `0xffffffff8404b510` is consistent across two source docs, but the pre-computed
RVA in one of them is not. Trust the VA, not the stale subtraction.

### Carryover anchor

- `retStatic = 0x868650` (findings/state/STATE.md via findings/state/DISCOVERIES.md L211) is an alternate KASLR
  derivation offset [I]. Its low16 `8650` shows up at AF_ROUTE reply +0x180, but
  that site is off by `-0x80000` and is not a standalone anchor (Section 2a;
  ISSUE_357). Use it only as a cross-check.

### Worked example (boot A slide `0x0c5d0000` from Section 2)

```
slide          = 0x0c5d0000
kbase (text)   = 0xffffffff80210000 + slide = 0xffffffff8c7e0000
prison0        = 0xffffffff82e36fe0 + slide = 0xffffffff8f406fe0
rootvnode      = 0xffffffff8404b510 + slide = 0xffffffff9061b510
pidhashtbl     = 0xffffffff837c9e38 + slide = 0xffffffff8fd99e38
allproc        = 0xffffffff837c9ea0 + slide = 0xffffffff8fd99ea0
```

From there the PID hash walk reaches our own proc: bucket
`pidhashtbl + (pid & pidhash_mask) * 8`, follow `p_hash_next` at proc +0xC0,
match `p_pid` at proc +0xBC (findings/kernel/verified_offsets_14.22.md "PID hash lookup
algorithm") [I]. ucred is at proc +0x40, filedesc at proc +0x48
(findings/kernel/verified_offsets_14.22.md L88-L89) [I]. That is the start of the jailbreak write
plan - but it needs a kernel WRITE primitive that does not exist yet on this
target.

CARRYOVER WARNING. Every unslid VA and RVA in this section is a 14.22 value. The
14.00 kernel is encrypted and has not been diffed. Struct field offsets are
expected to be stable across 14.xx (findings/state/STATUS.md 2026-11-29 reasoning), but GLOBAL
addresses will differ on 14.00. Treat all of Section 5 as [I] carryover until a
live 14.00 read confirms a global at its predicted slid address.

---

## 6. Gate patches and the qa_flags candidate (post-R/W only)

These are the writes you would make AFTER a kernel R/W primitive exists, to open
the gated surface. They are listed here because their TARGETS are addresses, and
targeting them needs the slide from Section 2 plus the table from Section 5. None
of this is reachable today - there is no validated 14.00 kernel write
(findings/state/STATUS.md 2026-12-04 "Debug Settings remains an objective").

### Dev-mode gate: sub_80D2F990

- Behavior: `return 0;` hardcoded on retail. It gates `kldstat (308)`,
  `kldsym (337)`, `kldfind (306)`, `kldnext (307)` to ENOSYS, which kills them as
  KASLR leaks (findings/state/DISCOVERIES.md L109, L112) [I].
- Patch: overwrite the function prologue with the 6 bytes `B8 01 00 00 00 C3`
  (`mov eax, 1 ; ret`) so it returns 1 (findings/state/DISCOVERIES.md L112) [I].
- Target address: `sub_80D2F990` = unslid `0xffffffff80d2f990`; slid =
  `0xffffffff80d2f990 + slide`.

### kinfo_proc / QA gate: sub_807ADEE0

- Behavior: `return 0;` hardcoded. While 0, `fill_kinfo_proc` scrubs the kernel
  pointer fields from Section 4 for unprivileged callers (findings/state/STATUS.md 2026-12-07;
  findings/state/DISCOVERIES.md L117) [I].
- Patch: same 6 bytes `B8 01 00 00 00 C3` after R/W. Flipping it unlocks the
  kinfo_proc kernel pointers and likely other QA features (findings/state/DISCOVERIES.md L117) [I].
- Target address: `sub_807ADEE0` = unslid `0xffffffff807adee0`; slid =
  `0xffffffff807adee0 + slide`.

Note: after the standard ucred patch (`sceCaps[0] = -1`, `sceCaps[1] = -1`), the
rcmgr sysctl checks pass automatically (`sub_80811680` reads caps0 bit 62,
`sub_80811D00` reads caps1 last byte bit 0) (findings/state/DISCOVERIES.md L114-L116) [I]. The
two `return 0;` gates above are separate from the ucred bits and must be byte-
patched in the image.

### qa_flags candidate

- Published candidate (ps5-payload-dev SDK shared 0x1400/0x1410 cases):
  `TEXT_BASE = DATA_BASE - 0xCE0000`, `SECURITY_FLAGS = DATA_BASE + 0xDA4064`,
  giving `security_flags = TEXT_BASE + 0x1A84064`, `qa_flags = TEXT_BASE +
  0x1A84088`, `target_id = TEXT_BASE + 0x1A8406D` (findings/state/STATUS.md 2026-12-05 "14.00
  menu flag offset candidate"; findings/state/DISCOVERIES.md L65) [R]/[I].
- This resolves the PUBLISHED OFFSET CANDIDATE only. It is not a runtime address,
  not a confirmed bit meaning, and not a demonstrated write. The bit semantics
  even disagree between references: the public 14.10 guide names QA byte +0 bit 0,
  while the 14.22 rcmgr handler checks QA byte +2 bit 0 after a security-flags
  byte-bit-2 check (findings/state/DISCOVERIES.md L66; findings/state/STATUS.md 2026-12-05) [I].
- Before any write to this flag you still need: a validated per-boot kernel base,
  a controlled kernel read AND write, and an original-byte read-back check. No
  live 14.00 write has been attempted (findings/state/STATUS.md 2026-12-05) [M negative].

---

## Bottom line

- The AF_ROUTE RTA_AUTHOR `0x1f0/0x41` over-read is the working KASLR primitive:
  read reply +0x170, subtract `__stack_chk_guard` unslid `0xffffffff83b5c310`,
  add the result to any 14.22 unslid address. It is [R] on 14.00 (raw-byte-backed,
  boot A, grade S) and [M] on 14.10 (pid 217).
- The fault-code oracle is a 14.10 PRESENCE locator, not a reader, and is
  unreproduced on 14.00.
- `kinfo_proc` pointer fields are gated dead by `sub_807ADEE0` for sandboxed
  callers.
- Slide-to-absolute is a single add against the 14.22 table; trust absolute VAs
  over pre-computed RVAs (the rootvnode RVA in one source is arithmetically wrong).
- The gate patches and qa_flags are post-R/W actions. They are documented here as
  targets, not as capabilities.

ALL of this is leaks and derivation. Kernel read/write remains unproven on this
target, and every 14.00 global address is 14.22 carryover [I] until a live 14.00
anchor validates it. The 14.00 kernel is encrypted, so no measured 14.00 binary
diff exists.