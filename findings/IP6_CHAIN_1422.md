# ip6_input chain (pre-dispatch header walk) — byte-level audit (14.22, KIMUNAKI_PS5_kernel_1422.elf)

Scope: everything an IPv6 packet traverses in kernel *before* per-protocol
dispatch, from netisr entry through hop-by-hop / routing / destination option
processing, plus the dispatch loop that re-enters those handlers, plus re-entry
analysis for proto 41/43/60/50/51. Companion audits: `frag6-input-1422.md`
(proto 44), `icmp6-nd-input-1422.md` (proto 58). Done 2026-12-03.

## Method and its limits

- Image is stripped; every name below is assigned from structure, not symbols.
  All quotes are linear-disassembly output at the stated VA; VA = `0xffffffff80200000 + file offset`
  inside the first LOAD segment.
  Indirect targets are E9 thunks resolved as `thunk+5+rel32`.
- No `ip6_input:`/`hopopts` string literals exist in the image (only `'ip6_output'`
  at 0xffffffff81594021, sitting in an unrelated string pool). Identity evidence is
  therefore structural and is listed per function; the decisive anchors are called out.
- `ip6_protox` is a 256-byte table in BSS (0xffffffff83d86d90, zeroed on disk), so
  dispatch targets cannot be read statically. They are re-derived from the static
  protosw record table plus Sony's own init loops, both quoted below — this is an
  inference from boot-time-initialized data, flagged as such.
- Stat counters are `gs:`-relative with no names; failure rows quote the counter's
  RIP-relative pair instead of a name.
- `callers.py`'s start heuristic fails on some of these functions (it printed a
  garbage `start` for icmp6_error and 0xffffffff8083dea0); caller sets were taken
  from a raw E8/E9 rel32 scan instead.
- FreeBSD 11.1 reference semantics read from release/11.1.0 sources
  (`sys/netinet6/ip6_input.c`, `in6_proto.c`, `route6.c`, `dest6.c` at the 11.1 revision) — used
  only for comparison; every Sony-specific claim
  below is an image quote.
- Limits: no hardware runs; everything is static reading of the 14.22 image. CFI
  and stack-canary gadgets were only located, not exercised. The output-path
  (`ip6_output`) reuse of the hopopts parser is noted but its sockopt source
  validation is outside this audit's chain.

## 1. Anchoring evidence and helper identities

`ip6_input = 0xffffffff80ad95a0`. Decisive evidence, in order of strength:

1. The netisr registration struct at 0xffffffff8278b738: `+0x00` → string `"ip6"`
   (0xffffffff815e1012), `+0x08` → thunk 0xffffffff8046bc78, which is a bare
   `jmp 0xffffffff80ad95a0`. This is the IPv6 packet entry point.
2. Prologue locals match FreeBSD's ip6_input frame exactly (kdis @ 0xffffffff80ad95a0):
   `mov [rbp-0x48], rdi` (m), `mov dword [rbp-0x50], 0xffffffff` (rtalert = -1),
   `mov dword [rbp-0x54], 0x28` (off = sizeof(ip6_hdr)); canary at [rbp-0x30].
3. Version-nibble gate at 0xffffffff80ad9955-0xffffffff80ad9961:
   `mov r14,[rdi+0x10]` (m_data) / `movzx eax,byte [r14]` / `and al,0xf0` /
   `cmp al,0x60` / `jne 0xffffffff80ad9a3a` (stat + drop).
4. `movbe ax,[r14+4]` (ntohs ip6_plen) + trim with 0x28 constants, v4-mapped
   source/destination drops, the nest-limited dispatch loop over the protosw
   table, and the HBH special case — all quoted in §3–§5.

| Function (named per FreeBSD 11.1) | VA | Anchor evidence |
|---|---|---|
| ip6_input | 0xffffffff80ad95a0 | netisr "ip6" handler thunk 0xffffffff8046bc78; frame locals; version gate; dispatch loop |
| ip6_init | 0xffffffff80ad9370 | sysctl setup, pffindproto-family call, both protox fill loops (§2) |
| ip6_hopopts_input (wrapper; FreeBSD ip6_input_hbh) | 0xffffffff80ad9ff0 | single caller is ip6_input's nxt==0 branch 0xffffffff80ad9dc2; two m_pullups; tail sets *nxtp from [m_data+0x28] |
| ip6_process_hopopts | 0xffffffff80ada180 | callers: wrapper 0xffffffff80ada099 and ip6_output 0xffffffff8083ef91; PAD/RTALERT/JUMBO semantics §4 |
| ip6_unknown_opt | 0xffffffff80ada3f0 | callers: hopopts 0xffffffff80ada28b, dest6 0xffffffff80c46e52; jump table on top 2 bits of option type |
| dest6_input | 0xffffffff80c46d80 | protosw record idx 6 (proto 60); option walk with ip6_unknown_opt |
| route6_input | 0xffffffff80ead910 | protosw record idx 7 (proto 43); segleft-only logic, no type processing (§8) |
| frag6_input | 0xffffffff80659ef0 | record idx 8; audited in frag6-input-1422.md |
| icmp6_input | 0xffffffff80a61a30 | record idx 5; audited in icmp6-nd-input-1422.md |
| udp6_input (UDP+UDPLite) | 0xffffffff80649cb0 | records idx 1 and 3 share it; `cmp r12d,0x88` UDPLite branch inside |
| tcp6_input | 0xffffffff809e7a10 | records idx 2 and 10 |
| rip6_input | 0xffffffff80d6b970 | records idx 4 (RAW) and 19 (raw wildcard default) |
| icmp6_error | 0xffffffff80a61080 | (rdi=m, esi=type, edx=code, ecx=off); frees m |
| m_pullup | 0xffffffff80c2bec0 | all ext-header handlers call it |
| m_adj | 0xffffffff80c2bdd0 | ip6_input trim path |
| m_freem | 0xffffffff806336f0 | all bad paths |
| pffindproto-family | 0xffffffff80a8b010 | (family, proto, type) domain walker, 0x60-stride records |
| ip6_output (out of chain, noted) | 0xffffffff8083dea0 | exthdr copies, MTU 0x500 checks, jumbo-option insert at 0xffffffff8083e411 (`mov word [r14+2],0x4c2`), reuses ip6_process_hopopts |

## 2. Dispatch tables (the task's step 1, corrected)

The protosw record table for the IPv6 domain sits at **0xffffffff827939c0**
(0x60-byte records; tag at +0x10 = {u_short pr_protocol, u_char flags at byte 2};
pr_input thunk at +0x18; the inet6domain struct at 0xffffffff82794140
(dom_protosw@+0x30 = 0xffffffff827939c0, dom_protoswNPROTOSW@+0x38 = 0xffffffff82794140,
i.e. exactly 20 records):

| idx | proto (tag) | flags | pr_input resolves to |
|---|---|---|---|
| 0 | 41 | 3 | **NULL** |
| 1 | 17 UDP | 0x30 | udp6_input 0xffffffff80649cb0 |
| 2 | 6 TCP | 0x0c | tcp6_input 0xffffffff809e7a10 |
| 3 | 136 UDPLite | 3 | udp6_input (shared, FreeBSD 11.1 style) |
| 4 | 255 RAW | 3 | rip6_input 0xffffffff80d6b970 |
| 5 | 58 ICMPv6 | 0x43 | icmp6_input 0xffffffff80a61a30 |
| 6 | 60 DSTOPTS | 3 | dest6_input 0xffffffff80c46d80 |
| 7 | 43 ROUTING | 3 | route6_input 0xffffffff80ead910 |
| 8 | 44 FRAG | 3 | frag6_input 0xffffffff80659ef0 |
| 9 | **0** | 3 | **udp6_input** (0xffffffff80473170 thunk) |
| 10 | 6 (flags 0x2c) | 0x2c | tcp6_input (second stream-family record) |
| 11–18 | 32767 | — | PROTO_SPACER, NULL |
| 19 | 0 (raw wildcard) | 3 | rip6_input |

Correction to the task premise: the record whose leading tag qword has
low16 == 0 is idx 9, and its pr_input is **udp6_input, not a hopopts handler**
— it shares the UDP record's thunk 0xffffffff80473170 → 0xffffffff80649cb0
(`cmp r12d,0x88` UDPLite branch at 0xffffffff80649d5c, dst-port-0 reject at
0xffffffff80649d28, `movbe ax,[rbx+4]` plen). Sony handles HOPOPTS by an inline
special case in ip6_input *before* the dispatch loop (§3), exactly like FreeBSD
11.1's `ip6_input_hbh`. The idx-9 record is unreachable from packet dispatch:
`ip6_init` skips records with `pr_protocol == 0` when building ip6_protox
(quote below), so idx 9 is a socket-layer entry only.

ip6_protox = 256-byte BSS table at 0xffffffff83d86d90. Sony's init
(0xffffffff80ad9370, the "ip6_init" region) fills it in two loops:

- Default fill (0xffffffff80ad94a0-0xffffffff80ad94fd): args
  `mov edi,0x1c` (AF_INET6) / `mov esi,0xff` (IPPROTO_RAW) / `mov edx,3`
  (SOCK_RAW) → `call 0xffffffff80a8b010` (pffindproto-family walker); then
  `sub eax, dword [0xffffffff81c95488]` (the global holds 0xffffffff827939c0,
  verified) / `shr eax,5` / `imul ecx,eax,-0x55` — the /32·171 mod 256 arithmetic
  collapses to `(pr - inet6sw)/0x60`, i.e. **default = idx 4 (RAW, rip6_input)**;
  then the fill loop `0xffffffff80ad94f0: mov byte [rdx+rax],cl` /
  `inc rdx` / `cmp rdx,0x100` / `jne`.
- Per-record install (0xffffffff80ad9506-0xffffffff80ad9560): walks
  dom_protosw..dom_protoswNPROTOSW; guard `cmp dword [rdi],0x1c`
  (dom_family == AF_INET6), `movzx edi,word [rcx+0x10]` (pr_protocol),
  `test edi,edi; je skip` (proto 0 skipped — this is what keeps idx 9 and 19 out),
  `cmp edi,0xff; je skip` (RAW itself skipped), `cmp di,0xff; jg skip`, then
  `0xffffffff80ad955c: mov byte [rdi+rax],r8b` installs the record index.

So the byte-index mapping (runtime-inferred, not read from disk):
`nxt 17/136 → udp6, 6 → tcp6, 43 → route6, 44 → frag6, 58 → icmp6, 60 → dest6`;
`41 → idx 0 (pr_input NULL)`; **everything else — including 0, 50, 51, 59 and all
unknowns — → idx 4 rip6_input**, FreeBSD 11.1's exact default semantics.

## 3. ip6_input: header checks, trim, HBH special case (CLEAN)

- plen read `movbe ax, word [r14+4]` at 0xffffffff80ad9cdb → [rbp-0x4c];
  ip6_nxt `movzx eax, byte [r14+6]` at 0xffffffff80ad9ce8; `test eax,eax` →
  nxt==0 jumps to the HBH special case at 0xffffffff80ad9dae; otherwise
  nxt → [rbp-0x58] and the rtalert != -1 path ORs m_flags bit 0x8000000
  (0xffffffff80ad9cf8-0xffffffff80ad9d02).
- Trim (0xffffffff80ad9d10-0xffffffff80ad9dd2): rcx = m_pkthdr.len [m+0x30];
  `(len - 0x28) < plen` → tooshort stat → bad; else if `plen + 0x28 < pkthdr.len`:
  single-mbuf case writes `m_len = m_pkthdr.len = plen+0x28` directly
  (0xffffffff80ad9d9f-0xffffffff80ad9da9), chain case `m_adj(m, esi-ecx)` at
  0xffffffff80ad9dd0-0xffffffff80ad9dd2. Both lengths derive from the
  bounds-checked plen; 32-bit locals on a ≥40-byte packet cannot wrap
  (pkthdr.len ≤ 2^32-1, arithmetic on 64-bit registers).
- v4-mapped source and destination ([m_data+8..0x13], [m_data+0x18..0x23]
  all-zero prefix + 0xffff0000) → stat bad (0xffffffff80ad9dd7-0xffffffff80ad9e35).
- HBH special case at 0xffffffff80ad9dae-0xffffffff80ad9dc9: lea of
  (&mp, &plen, &rtalert, &off, &nxt) then `call 0xffffffff80ad9ff0`
  (0xffffffff80ad9dc2); `test eax,eax; jne 0xffffffff80ad9d74` — on failure the
  wrapper has already NULLed *mp, so the exit does not double-free; on success
  it jumps back to 0xffffffff80ad9cf8 so the **trim re-runs after a possible
  jumbo plen rewrite** (FreeBSD hbhcheck flow, and the reason a 4 GB jumbo plen
  is still bounded by the real chain length).
- The "not ours" forwarding tail (indirect `call rbx` at 0xffffffff80ad9fa9,
  CFI-gated) runs only when the packet is not for this host, before the
  extension-header walk — forwarded packets never traverse the chain, and
  ip6_forward itself is outside this audit's scope.

## 4. ip6_hopopts_input wrapper 0xffffffff80ad9ff0 (CLEAN)

- pullup#1 (0xffffffff80ada01c-0xffffffff80ada030): `lea rsi,[r13+2]`
  (off+2); `cmp rsi, [m+0x18]` (m_len); `jbe` skip; else `m_pullup(m, off+2)`;
  NULL → stat → `*mp=0`, ret 1. m, m_data reloaded from the new mbuf
  (0xffffffff80ada036-0xffffffff80ada040) — no stale-pointer reuse.
- hbhlen = len*8+8 (`r15d = [m_data+off+1]`, `r12d = off+len*8+8`,
  0xffffffff80ada057); pullup#2 only if `m_len < r12d` (`cmp ecx,r12d; jge skip`
  at 0xffffffff80ada05f) → `m_pullup(m, r12d)`, NULL → stat fail
  (0xffffffff80ada0e3). Both pulls are bounded by the requested
  (len+1)*8 region and both results are checked; m/m_data refreshed again
  (0xffffffff80ada071-0xffffffff80ada078).
- Option region handed to the parser: `shl r15d,3; or r15d,6`
  (= len*8+6, exactly the (len+1)*8 minus the 2-byte header) then
  `call 0xffffffff80ada180` with (m, m_data+off+2, len*8+6, &rtalert, &plen)
  at 0xffffffff80ada080-0xffffffff80ada099. **Zero-length rule**: len==0 →
  region 6 bytes, pullup off+8, walk terminates. **len==255**: region 2046,
  pullup off+2048; if the chain is short, m_pullup returns NULL and the
  packet is dropped — no read past the chain.
- ret<0 (`js 0xffffffff80ada09e`) → `*mp=0`, ret 1; the parser freed m itself.
- Success: `*offp = r12d` (off+hbhlen) at 0xffffffff80ada0a2-0x80ada0a6;
  `*mp = m`; `*nxtp = byte [m_data+0x28]` (hbh->ip6h_nxt) at 0xffffffff80ada0bd —
  it hardcodes off==40, which is sound because the only caller is the
  first-header special case (callers verified: 0xffffffff80ad9dc2 is the sole
  call site).
- Jumbo-mandatory check (0xffffffff80ada0b0-0xffffffff80ada177): if
  `ip6_plen == 0` (word [m_data+4]) **and** the parser produced no plen
  (`*plenp == 0`), stat + `icmp6_error(m, 4, 0, 4)` — ecx=4 is offsetof(ip6_plen)
  — at 0xffffffff80ada177, then `*mp=0`, ret 1. Identical to FreeBSD 11.1's
  "jumbo payload option must be included" check.

## 5. ip6_process_hopopts 0xffffffff80ada180 (CLEAN)

Loop invariant: `r12d` = bytes remaining; `[opt]` is read only under
`test r12d,r12d; jle done(0xffffffff80ada2d9)` — the option byte is never read
past the m_pullup'd region. Region size comes from the checked hbhlen.

- PAD1 (type 0): optlen 1 (0xffffffff80ada1be).
- PADN (type 1): remaining==1 → stat+m_freem+ret -1 (0xffffffff80ada30b);
  otherwise optlen = opt[1]+2 (0xffffffff80ada299). Not bounded against
  remaining (remaining can go negative) — same leniency as FreeBSD 11.1; the
  loop's `jle` still exits before any read, so this is a semantics quirk, not
  a memory defect.
- Router Alert (0x05): requires remaining > 3 (`cmp r12d,3; jbe bad`
  0xffffffff80ada2a5) and opt[1]==2 (`jne 0xffffffff80ada2e7` →
  `icmp6_error(m,4,0,(opt-opthead)+0x2b)`); value via 2-byte bcopy + movbe
  (0xffffffff80ada2bb-0xffffffff80ada2cd); optlen 4.
- Jumbo (0xC2): requires remaining > 5 (`cmp r12d,5; jbe` stat+freem
  0xffffffff80ada33b), opt[1]==4 (else icmp6_error off+0x2b),
  `ip6_plen == 0` (`cmp word [m_data+4],0; jne 0xffffffff80ada35b` →
  icmp6_error(m,4,0,(opt-opthead)+0x2a) at 0xffffffff80ada36c-0xffffffff80ada3bc),
  `*plenp == 0` (second jumbo → icmp6_error off+0x2c), then bcopy4+bswap and
  **`cmp 0xffff; jbe` → icmp6_error(m,4,0,(opt-opthead)+0x2c)**
  (0xffffffff80ada392-0xffffffff80ada3bc): jumboplen must be ≥ 0x10000; exactly
  0xFFFF is rejected. Accept stores `*plenp = jumboplen`, optlen 6
  (0xffffffff80ada264-0xffffffff80ada26d). Boundary handling matches FreeBSD
  11.1 exactly; the 0x10000 plen is then re-checked against the real chain by
  the re-run trim (§3).
- Unknown option: remaining==1 → stat+m_freem (0xffffffff80ada323);
  otherwise erroff=(opt-opthead)+0x2a and
  `ip6_unknown_opt(opt, m, erroff)` at 0xffffffff80ada28b; ret<0 → ret -1;
  else optlen = ret+2.
- All bad exits either m_freem(m) or icmp6_error(m,...) (both free m) and the
  wrapper then NULLs *mp — no double free, no use-after-free.

## 6. ip6_unknown_opt 0xffffffff80ada3f0 (CLEAN)

Jump table on the top 2 bits of opt[0] (table at rip+0xf646b4):
SKIP(00) → returns opt[1]; FORCEICMP(01) → `icmp6_error(m,4,2,erroff)` at
0xffffffff80ada435, ret -1; DISCARD(10)/ICMP(11) → multicast or
m_flags 0x30 check (`cmp byte [m_data+0x18],0xff` at 0xffffffff80ada456) →
m_freem, else icmp6_error, ret -1. FreeBSD-identical; all exits free exactly once.

## 7. dest6_input 0xffffffff80c46d80 (CLEAN)

- pullup#1 off+2 (0xffffffff80c46da1-0xffffffff80c46db5; NULL → stat,
  `*mp=0`, ret 0x101); `ip6d_len = [m_data+off+1]`;
  `dstoptlen = off + len*8 + 8` (`lea r12d,[r13+r14*8+8]` at 0xffffffff80c46dcf);
  pullup#2 to the full (len+1)*8 (`cmp ecx,r12d; jge skip`; else m_pullup,
  NULL → stat 0xffffffff80c46eac → `*mp=0`, ret 0x101). m/m_data refreshed
  (0xffffffff80c46ded-0xffffffff80c46df0).
- Region size `shl r14d,3; or r14d,6` (= len*8+6) at 0xffffffff80c46df4;
  opt = m_data+off+2, opthead saved to [rbp-0x38].
- Walk: `[opt]` read only while remaining>0 (0xffffffff80c46e1d-0xffffffff80c46e20);
  PAD1 optlen 1; **non-PAD1 with remaining==1 → stat+m_freem+`*mp=0`+ret 0x101**
  (0xffffffff80c46e61-0xffffffff80c46e7a); **optlen=opt[1]+2 must be ≤
  remaining** (`cmp eax,r14d; ja` → same bad path) — this is the *bounded*
  form of the PADN rule, matching FreeBSD 11.1 dest6.c
  (`*(opt+1)+2 > dstoptlen` check).
- Unknown option → `ip6_unknown_opt(opt, m, opt-m_data low32)` at
  0xffffffff80c46e52 (erroff is the absolute offset — same value as hopopts'
  opthead-relative +0x2a since opthead = m_data+off+2); ret<0 → `*mp=0`,
  ret 0x101; else optlen = ret+2.
- Success: `*offp = off+dstoptlen` (0xffffffff80c46e81-0xffffffff80c46e85),
  `*mp = m`, return ip6d_nxt (byte [opthead]) (0xffffffff80c46e8f).
- No in-place rewrites of any option; the handler only reads.

## 8. route6_input 0xffffffff80ead910 (CLEAN — no source routing)

Full behavior is a two-way branch on ip6r_segleft only:

- pullup off+4 (0xffffffff80ead92e: `lea rsi,[r14+4]; cmp rsi,[m+0x18]; jbe
  skip`; else m_pullup at 0xffffffff80ead933; NULL → stat at
  0xffffffff80ead991 → `*mp=0`, ret 0x101). Only the 4-byte
  `struct ip6_rthdr` is ever pulled — the handler never touches bytes beyond
  nxt/len/type/segleft.
- `cmp byte [m_data+off+3], 0` (segleft, 0xffffffff80ead944):
  - segleft != 0 → stat + `icmp6_error(m, 4, 0, off+2)` (esi=4, edx=0,
    ecx=off+2 at 0xffffffff80ead95e-0xffffffff80ead970; off+2 is
    &rh->ip6r_type) → done, `*mp=0`, ret 0x101. **Every** routing header type
    with segleft != 0 is rejected — Sony compiles FreeBSD 11.1's
    default-only switch (post-RH0, RFC 5095) into a single branch. There is no
    type-0 address swap, no MIPv6 type-2 processing, no in-place rewrite.
  - segleft == 0 → skip: `rhlen = off + len*8 + 8` (`movzx ecx,[m_data+off+1]`;
    `lea ecx,[rdx+rcx*8+8]`; `mov [r15],ecx` at 0xffffffff80ead977-0xffffffff80ead984),
    `*mp = m`, return nxt (byte [m_data+off]). The skipped bytes are never read;
    the next loop iteration's `pkthdr.len < off` check bounds the advance.

## 9. Dispatch loop and re-entry (CLEAN)

- Loop head 0xffffffff80ad9e66: `eax = [rbp-0x58]` (nxt);
  `cmp eax,0x101; je exit` — Sony's IPPROTO_DONE sentinel is **257**, so a
  header claiming nxt=59 cannot forge loop termination.
- **Nest limit: `mov r14d,0x10` at 0xffffffff80ad9e74, `dec r14d; je` →
  toomanyhdr stat → bad (0xffffffff80ad9f13). Depth bound = 16 headers.**
- Per iteration: m re-read from [rbp-0x48] (fresh after any handler swap);
  `cmp m_pkthdr.len, off; jl` → tooshort bad (0xffffffff80ad9f3d) — bounds
  every handler's `off` against the real chain; `cmp eax,0xff; ja` → bad
  (nxt must be a byte) at 0xffffffff80ad9e9f.
- Index: `movzx ecx, byte [rcx+rdx]` (protox[nxt], 0xffffffff80ad9eae, table
  0xffffffff83d86d90); record fetch `lea rcx,[rcx+rcx*2]; shl ecx,5;
  mov r13,[rdx+rcx+0x18]` (0xffffffff80ad9eb9-0xffffffff80ad9ec0, table base
  0xffffffff827939c0); **`test r13,r13; je` bad at 0xffffffff80ad9ec8 — a NULL
  pr_input drops.** Record idx 0 (proto 41, pr_input NULL) is installed for
  nxt 41 by the init loop, so **IPv6-in-IPv6 re-entry is impossible at the
  dispatch level: proto 41 packets are dropped here.**
- CFI on r13 (sub/ror 3 vs a thunk window, else warn via 0xffffffff80658740
  with the string at 0xffffffff80c8b7c0) — table is static, no attacker
  control; the warn path continues dispatch.
- `call r13` with (rdi=&mp, rsi=&off, edx=nxt) at 0xffffffff80ad9eea; loop
  until a handler returns 0x101.
- Re-entry proof: a full E8/E9/rel32 scan of the text finds exactly **one**
  reference to 0xffffffff80ad95a0 — the netisr thunk 0xffffffff8046bc78 —
  and no 64-bit literal pointers. Nothing in dest6/route6/frag6/icmp6/udp6
  calls ip6_input; the only "re-entry" into the walk is the loop itself,
  bounded at 16 and per-iteration length-checked. nxt 50/51 (ESP/AH) and every
  unknown nxt take the default index → rip6_input (raw delivery, drop when no
  raw socket); nxt 0 nested mid-chain (F4/F5 shapes, HBH not first) also goes
  to rip6_input — parsed as hopopts only when it is the first header.
- Output-path reuse (not a defect, noted for completeness): ip6_output
  0xffffffff8083dea0 calls ip6_process_hopopts at 0xffffffff8083ef91 on its own
  exthdr mbuf (opthead = hbh m_data+2, size len*8+6) with the head mbuf passed
  as `m` so the jumbo plen check reads the real ip6 header; it sets m_flags
  bit 0x2000000 and a temporary rcvif for the error paths and clears both
  after (0xffffffff8083ef5e-0xffffffff8083efb3). The option region it walks is
  the kernel copy made by the exthdr helper 0xffffffff8083fd30 (allocation and
  copy sized len*8+8, `cmp edx,0xe1` small/large split), so the walk is
  bounded; whether the *user-supplied* HBH sockopt buffer is length-validated
  before that copy is an ip6_ctloutput question outside this chain and stays U.

## 10. Jumbo and in-place-write checklist

- 0xFFFF/0x10000 boundary: jumbo plen ≤ 0xFFFF rejected with param-prob
  (0xffffffff80ada392); plen 0 requires HBH with a jumbo opt, else
  icmp6_error(m,4,0,4) (0xffffffff80ada177); accepted plen (≥0x10000, ≤4 GB)
  is immediately re-bounded by the re-run trim against m_pkthdr.len —
  tooshort drop if the chain is shorter, m_adj trim if longer.
- In-place writes into packet data: **none**. hopopts and dest6 only read
  options; route6 performs no address swap (no RH0 processing exists in the
  image); the trim writes only mbuf metadata (m_len/m_pkthdr.len) from the
  checked plen. frag6 was already audited clean (no extent merge, drop
  incoming overlap).

## 11. Verdict table

| Row | Item | Verdict |
|---|---|---|
| 1 | ip6_input entry: version gate, v4-mapped drops, plen trim | CLEAN |
| 2 | HBH special case + wrapper 0xffffffff80ad9ff0: pullups bounded (off+2, off+len*8+8), NULL-checked, pointers refreshed | CLEAN |
| 3 | ext-header length rule (len+1)<<3: len 0 and 255 terminate or pullup-fail; off bounded by pkthdr.len per iteration and nest 16 | CLEAN |
| 4 | ip6_process_hopopts option walk (PAD1/PADN/RTALERT/JUMBO/unknown) | CLEAN |
| 5 | ip6_unknown_opt type-bits dispatch | CLEAN |
| 6 | Jumbo 0xFFFF/0x10000 boundary and post-jumbo trim | CLEAN |
| 7 | dest6_input: pullups + bounded PADN + unknown-opt | CLEAN |
| 8 | route6_input: segleft-only, no type processing, no swap | CLEAN |
| 9 | Re-entry proto 41/43/60/50/51: 41 = NULL handler drop; 43/60 = audited handlers; 50/51 = raw default; no recursive ip6_input call anywhere in the image | CLEAN |
| 10 | Depth/loop bound: 16 headers + per-iteration length check + DONE sentinel 0x101 | CLEAN |
| 11 | Use of mbuf after a freeing m_pullup/icmp6_error: all bad exits NULL *mp before the caller can touch m; ip6_input re-frees only when *mp non-NULL | CLEAN |
| 12 | In-place packet writes in the chain | NONE EXIST |
| 13 | ip6_output reuse of ip6_process_hopopts: region is a kernel copy sized len*8+8 | CLEAN (sockopt source validation out of chain: U) |

Everything audited in this chain is clean. No defect rows, so no reachability
analysis is owed; every shape above is reachable from a plain AF_INET6/raw
socket on the wire, and each one terminates in a bounded drop, a param-prob
icmp6_error, or raw-socket delivery.

## 12. Self-check

16 of the quoted VAs were re-disassembled after the audit text was drafted and
matched the quotes verbatim, including: 0xffffffff80ad95a0 (prologue),
0xffffffff80ad9cdb, 0xffffffff80ad9dc2, 0xffffffff80ad9e74, 0xffffffff80ad9eae,
0xffffffff80ad9eb9, 0xffffffff80ad9ff0, 0xffffffff80ada177, 0xffffffff80ada180,
0xffffffff80ada3f0, 0xffffffff80c46d80, 0xffffffff80ead910, 0xffffffff80ead970,
0xffffffff8083ef91, 0xffffffff80ad94f0, 0xffffffff80ad955c.

## 13. What an audit cannot close (hardware-open shapes)

The historical IPv6 header shapes in `findings/ALL_PROBES.md` (sections B/C/E/F/H/I
of the exthdr fuzz suite) were never run on a console. The audit resolves their
*memory-safety* outcomes statically, but each remains open as a *behavioral*
probe because only hardware can confirm the console's observable response:

- B1–B7 (hop-by-hop): B2's oversized PadN and B6's unknown types terminate in
  gs-counter drops or icmp6_error param-prob (types 0x40/0xC0 classes) —
  hardware run would confirm *which* icmp6/error the console actually emits and
  whether the counters exist; an audit cannot.
- B5 jumbo 4GB: image says accept-then-tooshort-drop; hardware would confirm
  the drop vs. an emitted ICMPv6 (depends on the error-rate gates inside
  icmp6_error, which are runtime-count-dependent).
- C1–C6 (routing): every segleft!=0 shape provably hits one icmp6_error
  path — hardware run only confirms the on-wire ICMPv6 and stats.
- E1–E3 (dest opts), F1–F5 (chains), H1–H2 (nxt=59), I1–I2 (plen lies): the
  audit pins each to trim/drop/raw-default behavior; hardware run confirms the
  observable (e.g. whether a 16-deep chain logs toomanyhdr, whether
  HBH-not-first is silently raw-delivered when a raw socket exists).
- I3–I4 (version nibble): rejected at 0xffffffff80ad9955-0xffffffff80ad9961;
  hardware run would only confirm the stats counter increments.

An audit closes the question "is there a memory-safety bug in the pre-dispatch
IPv6 chain on 14.22" — answer, no. It cannot close "what does the console emit
for each shape", because the error paths depend on runtime state
(icmp6_error rate limiting, raw-socket presence, per-ifnet counters) that only a
live run observes.
