# tcp_input audit — PS5 kernel 14.22 (KIMUNAKI_PS5_kernel_1422.elf)

Audit of the TCP input path reachable from a remote peer: header-option
preparation, `tcp_dooptions` (SYN option parse), the SACK-block consumer,
MSS/window-scale clamps, segment-acceptance sequence arithmetic, and
RST/FIN handling with mbuf ownership.

---

## §0 Methods and limits

**Image.** `kerneldumps/KIMUNAKI_PS5_kernel_1422.elf`, stripped. Text VA
`0xffffffff80210000` at file `0x10000`; the practical mapping for every VA
quoted here is `fileoff = VA − 0xffffffff80200000`. All work was done with
`.local/kdis.py` (linear capstone) plus one saved linear listing of
`0xffffffff809e7b30 .. +0x9000` (`.local/tcpdis.txt`, 8805 lines) used for
paging; every load-bearing quote below was re-disassembled fresh from the
image as a self-check (§8). No symbols, no endbr64, 0x90 padding between
functions — that defeats automated "start" finders; all function extents
here were walked by hand from called/calling edges.

**What this audit is.** Static reading of one image. A row is CLEAN only
when the arithmetic that a remote peer controls is provably bounded in the
disassembly: no underflowed length reaches a copy, every option read stays
inside the bytes pulled up, every seq-number subtraction uses the signed
wrap idiom (`sub/cmp` + `js/jns/jl/jg`) or a 64-bit compare, and every
mbuf has exactly one consuming owner per segment.

**What this audit cannot decide.**
- Allocator state (uma zone health at the time of a `malloc`/`uma_zalloc`
  call, mbuf cluster pressure) — only the NULL checks are auditable.
- Race windows: concurrent same-4-tuple segments, lock ordering across the
  INP_INFO/INP locks, or soft-interrupt interleavings are invisible in a
  static read.
- The behavior of helpers whose identity stayed uncertain is carried as row
  **U**, not guessed (§8 table lists every one).
- Whether the *userland* on this console can actually open a TCP socket:
  the bench has proven a WebContent page can create AF_INET/AF_INET6
  SOCK_DGRAM sockets, bind UDP ports, and send/receive datagrams
  (p960/p962/p962b/p963), but a TCP `connect()` from the page was never
  attempted — **TCP reachability from the page is UNKNOWN**. The "wire
  shape injectable?" column below is therefore about *shape reachability
  in principle*, not about a demonstrated console path.

**Wire-injection reality check used throughout.** A normal TCP socket API
cannot emit malformed option encodings (the kernel's own SYN builder
emits well-formed MSS/wscale/TS/SACK-permitted). Every malformed shape
below (optlen 0/1, SACK length not multiple of 8, th_off < 5) is only
injectable with raw packet power: a raw socket, an L2/L3 injection
primitive, or a spoofing neighbor. On PS5 userland, raw sockets are not
obtainable from WebContent (no such syscall result on this bench), so
malformed-shape rows matter for *remote attackers on the network*, not
for the page-resident code-exec we hold.

---

## §1 Anchoring and helper identity

Thunk chain (established for this image earlier): protosw record for
protocol 6 at `0xffffffff82793a90` holds an E9 thunk at
`0xffffffff804733f0` whose target is `0xffffffff809e7a10`.

`0xffffffff809e7a10` is a stub:

```
0xffffffff809e7a10  push rbp
0xffffffff809e7a11  mov  rbp, rsp
0xffffffff809e7a14  xor  edx, edx
0xffffffff809e7a16  call 0xffffffff809e7a30
0xffffffff809e7a1b  mov  eax, 0x101          ; IPPROTO_DONE
0xffffffff809e7a20  pop  rbp
0xffffffff809e7a21  ret
```

`0xffffffff809e7a30` is an IPv6 pre-wrapper: `m_pullup(m, off0+0x14)`; an
in6-ifaddr lookup `0xffffffff80caa770(m_data+0x18 /* &ip6_dst */, 0)`; if
the ifa flags bit0 (anycast/local-special) is set → `icmp6_error(m,1,3,0x18)`
via `0xffffffff80a61080` with m consumed; otherwise tail-jump to
`0xffffffff809e7b30` with `(mp, offp, edx)`.

Identity of `0xffffffff809e7b30` as the merged `tcp_input`/`tcp6_input`:

- Version-nibble sniff `and cl, 0xf0; cmp cl, 0x60`: v6 → `m_pullup(m,
  off0+0x3c)`, `tlen = ntohs(ip6_plen) − off0 + 0x28`; v4 → strip IP
  options (`m_adj` to `off0 = 0x14` when off0 ≥ 0x15), `m_pullup(m, 0x28)`,
  `tlen = ntohs(ip_len) − 20`.
- Sony keeps debug log site names in rodata: the string
  `"tcp_input_internal"` at VA `0xffffffff814ce77c` is referenced by 5
  log sites inside `0xffffffff809e8b98–0xffffffff809e8f13` (log helper
  `edi=7; call 0xffffffff806b6620`, address-string builder
  `0xffffffff80cee4d0`, each builder string freed by `0xffffffff80e34e80`
  after logging — alloc/free paired at every site).
- `"tcp_do_segment"` string VA `0xffffffff81501c4c`, referenced at
  `0xffffffff809ea050 / 0xffffffff809ea0b5 / 0xffffffff809eab9e`, pins
  `0xffffffff809e9b40` as `tcp_do_segment`. Function A hands the segment
  off only after comparing the proto's pr_input against the
  tcp_do_segment thunk address (`lea rax,[rip−0x5720ac]` at
  `0xffffffff809e89c5` = `0xffffffff80476920` — the unique E9 thunk to
  `0xffffffff809e9b40`; compared at `0xffffffff809e89cc`), then `call r14`.


### Helper-identity table

| VA | Identity | Prologue/anchor evidence |
|---|---|---|
| `0xffffffff809e7a10` | pr_input stub | above; returns `0x101` |
| `0xffffffff809e7a30` | v6 pre-wrapper | m_pullup + in6ifa check + icmp6_error |
| `0xffffffff809e7b30` | tcp_input_internal (merged tcp/tcp6 input) | version sniff; `"tcp_input_internal"` log refs; tcphdr offsets |
| `0xffffffff809e9190` | v6 ICMP-error TCP notifier (in6_pcbnotify-family) | `hdr` arg; m_pullup(0x14) before reading ports from `[m+0x10]`; two in_pcblookup `0xffffffff80d0ef00` calls (wildcard 3 then 0x13); identity U, parse behavior audited |
| `0xffffffff809e9b40` | tcp_do_segment | `"tcp_do_segment"` log refs; thunk-check in A |
| `0xffffffff809ec600` | tcp_dooptions | `mov [rdi],0` (to_flags=0); `test edx,edx; jle ret`; 18-entry jump table on `opt−2` |
| `0xffffffff809eccb0` | tcp_dropwithreset | arg5 `why`; RST-for-RST and bcast/mcast guards |
| `0xffffffff80cebda0` | tcp_respond | win clamp `0xffff<<snd_scale`; m reuse path |
| `0xffffffff80549540` | syncache probe for completed-3WHS ACK (T1) | hashes 4-tuple; bucket walk memcmp 0x28 |
| `0xffffffff8054a720` | syncache_add-family (T2) | called with (inc, &to, tp, th, &so, m, 0, 0, af) |
| `0xffffffff809312f0` | syncache_add (A listen path) | called with (inp, &to, th, m, tlen) |
| `0xffffffff809ec810` | tcp_mss (tp, offer) | `lea r15,[rbp−0x78]`; offer via `0x809ece10`; floor 64 at `0x809ec910` |
| `0xffffffff809ece10` | tcp_mss mtu-select helper | af-dflt globals; offer==0 → dflt |
| `0xffffffff80a13290` | tcp_sack_do (tp, ack, &to) | per-block filter; filtered array `[rbp−0x60]`; hole alloc cap 0x7f |
| `0xffffffff809e7430` | SDT/KTR probe stub (tp, th, &to) | args parked to stack; gated call `0xffffffff80bab6c0` only when `[global+0x64] > 0` |
| `0xffffffff80c5f8f0` | tcp_reass (Sony-extended) | call shape `(tp, th, &in, &tlen_out, m)` at `0xffffffff809eb330` |
| `0xffffffff80b2ed20` | sowakeup(so, sb) | so+0x2c0 flags test before call, 9 sites |
| `0xffffffff809e5b10` | INP_INFO lock/unlock | `xor esi,esi; xor edx,edx` shape |
| `0xffffffff809e52f0` | tcpcb teardown/state helper | identity **U** (arg shapes only) |
| `0xffffffff80c2bec0` | m_pullup(m, len) | frees m on failure |
| `0xffffffff80c2bdd0` | m_adj(m, len) | |
| `0xffffffff806336f0` | m_freem(m) | |
| `0xffffffff80461810` | memmove(src, dst, len) | |
| `0xffffffff80460cb0` | memcmp | |
| `0xffffffff80bd4dd0` | in_broadcast | |
| `0xffffffff80ad3870` | dropwithreset `why` gate | identity **U**; int input, safe |
| `0xffffffff80cf75f0` | ticks/hz | |
| `0xffffffff80cece80` / `0xffffffff80cecf10` / `0xffffffff80930990` | state helpers (close/closing transitions) | identity **U**, tp-only args |
| `0xffffffff80a12c90` / `0xffffffff80a12f70` | SACK-adjacent bookkeeping | identity **U**, tp + u32 wire values |

---

## §2 Header-length derivation (optlen underflow)

Function A, after checksum and before option parse:

```
0xffffffff809e7e59  mov  eax, dword ptr [r14 + 0xc]     ; th_off<<4 | flags
0xffffffff809e7e5d  cmp  al, 0x50
0xffffffff809e7e5f  jb   0xffffffff809e7ed1             ; th_off < 5 → drop
0xffffffff809e7e61  shr  eax, 2
0xffffffff809e7e67  and  eax, 0x3c                       ; hdroptlen = th_off*4 (≤60)
0xffffffff809e7e6a  sub  r15d, eax                       ; tlen −= hdroptlen
0xffffffff809e7e6d  jl   <drop>                           ; hdroptlen > tlen → drop
```

- **th_off < 5 is dropped before any `hdroptlen − 20` exists** — the
  classic `th_off*4 − 20` underflow (th_off 0..4 → 0xFC..0xFFFFFFEC)
  cannot occur. CLEAN.
- **hdroptlen ≤ tlen** enforced (`jl` on the subtract): the claimed
  header, options included, is inside the received segment. Options can
  never read past the segment envelope. CLEAN.
- v6 options pullup `0xffffffff809e7e81–0x809e7ecc`: if `m_len < 40 +
  hdroptlen` → `m_pullup(m, 40 + hdroptlen)`; NULL → drop; on success
  every derived pointer is refreshed (rbx = new m, `[rbp−0xe0]` = new
  m_data, r14 = new th). v4 pullup `0xffffffff809e7f33–0x809e7f5f`
  mirrors it with 20 + hdroptlen and refreshes r8/rbx/r14 and
  `[rbp−0x108]`. No stale-pointer reuse across either pullup. CLEAN.
- Join `0xffffffff809e7f62–0x809e7f77`: `optp = th + 0x20-slot = r14 +
  0x14`, `optlen = hdroptlen − 0x14`. Both from the validated value.
  CLEAN.
- do_segment recomputes `optlen = th_off*4 − 20` at
  `0xffffffff809e9ef2–0x809e9efa` (`bextract` of the th_off nibble,
  `lea edx,[rax*4−0x14]`) instead of reusing A's value. This is **safe
  and double-protected**: it is the same byte of the same validated
  mbuf (no `m_adj`, no write to th_off between A's validation and the
  call — A only bswaps th_seq/th_ack and stores the computed checksum
  into th_sum in place), and even a hypothetical `th_off < 5` yields a
  negative edx which `tcp_dooptions`'s entry `test edx,edx; jle ret`
  (signed) rejects. CLEAN.

**Wire shape** for the would-be underflow: `th_off ∈ {0..4}`. Injectable
only with raw power. **Not reachable** — dropped at `0xffffffff809e7e5f`.

---

## §3 tcp_dooptions (`0xffffffff809ec600`, 4 call sites)

Call sites, all audited: `0xffffffff809e8512` (A, LISTEN/SYN, flags=1),
`0xffffffff809e8a78` (A, pure-ACK-on-LISTEN, flags=0), `0xffffffff809e8e2b`
(A, bare-SYN on TIMEWAIT same-4-tuple, flags=1), `0xffffffff809e9f01`
(do_segment, flags = `!!(thflags & TH_SYN)`).

### Option walk (termination)

```
0xffffffff809ec640  mov  ecx, eax
0xffffffff809ec642  add  r15, rcx          ; cp += optlen
0xffffffff809ec645  sub  r14d, eax         ; cnt -= optlen
0xffffffff809ec648  jle  0xffffffff809ec7fc ; cnt <= 0 → ret
0xffffffff809ec64e  movzx eax, byte ptr [r15]   ; opt = cp[0]
0xffffffff809ec652  cmp  eax, 1
0xffffffff809ec655  je   0xffffffff809ec640     ; NOP: advance 1
```

Guards in order: `EOL (0) → ret`; `cnt < 2 → ret`;
`optlen = cp[1]; optlen < 2 → ret`; `optlen > cnt → ret`;
`opt−2 > 0x11 → default advance by cp[1]` with the 18-entry jump table.

- Every option advances `cp` by ≥ 1 (NOP=1; all others require
  `optlen ≥ 2`). **The loop terminates for every byte string**; `cnt` is
  never read below 0 because the advance is bounded by the `optlen > cnt`
  guard. No `optlen` underflow: len 0 and len 1 are both rejected by the
  `cmp ecx, 2; jb ret` before any use. CLEAN.
- Default case (`0xffffffff809ec630`) is a silent `cp[1]` advance — no
  panic, no log. (The rodata string `"%s: unknown TCP option type"` at
  `0xffffffff814a98f4` has no LEA reference in the text — dead string.)

### MSS (opt 2)

```
0xffffffff809ec696  mov  eax, ecx
0xffffffff809ec698  cmp  cl, 4
0xffffffff809ec69b  jne  0xffffffff809ec640        ; optlen != 4 → advance
0xffffffff809ec69d  or   byte ptr [r12], 1         ; TOF_MSS
```

memmove of 2 bytes `cp+2 → [r12+0x28]`, bswap → `to_mss`. **No clamp
here**; the clamp is at use (§5). CLEAN.

### Window scale (opt 3)

```
0xffffffff809ec71f  test ebx, ebx                  ; flags-gated
0xffffffff809ec729  cmp  cl, 3
0xffffffff809ec72c  jne  0xffffffff809ec640      ; optlen != 3 → advance
0xffffffff809ec732  or   byte ptr [r12], 2         ; TOF_SCALE
0xffffffff809ec737  mov  ecx, 0xe
```
```
0xffffffff809ec73c  movzx eax, byte ptr [r15 + 2]
0xffffffff809ec741  cmp  al, 0xe
0xffffffff809ec743  cmovae eax, ecx                ; wscale = min(wscale, 14)
0xffffffff809ec746  mov  byte ptr [r12 + 0x2a], al ; to_wscale
```

**Clamp to 14 (TCP_MAX_WINSHIFT) is present.** Stored `to_wscale` at
`to+0x2a`, then copied to `tp->snd_scale` (`tp+0xfe`) at
`0xffffffff809e9f97`. CLEAN.

### SACK permitted (opt 4)

```
0xffffffff809ec6cd  mov  eax, ecx
0xffffffff809ec6cf  cmp  ecx, 2
0xffffffff809ec6d2  jne  0xffffffff809ec640      ; optlen != 2 → advance
0xffffffff809ec6dd  test ebx, ebx                  ; flags-gated
0xffffffff809ec6df  je   0xffffffff809ec630
0xffffffff809ec6e5  cmp  dword ptr [rip + 0x1d934d4], 0   ; sysctl gate
0xffffffff809ec6ec  je   0xffffffff809ec640
0xffffffff809ec6f2  or   byte ptr [r12], 4         ; TOF_SACKPERM
```

optlen must be exactly 2. sysctl-gated (SACK can be administratively
off). CLEAN.

### SACK blocks (opt 5)

```
0xffffffff809ec755  mov  eax, 2
0xffffffff809ec75a  cmp  cl, 3
0xffffffff809ec75d  jb   0xffffffff809ec640       ; optlen < 3 → advance
0xffffffff809ec763  lea  eax, [rcx - 2]
0xffffffff809ec766  mov  edx, eax
0xffffffff809ec768  and  edx, 7
0xffffffff809ec76b  or   edx, ebx
```

```
0xffffffff809ec76d  jne  0xffffffff809ec630      ; (optlen−2)%8 != 0
                                                   ; OR flags != 0 → advance
0xffffffff809ec773  shr  eax, 3                    ; nsackblocks = (optlen−2)/8
0xffffffff809ec776  or   byte ptr [r12], 0x80      ; TOF_SACK
0xffffffff809ec782  mov  byte ptr [r12 + 0x2b], al ; count
0xffffffff809ec787  lea  rax, [r15 + 2]
0xffffffff809ec78b  mov  [r12 + 0x10], rax         ; pointer INTO packet
```

- The **SACK-block case requires flags == 0** — i.e. it can only be
  parsed on non-SYN segments. On SYN paths (flags=1) the case is dead.
  This also matches the do_segment call site
  (`shr ecx,1` at `0xffffffff809e9ef8`).
- Length must be `2 + 8n`. `nsackblocks = (optlen−2)/8`. With the wire
  geometry (optlen ≤ 40 because hdroptlen ≤ 60 and 20 base bytes are
  consumed), **nsackblocks ≤ 4** on any real segment; the byte-wide
  theoretical max 31 is unreachable. CLEAN.
- `to_sackblocks` is a pointer **into the packet** (FreeBSD style). Its
  consumer is audited in §4.

### Timestamps (opt 8)

```
0xffffffff809ec7a4  mov  eax, ecx
0xffffffff809ec7a6  cmp  ecx, 0xa
0xffffffff809ec7a9  jne  0xffffffff809ec640       ; optlen != 10 → advance
0xffffffff809ec7af  or   byte ptr [r12], 0x10      ; TOF_TS
```

memmove 4+4: `cp+2 → to_tsval (to+4)`, `cp+6 → to_tsecr (to+8)`, bswap
each. Fixed 10-byte shape; not flags-gated (matches FreeBSD). CLEAN.

### Signature (opt 18)

`optlen` must be `0x12`; stores a **pointer** `cp+2` at `to+0x18`.
Consumer for TOF_SIGNATURE is TCP_MD5-signed sessions; the stored
pointer is only dereferenced when the session is configured for it, and
the 16 bytes lie inside the option area (optlen fixed). No wire shape
here is attacker-truncatable (length checked before the store). CLEAN.

**Row summary §3:** the option walk, all five option cases, and both
pointer-storing cases are CLEAN. The only reachable "malformed" outcomes
are silent skips, never OOB reads.

---

## §4 SACK-block consumer — `tcp_sack_do` (`0xffffffff80a13290`)

do_segment ACK path:

```
0xffffffff809eb513  test byte ptr [rbp - 0x80], 0x80   ; TOF_SACK?
0xffffffff809eb517  jne  0xffffffff809eb527
0xffffffff809eb519  cmp  qword ptr [rbx + 0x140], 0    ; reasm queue empty?
0xffffffff809eb521  je   0xffffffff809eac6f            ; skip SACK processing
0xffffffff809eb527  lea  rsi, [rbp - 0x80]              ; &to
0xffffffff809eb52b  mov  rdi, rbx                       ; tp
0xffffffff809eb52e  call 0xffffffff80a13290
```

```
0xffffffff80a13290  push rbp; mov rbp, rsp; push r15..rbx; sub rsp, 0x58
...
0xffffffff80a132a8  mov  r14d, edx        ; ack
0xffffffff80a132ab  mov  r15, rsi          ; &to
0xffffffff80a132b3  mov  qword ptr [rbp - 0x30], rax     ; ack spill
...
0xffffffff80a13314  movzx eax, byte ptr [r15 + 0x2b]     ; nsackblocks (≤4 real)
```

Per-block walk (`0xffffffff80a13314–0xffffffff80a1339d`):

```
0xffffffff80a13329  mov  rdi, qword ptr [r15 + 0x10]     ; to_sackblocks
0xffffffff80a1332d  mov  edx, 8
0xffffffff80a13332  mov  rsi, r12                        ; 8-byte copy slot
0xffffffff80a13335  add  rdi, rbx                       ; + i*8
0xffffffff80a13338  call memmove                        ; copy the block out
0xffffffff80a1333d  mov  ecx, dword ptr [rbp - 0x68]    ; block start
0xffffffff80a13340  mov  eax, dword ptr [rbp - 0x64]    ; block end
0xffffffff80a13343  bswap ecx                           ; wire → host
```

- Reads are `to_sackblocks[i]` for `i < nsackblocks`, 8 bytes each —
  `nsackblocks*8 ≤ optlen−2 ≤ 38` bytes inside the pulled-up option
  area. CLEAN.
- Filter before use (`0xffffffff80a1334c–0xffffffff80a13378`): block
  length `end − start` must be `> 0` (`jle` skip); `start` must be
  outside `[.., min(snd_una, ack)]`; `end − snd_max` must be `≤ 0`
  (`jg` skip). All signed subs — **these are seq compares and they use
  the signed idiom consistently.** Accepted blocks land in the filtered
  array at `[rbp + idx*8 − 0x60]` with `idx = old count (0 or 1 seed +
  accepted)`. The array slot region below rbp is `0x60` bytes; the real
  bound (1 seed + 4 blocks) writes at most 5 entries = 40 bytes
  (`[rbp−0x60] .. [rbp−0x38]`) — **in frame.** The theoretical nsackblocks
  = 31 would walk up the stack, but reaching it needs optlen = 250,
  impossible inside a 60-byte TCP header (`th_off` is 4 bits). CLEAN,
  geometry-bound (noted, not a defect).
- Insertion sort over the filtered entries (`0xffffffff80a133c5`–…):
  counts ≤ 5, in-frame swaps only. CLEAN.
- Sackhole allocation (`0xffffffff80a13492`): gated by `tp+0x138 > 0x7f`
  (skip) and a global `> 0x10000` (skip), then
  `uma_zalloc(zone, M_NOWAIT)`; **NULL is checked** (`test rax,rax; je`
  → stat + fall through without inserting). Per-tcpcb hole count is
  capped at 0x7f. CLEAN.
- Queue walks over `tp+0x140/+0x148` (reassembly list) use
  `test r14,r14; je exit` before every deref and a downward index walk
  bounded by the array start (`cmp r12,r15; jb exit`). CLEAN.
- The `call 0xffffffff809e7430` at `0xffffffff809eb543` is **not** a SACK
  consumer — it is an SDT/KTR probe stub that parks (tp, th, &to) on
  its stack and only acts when `[global+0x64] > 0` (dtrace enabled,
  kernel-internal). No wire-controlled deref. Row U for the callee
  identity; CLEAN for the parse surface.

**Wire shape** that could stress this code: an ACK carrying a maximal
SACK option (4 blocks, optlen 34) — **injectable by any remote peer with
a normal TCP stack** (SACK blocks are emitted by kernels, not crafted);
malformed shapes (bad multiple of 8) never reach the consumer.

---

## §5 MSS consumption — `tcp_mss` (`0xffffffff809ec810`)

SYN path in do_segment:

```
0xffffffff809e9ff4  movzx esi, word ptr [rbp - 0x58]   ; to_mss (u16!)
0xffffffff809e9ff8  mov  rdi, rbx                       ; tp
0xffffffff809e9ffb  call 0xffffffff809ec810             ; tcp_mss(tp, offer)
```

- The offer is **zero-extended u16 at the call site** — `offer` can
  never enter as a negative int. Inside, `0x809ece10` maps it: `offer ==
  0` → AF-specific default global; otherwise the offer participates in
  `min(offer, MTU − hdrlen)`-style selection against the route MTU
  (`0xffffffff809ecea1`–`0xffffffff809ecef1`: route NULL → `tp+0xc8 = mssdflt`).
- Floor before storage:
  ```
  0xffffffff809ec910  cmp  r13d, 0x41
  0xffffffff809ec914  mov  eax, 0x40
  0xffffffff809ec919  cmovae eax, r13d        ; maxseg = max(raw, 64)
  0xffffffff809ec926  mov  dword ptr [rbx + 0xc8], eax
  ```
  → `tp->t_maxseg ≥ 64` after every call. CLEAN.
- The two buffer-alignment divisions (`0xffffffff809ec8c8` `div r12`,
  `0xffffffff809ec96d` `div r12`) divide by `tp+0xc8`-derived values. The first
  division executes before the floor is stored, so its safety rests on
  `tp+0xc8` never being 0 at entry: it is initialized at tcpcb creation
  to `V_tcp_mssdflt` and by this very function on every SYN. I did not
  disassemble `tcp_newtcpcb` in this image — carried as a U note, not a
  defect: no wire shape sets t_maxseg to 0 (the offer path can only
  produce 0 from `offer==0`, which selects the nonzero default).
- Socket-buffer growth (`sbreserve` family, `0xffffffff809ec8f6`) is invoked with
  the aligned result; growth failure paths fall back without
  dereferencing a NULL buffer. CLEAN.

**Wire shape:** SYN with MSS option value 0 or ≥ MTU — both injectable
from any normal socket API (`TCP_MAXSEG` clamp on our side, peer MSS 0
legal per spec). Handled.

---

## §6 Segment-acceptance arithmetic (do_segment)

### LISTEN sanity (before anything else)

```
0xffffffff809e9c40  sub  ecx, dword ptr [rbx + 0x60]   ; th_ack − snd_?
0xffffffff809e9c43  test ecx, ecx
0xffffffff809e9c45  jle  0xffffffff809e9c4e            ; signed → reject
0xffffffff809e9c47  sub  eax, dword ptr [rbx + 0x4c]
0xffffffff809e9c4a  test eax, eax
0xffffffff809e9c4c  jle  0xffffffff809e9cb1            ; signed → reject
```

LISTEN + ACK with a bogus window/seq → `tcp_dropwithreset(m, th, 0, tlen,
−1)` at `0xffffffff809e9c7f/0xffffffff809e9ca7`, then `jmp
0xffffffff809eae7e` (exit with no second free). Signed idiom. CLEAN.

### The accept test

```
0xffffffff809eb0fd  test r12b, 0x10            ; ACK present?
0xffffffff809eb103  mov  eax, dword ptr [r14 + 4]     ; th_seq
0xffffffff809eb107  cmp  dword ptr [rbx + 0x58], eax  ; rcv_nxt vs th_seq
0xffffffff809eb10a  js   0xffffffff809eb122     ; rcv_nxt < th_seq (future) → reass
0xffffffff809eb10c  jne  0xffffffff809eb17f    ; rcv_nxt > th_seq (old) → dup path
0xffffffff809eb10e  mov  eax, dword ptr [r14 + 8]     ; th_ack
0xffffffff809eb112  cmp  dword ptr [rbx + 0x5c], eax
0xffffffff809eb115  js   0xffffffff809eb122     ; snd_nxt < th_ack → not acceptable
0xffffffff809eb117  jne  0xffffffff809eb17f
0xffffffff809eb119  cmp  qword ptr [rbx + 0x80], r13  ; snd_wnd vs tiwin, 64-bit
0xffffffff809eb120  jae  0xffffffff809eb17f
```

- Both seq comparisons use **signed `js`/`jne` after `cmp` — the RFC793
  seq-wrap idiom.** The window edge compare is 64-bit `jae` on
  zero-extended values. **No unsigned `<` is ever applied to a seq
  delta anywhere in this chain.** CLEAN.
- `tiwin = th_win << tp->rcv_scale` (`shlx` at `0xffffffff809ea089`
  area): the shift count is **our own** rcv_scale (≤14, set locally),
  not the peer's offered scale (the peer's scale is clamped to 14 and
  stored as snd_scale). `th_win` is host-order (A swapped it in place,
  `movbe`, at `0xffffffff809e7fa9`). No overflow risk: 16-bit << 14 fits in 32. CLEAN.

### todrop trim (already-received data)

The trim tail:

```
0xffffffff809eaa4e-ish block and:
0xffffffff809ea9f3   mov  rdx, r14
0xffffffff809ea9f6   mov  r14d, dword ptr [r14 + 4]    ; th_seq
0xffffffff809ea9fa   add  dword ptr [rbp - 0xc0], r15d ; drop_hdrlen += todrop
0xffffffff809eaa01   add  r14d, r15d                   ; th_seq += todrop
0xffffffff809eaa04   mov  dword ptr [rdx + 4], r14d
0xffffffff809eaa0b   sub  eax, r15d ; [rbp-0x44]       ; tlen −= todrop
0xffffffff809eaa11   movzx ecx, word ptr [rdx + 0x12]   ; th_urp
0xffffffff809eaa15   cmp  r15d, ecx ; jge              ; urp ≤ todrop → clamp
0xffffffff809eaa1a   sub  ecx, r15d                    ; th_urp −= todrop
```

with the head-side window trim:

```
0xffffffff809ea5b3   mov  rcx, qword ptr [rbx + 0x70]  ; accept bound
0xffffffff809ea5b7   cmp  rcx, r14                       ; 64-bit vs tlen
0xffffffff809ea5ba   jae  0xffffffff809ea603              ; bound ≥ tlen → no trim
0xffffffff809ea5bc   sub  r14d, ecx                      ; tlen − bound
0xffffffff809ea5c5   neg  esi                            ; −(tlen − bound)
0xffffffff809ea5c7   call m_adj                          ; trim the tail
```

- The trim amount is guarded by a **64-bit `jae` before the subtract**;
  `m_adj` is called with a negative count (tail trim) whose magnitude is
  ≤ tlen ≤ the real packet length — m_adj's own overlength handling is
  not double-charged here. `tlen` is then set to the bound. CLEAN.
- The trim clears FIN (+RST) from the working thflags
  (`and r12d, 0xfffffffa` at `0xffffffff809ea5d9`) — the trimmed-off
  flags die with the trimmed bytes. Semantics, not safety. CLEAN.

### tcp_reass call and its gate

```
0xffffffff809eb2dc  mov  eax, dword ptr [rbp - 0x44]    ; tlen
0xffffffff809eb2df  cmp  eax, dword ptr [rbx + 0xc8]   ; t_maxseg (≥64)
0xffffffff809eb2e5  mov  eax, 2
0xffffffff809eb2ea  setbe dl                            ; tlen ≤ maxseg
0xffffffff809eb2ed  or   dl, r14b                       ; OR in-window bit
0xffffffff809eb2f0  test dl, 1
... (branch to reass)   or  0xffffffff809eb2f8:
0xffffffff809eb2f8  mov  rdi, r15
0xffffffff809eb2fb  call 0xffffffff806336f0              ; m_freem — once
0xffffffff809eb300  lea  r12, [rip + 0x3171009]
0xffffffff809eb307  jmp  0xffffffff809eb5a5              ; post-free join (no second free)
```

```
0xffffffff809eb30c  mov  r14d, dword ptr [rbp - 0xb0]   ; todrop-adjusted offset
0xffffffff809eb313  mov  rsi, qword ptr [rbp - 0x88]    ; th
0xffffffff809eb31a  mov  r8,  qword ptr [rbp - 0x90]     ; m
0xffffffff809eb321  lea  rdx, [rbp - 0x40]              ; &in (Sony extra int*)
0xffffffff809eb325  lea  rcx, [rbp - 0x44]              ; &tlen (in/out)
0xffffffff809eb329  mov  rdi, rbx                       ; tp
0xffffffff809eb330  call 0xffffffff80c5f8f0              ; tcp_reass
```

- The reass gate rejects "over t_maxseg AND out-of-window" segments with
  a **single** `m_freem` at `0xffffffff809eb2fb` and jumps to the
  post-free join (`0xffffffff809eb5a5`), which leads to
  `0xffffffff809e9c84` → `0xffffffff809eae7e` — the **no-free exit**.
  The two branches (free vs hand-to-reass) are mutually exclusive arms
  of the same flag test at `0xffffffff809eb657`. No double free. CLEAN.
- `tcp_reass` receives `(tp, th, &todrop_in, &tlen, m)` — Sony extends
  FreeBSD's `(tp, th, int *tlenp, m)` with one extra in/out int pointer.
  The return drives the newly-contiguous byte count
  (`mov ecx, eax` at `0xffffffff809eb347`). I did not decompile
  `tcp_reass` itself (`0xffffffff80c5f8f0`) — its inputs here are
  bounded: th points into the pulled-up header, tlen ≤ t_maxseg by the
  gate, m ownership transfers. Row U for reass internals, CLEAN for the
  call shape.

---

## §7 RST/FIN handling and mbuf ownership

### RST acceptance (SYN-SENT)

```
0xffffffff809ead79  cmp  dword ptr [rbx + 0x38], 3      ; TCPS_SYN_SENT
0xffffffff809ead7f  and  r12d, 0x10                      ; ACK flag
0xffffffff809ead8c  mov  ecx, dword ptr [rbx + 0x48]
0xffffffff809ead95  mov  eax, dword ptr [rax + 8]       ; th_ack
0xffffffff809ead98  sub  ecx, eax
0xffffffff809ead9a  test ecx, ecx
0xffffffff809ead9c  jg   0xffffffff809ea34f             ; snd_una > th_ack → accept
0xffffffff809eada2  sub  eax, dword ptr [rbx + 0x4c]
0xffffffff809eada7  jg   0xffffffff809ea34f             ; th_ack > snd_nxt-ish → accept
```

Both signed. An RST's th_ack must name a sent seq range; on failure the
segment falls to the normal not-acceptable path. CLEAN.

### dropwithreset (`0xffffffff809eccb0`)

- `test byte [rsi+0xd],4; jne` → **no RST in answer to RST**.
- v6: multicast src/dst (`[ip6+8]/[ip6+0x18]` first byte `0xff`) refused;
  v4: `IN_MULTICAST(ip_dst)`, src `255.255.255.255`, `in_broadcast`
  refused.
- Sony extra gate `call 0xffffffff80ad3870(why); js drop` — a
  why-keyed rate limiter (identity U; input is a small int).
- ACK case responds `seq = th_ack` with flags RST; non-ACK responds
  `ack = th_seq + tlen + SYN + FIN` (`adc`/`add` chain at
  `0xffffffff809ecd27–0xffffffff809ecd51`) — modular adds on u32, no
  wrap hazard. CLEAN.

### tcp_respond (`0xffffffff80cebda0`)

- Advertised window clamped: `win = min(sb_hiwat − sb_cc variants)`,
  then `mov edx,0xffff; shlx rcx,rdx,[snd_scale]`; `cmp rax,rcx;
  cmovl rcx,rax` — i.e. **`min(win, TCP_MAXWIN << snd_scale)`**. CLEAN.
- m-reuse path rebuilds the header inside the region the caller already
  pulled up (`0x3c`/`0x28` loaded at `0xffffffff80cec153`/`0xffffffff80cec158`,
  stored at `0xffffffff80cec173`), frees only
  `m->m_next` (nulled immediately after), and swaps addresses in place.
  New-mbuf path frees original m and failed clone as **distinct
  pointers**, each once. CLEAN.

### RST/FIN on a segment that failed the accept test

- Failure paths write only tcpcb bookkeeping fields (flag clears at
  `0xffffffff809eb958`, `tp+0x24 = 0`, dup-ACK counters at
  `0xffffffff809eb4db/0x809eb4de`) and either respond via tcp_respond
  (m consumed there) or drop via the single epilogue. **No tcpcb
  transition is performed from a failed segment** — state transitions
  (`0xffffffff80cece80/0xffffffff80cecf10/0xffffffff80930990` calls)
  sit behind the accept test only.
- FIN handling on failure: `test r12b,1` gated paths respond with the
  standard ACK; FIN advances rcv_nxt only on the acceptable path
  (`0xffffffff809eb8ea–0xffffffff809eb90c`: FIN && tlen==0 →
  `call 0xffffffff80c5f8f0(tp,0,0,0,0)` shutdown-family; rcv_nxt set
  from th_seq±1 consistently with the earlier bump).
- **mbuf ownership inventory** (each site a distinct terminal owner;
  no path reaches two of them):
  - consumed by `icmp6_error`/`dropwithreset`/`tcp_respond`/`tcp_reass`/
    socket queue;
  - `m_freem` sites `0xffffffff809e8680 / 0xffffffff809e9478 /
    0xffffffff809e9864 / 0xffffffff809eae79 / 0xffffffff809eaf66 /
    0xffffffff809eb0b2 / 0xffffffff809eb2fb / 0xffffffff809eb706 /
    0xffffffff809ebc57 / 0xffffffff809ec059` — each entered from
    disjoint branches, each followed by a jump to the exit that does not
    free (`0xffffffff809eae7e` family / `0xffffffff809eb5a5` join).
  - Both entry pullups (A) and the notifier pullup
    (`0xffffffff809e924d`) refresh every derived pointer on success and
    NULL-check on failure (pullup frees on its own failure path,
    verified in the frag6 audit of `0xffffffff80c2bec0`).
- The m_adj sites `0xffffffff809ea5c7 / 0xffffffff809eaa92 / 0xffffffff809eb29a
  / 0xffffffff809eba99` are all bounded trims (64-bit pre-compare or
  todrop ≤ tlen). CLEAN.
- Sony hardens the pr_usrreqs indirect call with a fingerprint check
  (`ror rax,3; cmp rax,0x703`-style witness) before `call r14` at
  `0xffffffff809eae11` and `0xffffffff809eb606`. Not a wire surface;
  noted.

---

## §8 Row table

| # | Item | Verdict | Anchor |
|---|---|---|---|
| 1 | th_off < 5 (optlen−20 underflow) | CLEAN — dropped before optlen exists | `0xffffffff809e7e5f` |
| 2 | hdroptlen > tlen (options past envelope) | CLEAN — `jl` drop | `0xffffffff809e7e6a` |
| 3 | Option pullups + stale pointers | CLEAN — all derived pointers refreshed post-pullup | `0xffffffff809e7ea7`, `0xffffffff809e7f47` |
| 4 | dooptions walk termination / optlen 0,1 | CLEAN — advance ≥1, `optlen≥2`, `optlen≤cnt` | `0xffffffff809ec640` |
| 5 | MSS option shape | CLEAN — len==4, u16 value, clamp at use | `0xffffffff809ec692` |
| 6 | Window-scale clamp | CLEAN — `cmovae` min(·,14) | `0xffffffff809ec743` |
| 7 | SACK-permitted shape/gates | CLEAN — len==2, flags+sysctl gated | `0xffffffff809ec6cd` |
| 8 | SACK-block parse (len, count, alignment) | CLEAN — (optlen−2)%8==0, flags==0, count=(optlen−2)/8 | `0xffffffff809ec755` |
| 9 | Timestamps shape | CLEAN — len==10 fixed | `0xffffffff809ec7a4` |
| 10 | SACK-block consumer array/hole alloc | CLEAN — nsack≤4 by geometry, in-frame array, hole cap 0x7f, NULL-checked zalloc | `0xffffffff80a13290` |
| 11 | tcp_mss offer clamp | CLEAN — u16-extended offer, min(MTU−hdr), floor 64 | `0xffffffff809ec910` |
| 12 | LISTEN sanity (bogus ACK) | CLEAN — signed sub/test/jle | `0xffffffff809e9c40` |
| 13 | Accept test (rcv_nxt/th_seq, snd_nxt/th_ack, window edge) | CLEAN — signed `js`/`jne`, 64-bit `jae` | `0xffffffff809eb0fd` |
| 14 | tiwin = th_win << rcv_scale | CLEAN — shift is our scale, ≤14 | `0xffffffff809ea089` |
| 15 | todrop trim (th_seq/tlen/th_urp/m_adj) | CLEAN — 64-bit guard, bounded trims | `0xffffffff809ea5b7`, `0xffffffff809eaa15` |
| 16 | Reass gate + m ownership | CLEAN — mutually exclusive free/reass arms | `0xffffffff809eb2dc` |
| 17 | RST acceptance (SYN-SENT) | CLEAN — signed jg pair | `0xffffffff809ead98` |
| 18 | RST-for-RST / bcast / mcast reflection guards | CLEAN | `0xffffffff809eccbe` |
| 19 | tcp_respond window clamp + m reuse | CLEAN | `0xffffffff80cebda0` |
| 20 | RST/FIN on failed accept (tcpcb state, double free) | CLEAN — no transition on failure; single-owner frees | `0xffffffff809eb8ea`, §7 inventory |
| 21 | do_segment optlen recomputation (`th_off*4−20`) | CLEAN — same validated byte; signed-negative reject downstream | `0xffffffff809e9ef2` |
| 22 | Pullup reuse-after-call (notifier) | CLEAN — pullup before port reads | `0xffffffff809e924d` |
| 23 | SDT probe stub on SACK path | CLEAN (callee identity U) | `0xffffffff809e7430` |
| 24 | tcp_reass internals | **U** — call shape bounded, body not decompiled | `0xffffffff80c5f8f0` |
| 25 | tcp_newtcpcb t_maxseg init (div-by-0 precondition) | **U** — no wire path to 0; init not disassembled | `0xffffffff809ec8c8` |
| 26 | Teardown/state helpers | **U** — identity from arg shapes only, tp-only args | `0xffffffff809e52f0`, `0xffffffff80cece80`, `0xffffffff80cecf10`, `0xffffffff80930990` |
| 27 | why-gate in dropwithreset | **U** — int input, safe shape | `0xffffffff80ad3870` |
| 28 | timewait respond helpers | **U** — peripheral, not deep-audited | `0xffffffff80549390`, `0xffffffff80548f70` |
| 29 | WITNESS panic sites (stat-slot mismatch, pr_ops fingerprint) | CLEAN as wire surface — kernel-internal invariants | `0xffffffff809e8d93`, `0xffffffff809eae02` |
| 30 | Unknown-option panic | N/A — no panic path exists; silent advance only | §3 |

**DEFECT count: 0.** Every remote-peer-controlled input surface audited
in this pass is CLEAN.

### Self-check performed

Ten of the quoted VAs were re-disassembled **fresh from the image**
(capstone, independent of the saved listing) and matched the recorded
bytes/semantics: `0xffffffff809e7e59`, `0xffffffff809ec640`,
`0xffffffff809ec71f`, `0xffffffff809ec755`, `0xffffffff809ec7a4`,
`0xffffffff809e9c40`, `0xffffffff809eb0fd`, `0xffffffff809eb330`,
`0xffffffff80a13290`, `0xffffffff809ec810` (+ floor at
`0xffffffff809ec910`). All ten matched.

After those ten, **every quoted VA in this document** (247 full-form +
14 short-form) was boundary-checked against independently anchored
linear listings (entry-anchored capstone over the complete bodies of
function A, `tcp_do_segment`, `tcp_dooptions`, `tcp_sack_do`,
`tcp_mss`; fresh-from-entry disassembly for the stub at
`0xffffffff809e7a10` and the `tcp_respond` region). VA that did not
land on an instruction boundary were re-derived by decoding from ≥15
bytes earlier; the quotes now printed are the corrected ones. No
verdict changed — every corrected quote supports the same conclusion
it anchored before.

---

## §9 What this audit cannot decide

Stated once, plainly: **the tcp_input surface audited here is clean in
this image — no DEFECT rows.** The residual risk is exactly what a
static single-image audit cannot see:

1. **Allocator state** — the NULL-checked `uma_zalloc` in the SACK-hole
   path and the mbuf-cluster pulls assume the zone is healthy; only the
   checks are auditable.
2. **Race windows** — two segments racing the same 4-tuple through
   do_segment, INP lock drop/reacquire around the socket handoff, or a
   retransmit arriving while tcp_reass is mid-queue — none of it is
   visible statically.
3. **U rows** — `tcp_reass` (`0xffffffff80c5f8f0`) internals, the tcpcb
   state-transition helpers, and the timewait-side respond helpers were
   bounded by their call shapes but not decompiled; a defect inside them
   would be invisible to this document.
4. **Console-side reachability** — TCP from the WebContent page was
   never attempted on the bench (UDP is proven), so even a real defect
   here has no demonstrated page-to-TCP path yet.

The near-misses worth remembering (both CLEAN, both geometry-bound): the
SACK filtered-array would overflow its frame slot if a 250-byte option
were possible — it is not, because th_off is 4 bits; and tcp_mss's first
buffer-alignment division divides by t_maxseg before flooring it — safe
only because every init path stores a nonzero default first.
