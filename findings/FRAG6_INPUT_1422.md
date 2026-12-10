# frag6_input @ 0xffffffff80659ef0 — byte-level audit (14.22, KIMUNAKI_PS5_kernel_1422.elf)

Target: `frag6_input` = **0xffffffff80659ef0** (ELF64, stripped; text VA `0xffffffff80210000`,
file offset 0x10000, size 0xce0000). Scope: this function plus the frag6-specific helpers it
calls: `frag6_freef` (0x8065a910), `ip6_deletefraghdr` (0x8065aa10), the queue-hash/lookup
inline logic (bucket walk at 0x8065a0e0-0x8065a209; the "0x80caa770" from the original notes is
`in6ifa_ifwithaddr`, not a frag6 helper — see §0), and the frag6_* helpers those reach
(slowtimo 0x8065abb0, drain 0x8065ad70), which share the same structures and are covered
where they touch audited state.

## Method and its limits

- Stripped image: no symbols. Every function identity below is established from **call-site
  argument shapes + prologue structure + 1:1 mapping to FreeBSD 11.1 `sys/netinet6/frag6.c`**
  (line numbers cited as `F<line>`; the FreeBSD 11.1 file is public and the numbers refer to
  that revision). Sony-specific claims come only from image bytes; the disassembly listing is
  shipped as `findings/disasm/frag6_input_1422.txt` and its line numbers are cited as `D<line>`.
  Every VA quoted is inside the text range `0xffffffff80210000`-`0xffffffff80ef0000`; the
  globals cited for counter identity (0x8373b3b0, 0x8375b3c4, 0x83dcc1ec-0x83dcc1f4,
  0x81d03310) are RW-segment data and only identify counters and types.
- Linear (not CFG-recovered) disassembly: branch targets were walked manually; all paths shown
  were followed to their join points. BSS tables are zero on disk, so run-time table contents were
  not verifiable from the image.
- FreeBSD 11.1 semantics are used to *name* offsets; each such naming is backed by the quoted
  Sony instruction that reads/writes the offset.

## 0. Helper identities (all verified against prologues/call sites)

| VA | Identity | Evidence |
|---|---|---|
| 0x80e34e80 | `free(ptr, malloc_type)` | 2-arg call with `lea rsi,[rip+0x16a8bd9]` → type 0xffffffff81d03310 everywhere (D514, D531); prologue does per-type zone lookup. **The "file:line" string in the original notes is wrong — the 2nd arg is the malloc type, identical at every free site.** |
| 0x80e34bd0 | `malloc(size, type, flags)` | `mov edi,0x58; mov edx,1` + type (D137-139); NULL-checked at D140. |
| 0x80c2bec0 | `m_pullup(m, len)` | Own prologue: `mov ecx,dword ptr [rdi+0x1c]; test ecx,0x100` (flags fast-out), `movsxd rax,r15d; add rax,qword ptr [rbx+0x10]` (m_data+len) vs `lea rdx,[rbx+0x100]` (mbuf object end), `cmp rax,rdx; jae` → pullup needed; then walks `m->m_next` (+0x00) with `sub r15d,dword ptr [rbx+0x18]` (remaining len -= m_len). Called as `(m, offset+8)` from D14-18. |
| 0x80a61080 | `icmp6_error(m, type, code, paramoff)` | 4-arg call sites match F194 (`4,0,off`), F207 (`4,0,offsetof(plen)`), F321/F327 (`4,0,offlg`), F672 (`3,1,0`); prologue switches on type (`sub rsi,1; cmp rsi,3`). Consumes `m` on all paths. |
| 0x806caa770 | `in6ifa_ifwithaddr(&ip6_dst, 0)` | Called pre-lock with rsi=0 (D-quoted below); result `[rax+0x18]` used as dstifp, then 0x806c3fa0 = `ifa_free`. **Not** a frag6 lookup helper. |
| 0x806cfe70 / 0x806cf8d0 | `mtx_unlock` / `mtx_lock` | Unlock at every queue-exit with 4 zeroed args (D280-283). |
| 0x80461810 | `memmove(src=rdi, dst=rsi, len)` — **(src, dst, len) order, overlap-safe** | `xchg rsi,rdi` at 0x8046183a (after it: rsi=src, rdi=dst), then `mov rax,rdi; sub rax,rsi; cmp rax,rcx; jb 0x8046185e` — overlapping regions take the `std`+backwards `rep movsb/movsq` branch (0x8046185e-0x80461883), else forward `cld`+`rep movsq` (0x8046184b-0x8046185a). Prologue panic-guards source ranges that wrap (`add r10,rdx; jb`) or cross the stack (`cmp r10,rsp; jbe`; `cmp rsi,[rbp+0x10]`). The blit at 0x8065ab88 is dst = src+8 — the `std` branch is what makes F816's overlapping `bcopy(ip6, ip6+8, len)` byte-exact. |
| 0x80460cb0 / 0x80460ce0 / 0x80460c20 | `memcmp` / `memcpy` / `bzero` | memcmp used for src/dst compare, len 0x10 (D185-187). |
| 0x80c2bdd0 | `m_adj(m, len)` | Chain walk on +0x00, `m_len` ± at +0x18, `m_pkthdr.len` (+0x30) adjust under M_PKTHDR (byte [+0x1d] bit 1). |
| 0x80c2bbf0 | `m_cat(t, m)` | Walk `t` to tail (`mov rax,[rax]; test; jne`), then append. Called as `(t, af6->m)` at D510-512. |
| 0x80c2ab90 | Sony "strip pkthdr" (no FreeBSD counterpart) | Calls 0x804cd000 = m_tag-delete-chain (walks `m->[+0x28]` tag list, invokes `[tag+0x10]` callbacks behind a Sony fn-ptr range check `ror rax,3; cmp rax,0x8ca`), then `and byte [rbx+0x1d],0xfd` (clears M_PKTHDR) and `bzero(m+0x20, 0x58)`. |
| 0x80c2c250 | `m_split(m, off, wait)` | 3-arg call in deletefraghdr; NULL → return 0xC (ENOMEM). |
| 0x80c2c6e0 | mbuf copy-at-offset walker (m_copyback class) | Walks `m_len` ([rdi+0x18]) vs offset `esi`; used `(m, prevhdr_off, 1, &nxt)` at D570-577 to write 1 byte. |
| 0x80adab30 | `ip6_get_prevhdr(m, offset)` | Walks ext headers from 40: sizes `8+8*len` (hop/dest/frag), `len*4+8` for nxt==0x33 (AH), `+8` for 0x2c (route); reads via 0x80c2b6e0(m,off,2,buf). Returns an offset (fed as `esi` to the copyback). |
| 0x807e5c10 | hash(key, len, seed) | Called with key = src(16)+dst(16)+ident(4) at rbp-0x60, `esi=9`, seed dword; result masked `and eax,0x3ff` (1024 buckets). |
| 0x806336f0 | `m_freem(m)` | Called in dropfrag tail (D636-641) and in frag6_freef (D648). |
| 0x80909b60 + `ud2` | panic/abort pair | Only reachable from the exit sanity check (D624-625). |

## Structure offsets (derived, named per FreeBSD 11.1)

- `ip6q` (0x58 bytes, malloc D137-139, bzero D145): +0x00/0x08 frag-list down/up (self-linked when
  empty, D155-156), +0x10 ident (raw BE dword, D159), +0x14 nxt byte (D265), +0x15 ecn byte (D173),
  +0x16 ttl=0x78 (D160), +0x18..+0x30 src/dst (D161-168), +0x38/+0x40 queue-TAILQ links
  (insque at head of bucket, D149-153), +0x48 `ip6q_unfrglen` (int), +0x4c `ip6q_nfrag`.
  Creation sets `mov eax,0xffffffff; mov [r13+0x48],rax` (D174-175) — one qword store writing
  `unfrglen = -1` **and** `nfrag = 0` (F296-298).
- `ip6asfrag` (0x28 bytes, malloc D292-295, bzero D301): +0x00/+0x08 down/up, +0x10 `ip6af_m`
  (D313), +0x18 `ip6af_offset` (D312), +0x1c `ip6af_frglen` (D310), +0x20 `ip6af_off` (stored in
  walk/overlap compares), +0x24 `ip6af_mff` word (D304: `and eax,0x100` = IP6F_MORE_FRAG, D306).
- Bucket table: `slot = 0xffffffff8373b3c0 + (hash&0x3ff)*0x80`; slot+0x70 mutex, slot+0x78
  per-bucket queue count (`inc` D154, `dec` D563/D586/D688).
- Sony mbuf: `m_len` +0x18, `m_flags` dword +0x1c (M_PKTHDR = bit 9 → byte +0x1d bit 1, tested
  D592), `m_pkthdr.len` +0x30, `csum_flags` +0x38, `csum_data` +0x4c, tag list +0x28, mbuf
  object end = m+0x100 (derived in deletefraghdr, see §4).

---

## 1. Entry validation (Q1)

**(a) Header present: m_pullup.** Entry reads `mp`/`offp` and requires the frag header fully in
the first mbuf: `mov rbx,[rdi]` (m), `movsxd r12,dword ptr [rsi]` (offset), `movsxd rax,dword ptr
[rbx+0x18]` (m_len), `lea rcx,[r12+8]` (D14-18: offset+8 vs frag-header size 8), `cmp rcx,rax`,
`call 0x80c2bec0` (m_pullup); on NULL the packet is consumed by m_pullup itself and the function
returns 0x101 (`IPPROTO_DONE`) after a stat bump. Matches F176-181 (`IP6_EXTHDR_CHECK(m, offset,
sizeof(struct ip6_frag), ...)`). No leak: m_pullup frees `m` on failure.

**(b) Jumbo plen==0 rejected.** `test eax,eax; je 0x8065a23f` (D41-42) → `icmp6_error(m,4,0,offset)`
(F193-197: "jumbo payload can't contain a fragment header"). `m` consumed by icmp6_error — no leak.

**(c) M-bit ⇒ payload multiple of 8.** Sony implements F207-210 as:
`test byte ptr [r14+r12+3],1` (M bit, D42), then, on the raw big-endian `ip6_plen` word already
loaded at 0x80659f7c (`movzx eax,word ptr [r14+4]`): `shr eax,8; sub eax,r12d; test al,7;
je 0x80659fe1` (0x80659f91-0x80659f99). After `movzx`, `al` holds the **first byte in memory**
(plen's most-significant byte) and `ah` the least-significant one, so `shr eax,8` leaves
eax = plen&0xff; the test is therefore `((plen & 0xff) − offset) & 7`. This equals FreeBSD's
`(ntohs(ip6->ip6_plen) − offset) & 7` exactly, because the dropped high byte contributes a
multiple of 256 ≡ 0 (mod 8). Failure → `icmp6_error(m,4,0,4)`
(`mov rdi,rbx; mov esi,4; mov ecx,4; xor edx,edx; call 0x80a61080` at 0x80659f9b-0x80659faa) —
the 4th argument is `offsetof(struct ip6_hdr, ip6_plen)` = 4, matching F207-208. Bounded:
`offset` ≤ m_len from (a), plen ≤ 0xffff ⇒ no wrap in 32 bits.

**(d) frgpartlen==0 — Sony-only rejection.** `movbe ax,word [r14+4]` (plen, big-endian load),
`movzx eax,ax`, `sub eax,r12d`, `add eax,0x20` (= 40 + plen − offset = F317), `je 0x8065a2e7`
(D82) → `icmp6_error(m,4,0,4)`. FreeBSD 11.1 has **no** such check — a zero-payload fragment
would be inserted there. Sony drops it. This closes the degenerate case where
`ip6af_frglen==0` (relevant to §2: it guarantees every stored fragment has `frglen ≥ 1`, which
the duplicate-first-fragment argument below relies on).

**(e) Atomic fragments (RFC 6946).** `movzx eax,word ptr [r14+r12+2]; test eax,0xf9ff; je →`
(D75-76) = F223 `(ip6f->ip6f_offlg & ~IP6F_RESERVED_MASK) == 0`; the pass-through path sets
`*offp = offset+8` and returns `ip6f_nxt` — no queue interaction, no allocation. 0x0f9ff is the
network-byte-order encoding of `~(IP6F_OFF_MASK|IP6F_MORE_FRAG)` (mask bits verified by expanding
both byte orders). Matches F220-230.

**(f) fragoff extraction.** `and eax,0xf8ff` on the raw offlg word then byte-rotate — this is
`IP6F_OFF_MASK` (0xfff8) applied in network order, then host-converted (F216). `fragoff` is a
32-bit `int` in a register; `je 0x8065a341` (D203) = the `fragoff == 0` branch (F230).

**(g) The `off + len` arithmetic at 0x8065a782 — what it accepts and what escapes.**

At completion, `r12d` = `next` = Σ `ip6af_frglen` over the contiguous chain (contiguity walk:
`cmp dword ptr [rcx+0x20],r12d; jne 0x8065a672` D333 = F514, `add` of frglen = F516), and
`r15d` = first fragment's `ip6af_offset` (D530: `mov r15d,dword ptr [rdi+0x18]`, read **before**
the node is freed at D532).

```
0xffffffff8065a782  lea eax, [r12 + r15 - 0x10030]     ; eax = next + ip6af_offset - 65584
0xffffffff8065a78a  cmp eax, 0xfffeffff
0xffffffff8065a78f  ja 0xffffffff8065a7a8             ; keep going (copy plen)
```

The new payload length Sony is about to store is `plen_new = next + ip6af_offset - 48`
(0x8065a7b0: `lea ecx,[r15+r12-0x28]`, 0x8065a7b5: `movbe word ptr [rax+4],cx` = F554
`ip6->ip6_plen = htons(next + offset - sizeof(struct ip6_hdr))` with F550
`offset = ip6af_offset - 8`). Algebraically `eax = plen_new - 65536 (mod 2^32)`, so:

- `ja` (unsigned >) is taken exactly when `eax ∈ [0xffff0000, 0xffffffff]` ⇔ signed
  `eax ∈ [-65536, -1]` ⇔ **`plen_new ∈ [0, 65535]`** — the full legal u_short range.
- Values that **escape** (fall through to 0x8065a791): `plen_new ≥ 65536` (datagram too big) →
  `frag6_freef(q6)` (D538: `call 0x8065a910`) then dropfrag. `plen_new < 0` cannot occur:
  `ip6af_offset ≥ 48` (offset ≥ 40 on entry from the ext-header walk, +8 at the data-portion
  step — F213), and `next ≥ 0`.
- **Reachability of the fall-through**: cannot be reached from a normal socket. Every insert
  enforces `unfrglen + fragoff + frgpartlen ≤ 65535` (F320, Sony 0x8065a353-0x8065a362 quoted in
  §3), and the fragoff==0 sweep revalidates every stored fragment against the *current* unfrglen
  (F341-343, Sony D354-359). For a complete contiguous chain, `next` ends at
  `unfrglen + last_off + last_frglen ≤ 65535`, and `ip6af_offset - 8 = unfrglen`, giving
  `plen_new ≤ 65535`. So the check is **redundant defense-in-depth** — FreeBSD 11.1 itself only
  truncates via the `(u_short)` cast at F554; Sony added the guard and the queue-destroy path.
- **Maximum reassembly size**: 65535 bytes payload (`IPV6_MAXPACKET`), enforced per-insert at
  0x8065a362 (`cmp ecx,0x10000; jl`) and again at completion by this guard. All operands ≤ 65535
  in 32-bit registers ⇒ the arithmetic can never wrap.

**Verdict §1: CLEAN.** No path skips a length check; every rejection consumes `m` exactly once.

## 2. Overlap / collision path, and the 0x8065a6c9–0x8065a74f region (Q2)

The assignment's target region 0x8065a6c9–0x8065a74f is **not the eviction path** — it is the
reassembly-concatenation loop (F528-544). The eviction/overlap logic is at 0x8065a5a1-0x8065a5e8.
Both are analyzed; ownership flows are the security question.

**Insert-position walk (F410-413).** `mov ecx,[rax+0x20]; cmp ecx,[rdi+0x20]; jle 0x8065a5a1`
(D-quoted at 0x8065a5a9-0x8065a5af): skip stored fragments with `off ≤ new_off`; stop at the
first stored `off > new_off`; `rax` = that successor, `rax->up` = predecessor.

**Overlap policy = FreeBSD's `#else` "drop incoming" (F452-486), never trim/merge:**

```
0xffffffff8065a5ba  mov edx, dword ptr [rcx + 0x1c]      ; predecessor->frglen
0xffffffff8065a5bd  add edx, dword ptr [rcx + 0x20]     ; + predecessor->off
0xffffffff8065a5c0  sub edx, dword ptr [rdi + 0x20]      ; - ip6af->off
0xffffffff8065a5c3  test edx, edx
0xffffffff8065a5c5  jg 0xffffffff8065a5e1                ; overlap → free(ip6af); dropfrag
...
0xffffffff8065a5d0  mov edx, dword ptr [rdi + 0x1c]       ; ip6af->frglen + ip6af->off
0xffffffff8065a5d6  sub edx, dword ptr [rax + 0x20]      ; - successor->off
0xffffffff8065a5db  jle 0xffffffff8065a435              ; no overlap → insert
```

This is F461-467 and F468-485 verbatim (`i = af6->ip6af_up->ip6af_off + ...frglen - ip6af->off;
if (i > 0) { free(ip6af, M_FTABLE); goto dropfrag; }`). **There is no extent coalescing anywhere
in the function** — the `#if 0` FreeBSD m_adj-trim branch (F427/F443) is absent from the binary.
A "wrong extent merge" is therefore impossible by construction: overlapping input never mutates
stored state, it is dropped (`free(ip6af)` D433 + dropfrag's `m_freem` D641).

**Duplicate first fragment (fragoff==0):** can two `off==0` fragments coexist? The stored one has
`frglen ≥ 1` (guaranteed by the Sony frgpartlen==0 rejection, §1d). A second fragoff==0 packet
takes the walk: predecessors are skipped (`jle`), so its candidate predecessor is the stored
`off==0` fragment; `prev_off(0) + prev_frglen − 0 = frglen > 0` → `jg 0x8065a5e1` → dropped.
**Unless** the fragoff==0 sweep (below) already evicted it. Either way exactly one off==0
fragment is ever stored. CLEAN.

**fragoff==0 sweep (F338-369), the "late first fragment" revalidation:**
`mov eax,[rdi+0x20]; add eax,[r13+0x48]; add eax,[rdi+0x1c]; cmp eax,0x10000; jl 0x8065a4c1`
(D354-359) = F343 `q6->ip6q_unfrglen + af6->ip6af_off + af6->ip6af_frglen > 65535` → evict: save
`down6 = [rdi]` at D356 **before** unlink (D364: `mov [rax],r15` = up->down=down; D368:
`mov [r15+8],rax` = down->up=up), save m/offset (D360-362), `free(af6)` D369, restore q6 src/dst
into the stored packet's mbuf (qword stores at mtod(m)+0x08/+0x10 = ip6_src and
mtod(m)+0x18/+0x20 = ip6_dst, D382-383), then
`icmp6_error(m,4,0,erroff-6)` (D384-385: `add ecx,-6` = F366 `offset - 8 + offsetof(offlg)`).
The next pointer is read from the node **before** it is freed (D356 precedes D369) — no UAF.
`icmp6_error` consumes the mbuf; the queue's `nfrag` bookkeeping is not decremented here, which
is correct because Sony subtracts the *insert count* wholesale at teardown (§3).

**The 0x8065a6c9-0x8065a74f concatenation loop (F528-544), checked for double-free/UAF:**

```
0xffffffff8065a6d1  and qword ptr [rbx + 0x38], rax   ; m->csum_flags &= af6m->csum_flags (F531)
0xffffffff8065a6dc  add dword ptr [rbx + 0x4c], eax   ; m->csum_data  += af6m->csum_data (F533)
0xffffffff8065a70b  mov rdi, qword ptr [r15 + 0x10]   ; af6->m
0xffffffff8065a713  call 0x80c2bdd0                   ; m_adj(af6->m, af6->ip6af_offset) (F540)
0xffffffff8065a71c  call 0x80c2ab90                  ; Sony: strip tags+pkthdr of af6->m
0xffffffff8065a728  call 0x80c2bbf0                   ; m_cat(t, af6->m) (F541)
0xffffffff8065a737  call 0x80e34e80                   ; free(af6, M_FTABLE) — node only
```

(The F536 `frag6_deq(af6)` is inlined at 0x8065a6df-0x8065a6f4; `af6dwn` is stashed at
[rbp-0xa0] **before** the free, re-loaded at D516-517 after it.)

Ownership analysis, fragment by fragment:
- Each `af6` node is dequeued exactly once (loop terminates at `r15 == q6`, D518-519); its mbuf
  is transferred to the result chain via m_cat exactly once; the node is freed exactly once
  (D515). No aliasing: a given inbound `m` is stored into `ip6af->m` at most once (D313) and
  consumed by exactly one terminal — queue ownership, `m_freem` in dropfrag (D641), or
  `icmp6_error`.
- The first fragment's node: `ip6af_offset` read at D530 *before* `free` at D532 — no UAF.
- `free(af6, M_FTABLE)` frees the 0x28-byte **node**, never the mbuf; dropfrag's `m_freem`
  (D641) frees the mbuf. The two "free" calls in the overlap path (D433 node + D641 mbuf) target
  different objects — **no double free**.
- The csum arithmetic is bounded: `and` can only clear bits; the 32-bit `add` of csum_data is
  folded afterwards by `cmp eax,0x10000; jb / movzx ecx,ax; shr eax,0x10; add eax,ecx;
  cmp eax,0xffff; ja` (D522-529) = F546-548; the fold is strictly decreasing and terminates.
- Sony's pkthdr strip (0x80c2ab90) between m_adj and m_cat frees the fragment's m_tags through
  range-checked callbacks before zeroing the pkthdr; the concatenated result keeps the first
  mbuf's pkthdr, whose `len` is recomputed by the M_PKTHDR walk (`add eax,[rcx+0x18]` chain sum,
  stored at D600 = F595). No stale-tag UAF: tags are freed while the mbuf still owns them.

**Verdict §2: CLEAN.** Overlaps are dropped, never merged; every free targets a distinct object
exactly once; every "use after free" candidate (down-pointer, offset, mbuf) is read before the
free.

## 3. Queue insertion, counts, and byte limits (Q3)

**Queue identity.** Hash key = src(16)+dst(16)+ident(4, raw BE), 1024 buckets; the in-bucket walk
compares `ident` (D182: `cmp eax,dword ptr [r13+0x10]`), then `memcmp` of src (D187) and dst —
full 36-byte key, so two flows can never share a queue. Create path: global DoS pre-checks first
(all operator-controlled sysctls, sign-tested like F238-240/F266-268: `test eax,eax; js` treats
negative as unlimited at D112-113 and D126-127; bucket-count and global-packet-count compares at
D129-134), then `malloc(0x58)`, bzero, insque at bucket head (D149-153), bucket count++ (D154),
`unfrglen=-1/nfrag=0` qword store (D174-175).

**unfrglen semantics for a late first fragment (F306-310).** `0x8065a341: lea ecx,[r12-0x28];
mov [r13+0x48],ecx` (D262-263) = `unfrglen = offset - 40`; `0x8065a34a: movzx edx,byte [r14+r12];
mov [r13+0x14],dl` (D264-265) = `q6->nxt = ip6f_nxt`. The rewrite happens **before** the size
check, and the sweep then evicts any stored fragment that violates the new bound — the same
self-correcting order as FreeBSD (F307 then F317-333). Not exploitable: worst case is eviction.

**Per-insert size bound (F317-333).**

```
0xffffffff8065a35c  test ecx, ecx          ; unfrglen (int)
0xffffffff8065a35e  js 0x8065a39b           ; <0 → compare fragoff+frgpartlen only (F327)
0xffffffff8065a360  add ecx, edx            ; unfrglen + (fragoff + frgpartlen)
0xffffffff8065a362  cmp ecx, 0x10000
0xffffffff8065a368  jl 0x8065a3a3           ; ok
0xffffffff8065a36a  add r12d, 2             ; → icmp6_error(m,4,0,offlg offset) (F320-323)
```

`fragoff ≤ 0xfff8` (13 bits by mask), `frgpartlen = 40 + plen - offset ≤ 0xffff + 40` in a
32-bit register, `unfrglen ≤ 65535-40`: the sum is < 2^28 — **no wrap is possible in 32 bits**.
Overflow → icmp6_error consumes `m`, queue kept. Note the failing compare itself is bounded:
all inputs are attacker-controlled but each is independently clamped (plen ≤ 0xffff by field
width, offset ≤ m_len by m_pullup, fragoff ≤ 0xfff8 by mask).

**Count bookkeeping.** Per insert: `lock add [rip+...],1` (V_frag6_nfrags, D324), then
`mov eax,[r13+0x4c]; inc eax; mov [r13+0x4c],eax` (D325-327) = F502 `q6->ip6q_nfrag++`.
The Sony-specific **per-queue cap** follows (no FreeBSD 11.1 counterpart):

```
0xffffffff8065a493  cmp eax, dword ptr [rip + 0x3771d5b]   ; nfrag+1 vs cap (0x83dcc1f4)
0xffffffff8065a499  jle 0xffffffff8065a380                ; keep queue
                       → else: overflow stat; frag6_freef(q6)  (D471-476, both call sites)
```

Two call sites (after the contiguity gap check D333 and after the mff check D340) behave
identically. The cap is an operator sysctl, not attacker data. Since `nfrag` is incremented once
per insert and checked at every insert, it can only ever reach cap+1 before the queue is
destroyed — **it cannot wrap**. Subtractions: at completion `lock sub [V_frag6_nfrags],eax` with
`eax = q6->ip6q_nfrag` (D564-565, D587-588) and at frag6_freef (D689-690); global
`V_frag6_nfragpackets` `lock sub 1` at D567/D590/D692. The sweep's evictions do **not** decrement
`q6->ip6q_nfrag` — this matches the insert-count accounting: every increment is eventually
subtracted exactly once at queue teardown (`freef`/completion/remque all subtract the whole
`nfrag`), so the global can never leak upward. Bucket count: inc at create (D154), dec at the
three teardown sites (D563, D586, D688 — `dec dword ptr [rax+rcx+0x78]` with `rax = hash<<7`).
All balanced.

One semantic nuance (not a memory-safety defect): the per-queue cap compare is **signed**
(`jle`), and the two global caps are unlimited via `js` on negative values; a negative per-queue
cap therefore means "always drop", not "unlimited". Operator-visible DoS config behavior only.

**Verdict §3: CLEAN.** No wrap, no leak, no unbounded growth; every bound check reads clamped
fields.

## 4. Completion blit path (Q4)

Two copies happen on a completed datagram: the concatenation `m_adj`/`m_cat` loop (§2) and
`ip6_deletefraghdr` at 0x8065aa10 (called D552; failure path 0x8065a7dd-0x8065a821 = F562-570:
remque, subtract nfrag, free q6, dropfrag).

`ip6_deletefraghdr(m, offset)` implements F807-829:

```
0xffffffff8065aa17  movsxd rax, dword ptr [rdi + 0x18]   ; m_len
0xffffffff8065aa1b  movsxd rdx, esi                       ; offset
                     lea rcx, [rdx + 8]; cmp rcx, rax; jbe in-place   ; m_len >= offset+8
```

**Split path** (m_len < offset+8): `m_split(m, offset, 1)`; NULL → `mov eax,0xc` (ENOMEM,
D713-region 0x8065aaf9) — queue destroyed cleanly, no corruption; else `m_adj(t,8)` +
`m_cat(m,t)` = F822-825 exactly. Note: on this path `offset < m_len+8 ≤ ` packet start, and the
8 bytes dropped sit inside the split point — bounded by m_len by construction.

**In-place path** (0x8065aa60-0x8065ab9c) = F816 `bcopy(ip6, ip6+8, offset)` via
`0x80461810(src=ip6, dst=ip6+8, len)` (arg order proven in §0):

```
0xffffffff8065aa68  test r8d, 0x800      ; EXT mbuf → own room computation
0xffffffff8065aa9f  lea r9, [rcx + 0x88] ; non-pkthdr: rcx = m+0x78 → r9 = m+0x100
0xffffffff8065aaa6  lea rsi, [rcx + 0xe0]; pkthdr:    rcx = m+0x20 → r9 = m+0x100
0xffffffff8065aab8  lea r9, [r9 + r11 - 8]  ; r9 = (m+0x100) - ip6 - 8 = room after m_data
0xffffffff8065aabd  cmp r9, rdx              ; vs offset
0xffffffff8065aac0  jge 0xffffffff8065ab88  ; room ≥ offset → copy exactly `offset` bytes
...
0xffffffff8065aae5  lea rcx, [rax - 8]       ; EXT: room = m_len - 8
0xffffffff8065aae9  cmp rcx, rdx; jge 0x8065ab88
0xffffffff8065ab88  call 0xffffffff80461810  ; memmove(ip6, ip6+8, len)
0xffffffff8065ab8d  add qword ptr [rbx + 0x10], 8     ; m_data += 8
0xffffffff8065ab92  add dword ptr [rbx + 0x18], -8    ; m_len -= 8
```

Bounding proof, per path:
- Primary paths copy exactly `rdx = offset` bytes, with the guard having proven
  `room ≥ offset` where `room = (mbuf backing-store end) - ip6 - 8`. Hence
  `dst+len ≤ ip6+8+offset ≤ backing-store end`. For plain mbufs the end is the mbuf object
  (m+0x100, computed above); for EXT mbufs the guard uses the conservative `m_len-8 ≥ offset`
  (guaranteed by the entry check `m_len ≥ offset+8`); the aux-buffer variant (0x8065ab03,
  `test r8d,0x100`) computes its room from `[rbx+0x80]/[rbx+0x88]` and is bounded the same way.
- The "insufficient room" fallbacks (0x8065ab74-0x8065ab85) compute a length algebraically equal
  to `room` and copy at most that — `dst+len` still lands on the backing-store end, never past
  it. They are unreachable for well-formed mbufs anyway, since the entry check gives
  `m_len ≥ offset+8`.
- `offset` itself: bounded by the completion invariant — `offset = ip6af_offset-8 ≤ 65535-40`,
  and `ip6af_offset ≤ m_len` was already required when the fragment was first stored
  (F379's offset came from the same walk that m_pullup/m_len bounded). The prev-nxt patch after
  the delete uses `ip6_get_prevhdr(m, offset)` → an mbuf-relative offset, and writes **1 byte**
  through the m_copyback-class helper (D570-577), not a raw pointer store like F578 — strictly
  safer than FreeBSD 11.1, which dereferences `prvnxtp` directly.
- The final `m->m_pkthdr.len` recompute is a chain sum of `m_len` (D594-600), so the datagram
  length advertised upward equals the bytes actually present.

**Verdict §4: CLEAN.** Every copy is bounded by an explicitly computed backing-store end, with
`offset` independently clamped; Sony is here strictly harder than the FreeBSD 11.1 source it
mirrors.

## 5. Verdict table

| # | Area | Verdict | Notes |
|---|---|---|---|
| 1a | Frag-header presence / m_pullup | **CLEAN** | D14-18; m consumed on every exit |
| 1b | Jumbo plen==0 | **CLEAN** | D41-42 = F193 |
| 1c | M-bit×8 alignment | **CLEAN** | D42; bit-exact equivalent of F207 |
| 1d | frgpartlen==0 | **CLEAN** | D82 — Sony-only rejection, closes degenerate frglen==0 |
| 1e | Atomic fragment fast path | **CLEAN** | D75-76 = F223, no state touched |
| 1f | `off+len` guard 0x8065a782 | **CLEAN** | Accepts exactly `plen_new ∈ [0,65535]`; escape (≥65536) destroys the queue; **unreachable** given §3 inserts; redundant defense-in-depth absent from FreeBSD |
| 2a | Overlap policy | **CLEAN** | D417-431 = F461-485 `#else` drop-incoming; no merge code exists |
| 2b | Duplicate first fragment | **CLEAN** | prev-overlap always fires (frglen ≥ 1 guaranteed by 1d) |
| 2c | fragoff==0 sweep | **CLEAN** | down6 saved pre-free (D356 < D369); icmp6_error consumes m |
| 2d | Concatenation loop 0x8065a6c9-74f | **CLEAN** | `and/+add` are csum fields (F531-534) folded bounded; node/mbuf freed once each; af6dwn pre-saved |
| 3a | Queue identity / hash | **CLEAN** | full 36-byte key compared (D182-189) |
| 3b | unfrglen rewrite | **CLEAN** | F306-310 order kept; sweep revalidates (D354-359) |
| 3c | Per-insert size bound | **CLEAN** | 0x8065a353-362; operands clamped, no 32-bit wrap possible |
| 3d | nfrag / global counters | **CLEAN** | checked every insert (cap 0x83dcc1f4); insert-count accounting exact at teardown; no wrap, no leak |
| 3e | Per-queue cap semantics | **CLEAN** (nuance) | signed `jle`: negative cap = "always drop", not unlimited — operator-visible only |
| 4a | deletefraghdr in-place blit | **CLEAN** | room-guard proven per path; fallbacks still land on store end |
| 4b | split/adj/cat path | **CLEAN** | ENOMEM → clean queue destroy (D563-567) |
| 4c | prev-nxt write | **CLEAN** | 1-byte mbuf-write via offset, safer than F578 raw store |

No DEFECT found. Every attacker-controlled field read by a check (`fragoff`, `frgpartlen`,
`unfrglen`, `offlg`, `plen`) is independently clamped before the check consumes it: `fragoff` by
the 0xf8ff mask, `plen` by field width + m_pullup's `offset ≤ m_len`, `unfrglen` by the
0x10000 compare that immediately follows its store, `frgpartlen` by construction
`≤ 40+0xffff`, and `ip6af_offset` by the insert bound.

**UNKNOWNs (with the exact missing fact):**
1. Sysctl→global mapping (0x83dcc1ec = maxfrags-like, 0x83dcc1e8 = maxfragpackets-like,
   0x83dcc1f0 = per-bucket cap, 0x83dcc1f4 = per-queue cap) is inferred from comparison
   structure only — the image is stripped. Missing fact: the sysctl OID table entry names.
   No safety impact: all are operator-controlled inputs, sign-checked.
2. `or byte ptr [rbx+0x1f],0x10` (0x8065ab96, also 0x8065a7bb region) sets a Sony m_flags bit
   after in-place header edits. Missing fact: its consumer. Marked `[INFERENCE]`: a "packet was
   modified" marker; it cannot be attacker-set to effect (it is only ever ORed in kernel-side).
3. `*offp` input guarantee `offset ≥ 40` (used in §1f's no-negative-plen argument). Missing fact:
   the caller at the ext-header walk was not disassembled. Both the atomic fast path and the
   plen store work for any `offset ≥ 0`, and the completion guard would catch a negative
   `plen_new` anyway (it would fail `ja` and destroy the queue), so the verdict does not depend
   on it.

## 6. Cheapest console experiment

For the memory-safety verdicts above, **no experiment is needed**: the bounds are closed-form
from the quoted instructions; nothing rests on unobserved run-time state.

The single cheapest experiment that would settle UNKNOWN #1 and live-confirm the decoded
overlap policy: from an ordinary IPv6 socket on the bench network, send a 3-packet sequence to
the console — (i) fragment `off=0, plen=48, M=1`; (ii) fragment `off=48, plen=48, M=0`; then
(iii) an **overlapping duplicate** `off=48, plen=56, M=0` — and read the ip6 sysctl counters
before/after. Expected from this audit: (iii) is dropped (frag-dropped counter +1, no
reassembled-increment), the queue from (i)+(ii) still completes on a subsequent non-overlapping
retry, no crash. A single counter readout distinguishes "drop-incoming" (decoded here) from any
Sony-modified "trim/merge" variant, which the binary does not contain — and `sysctl` names for
the four cap globals fall out of the same session for free.
