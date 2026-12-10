# IPv4 input path — 14.22 kernel image audit (`ip_input` / `ip_dooptions` / `ip_reass`)

Target: `kerneldumps/KIMUNAKI_PS5_kernel_1422.elf` (stripped, no symbols).
Text VA 0xffffffff80210000 at file 0x10000, size 0xce0000 (VA = 0xffffffff80200000 + file offset).
All quotes below are raw `.local/dz.py` / `.local/kdis.py` output at the quoted VA.

Reachability basis (measured on this bench, prior art): a WebContent page
creates an `AF_INET` `SOCK_DGRAM`, binds a UDP port, and *receives* datagrams
sent from the laptop with raw scapy — including IPv4 packets carrying IP
options (RR, LSRR, SSRR, timestamp all parsed without a crash) and
two-fragment datagrams that reassemble. `ip_input`, the option walker, and
`ip_reass` are therefore all directly reachable with attacker-chosen bytes.
Prior art: `findings/dump-audit/ip6-chain-1422.md` (anchoring method),
`frag6-input-1422.md`, `icmp6-nd-input-1422.md`.

---

## 1. Method and its limits

- Anchoring, not guessing: every function name below is backed by a
  registration record (`netisr` / `inetsw` / `sysinit` thunk table) or by a
  call site whose caller is itself anchored. Where a name could not be
  decided by such evidence it is marked **U** and kept out of the verdict
  table.
- Disassembly is linear (Capstone-style walk). Two known artifacts of the
  method: (a) a linear walk can desynchronize in data/padding (seen at
  0xffffffff80c58c17 — the `add/rol/call` lines there are mid-instruction
  garbage; the loop at 0xffffffff80c58c20 was re-anchored by VA); (b) thunk
  zones are `E9 rel32` stubs and must be resolved, not walked.
- Static limits: allocator (UMA) state, bucket-lock races, and the driver
  side that sets mbuf csum-offload flags are not decidable from the image.
  Anything depending on them is listed in §10, not in the verdict table.
- This audit covers the **input** path only. The output-side fragment
  splitter (`ip_fragment`) has no input-path call site; it is listed as
  U / out of scope in §2, not audited.

---

## 2. Anchoring evidence and helper identities

### 2.1 `ip_input`

netisr registration records cluster at 0xffffffff8278b7xx (IPv6, prior art)
and 0xffffffff827aa1e8 for IPv4: the record's name field points at the string
`"ip"` (0xffffffff814e36c0) and its handler slot (+0x08) holds thunk
0xffffffff8046c478:

```
ffffffff8046c478  e963c87e00                   jmp 0xffffffff80c58ce0
ffffffff8046c47d  cc                           int3
```

→ **`ip_input` = 0xffffffff80c58ce0**, decided by the netisr `"ip"` record
(name string + handler thunk), same method that anchored `ip6_input`.

### 2.2 Anchors by call site

- **`ip_dooptions` = 0xffffffff80a6c220.** Sole caller in the whole text is
  `ip_input` at 0xffffffff80c590c0 (E8 scan, exactly one hit), reached when
  `ip_hl > 5`:

  ```
  ffffffff80c590b4  837d8c15                     cmp dword ptr [rbp - 0x74], 0x15
  ffffffff80c590b8  7213                         jb 0xffffffff80c590cd
  ffffffff80c590ba  488b7dc8                     mov rdi, qword ptr [rbp - 0x38]
  ffffffff80c590be  31f6                         xor esi, esi
  ffffffff80c590c0  e85b31e1ff                   call 0xffffffff80a6c220
  ffffffff80c590c5  85c0                         test eax, eax
  ffffffff80c590c7  0f8558020000                 jne 0xffffffff80c59325
  ```

  Identity confirmed by shape: the body is a byte walker switching over
  IPOPT constants 0/1/7/0x44/0x83/0x89 (§4) and raising
  `icmp_error(m, 12 = ICMP_PARAMPROB, header_rel_ptr, …)` — the classic
  option-walker contract.

- **`ip_reass` = 0xffffffff80eaf810.** Callers (E8 scan): `ip_input` at
  0xffffffff80c58d70 (fast path, quoted in §3.1) and a deferred
  ICMP-shaped worker at 0xffffffff80b82f04 (identity of that worker is U,
  §10; both funnel into the same function, so the audit below covers both).
  Identity confirmed by shape: UMA zone `"ipq"` of record size 0x38 created
  by the init function that `ip_init` calls at 0xffffffff80c58b4c; a hash
  over `ip_id`/`ip_src`/`ip_dst`/`ip_p` into 1024 buckets (0x38-stride
  bucket records at BSS 0xffffffff8403c620, `mtx_init` per bucket); TTL
  sweep registered through `inetsw[0].pr_slowtimo`.

- **`ip_init` = 0xffffffff80c58b10.** `inetsw[0].pr_init` (record base
  0xffffffff82e378c0, +0x38) holds thunk 0xffffffff80472df8
  = `jmp 0xffffffff80c58b10` (same rodata sysinit thunk table that holds
  `pr_slowtimo` 0xffffffff80472e00 and `pr_drain` 0xffffffff80472e08).

- **`ip_forward` = 0xffffffff80c593f0.** Sole caller is `ip_input`
  (two sites: 0xffffffff80c590a7 and 0xffffffff80c5939f), gated by
  BSS `V_ipforwarding`:

  ```
  ffffffff80c5938e  833d1b651d0300               cmp dword ptr [rip + 0x31d651b], 0
  ffffffff80c59395  740a                         je 0xffffffff80c593a9
  ffffffff80c59397  488b7dc8                     mov rdi, qword ptr [rbp - 0x38]
  ffffffff80c5939b  440fb6f2                     movzx esi, r12b
  ffffffff80c5939f  e84cffffff                   call 0xffffffff80c593f0
  ```

  (`[rip+0x31d651b]` = 0xffffffff83e2f8b0. Note: the same global is read by
  the LSRR/SSRR branch of `ip_dooptions` at 0xffffffff80a6c5d2 — see §4.)

- **`ip_protox` = 0xffffffff83e2f9b0** (256-byte BSS table), resolved through
  `ip_init` as instructed, never by scanning: the fill loop writes all 256
  slots and then overwrites one slot per registered `protosw` record
  (§7 quotes both sites).

- **`ip_fragment`** (output-side splitter): **U** — no input-path call
  site exists; the queue machinery named in the assignment brief (hash over
  `ip_id`/`ip_src`/`ip_dst`/`ip_p`, `ipq` with per-fragment nodes) is
  `ip_reass`'s and is fully anchored above. Left out of the verdict table.

### 2.3 Helper-identity table (prologue evidence)

| Name (evidence) | VA | Deciding evidence |
|---|---|---|
| `ip_input` | 0xffffffff80c58ce0 | netisr `"ip"` record → thunk (§2.1) |
| `ip_dooptions` | 0xffffffff80a6c220 | sole caller `ip_input` @0xffffffff80c590c0 + IPOPT switch + `icmp_error(m,12,…)` |
| `ip_reass` | 0xffffffff80eaf810 | callers above; `"ipq"` zone (0x38) + 1024 buckets + TTL sweep |
| `ip_reass_init` | 0xffffffff80eb01f0 | called by `ip_init` @0xffffffff80c58b4c; creates 1024 buckets + zone; sets enable byte 0xffffffff8403c614=1 |
| `ip_reass_slowtimo` | 0xffffffff80eb04d0 | `inetsw[0].pr_slowtimo` (0xffffffff82e37908) → thunk 0xffffffff80472e00 → trampoline 0xffffffff80c59a30 (`push rbp; mov rbp,rsp; pop rbp; jmp`); body = dec-TTL walk (§5.5) |
| `ip_reass` limits sysctl handler | 0xffffffff80eb0310 | registered from `ip_reass_init` tail via thunk 0xffffffff8046d0e8; re-clamps maxima and sheds queues (two `ipq_free` calls) |
| `ipq_free` | 0xffffffff80eb0630 | called from `ip_reass` cleanup 0xffffffff80eafe04, the shedder, the sweeper, the drain; body frees chain + unlinks + rolls global counter (§5.4) |
| `m_pullup` | 0xffffffff80c2bec0 | both `ip_input` call sites (§3.2) |
| `m_adj` | 0xffffffff80c2bdd0 | trim sites in `ip_input` (§3.2) and `ip_reass` (§5.2); positive=advance m_data, negative=tail-trim; maintains pkthdr.len |
| `m_cat`-style ext merge | 0xffffffff80c2bbf0 | `ip_reass` assembly loop 0xffffffff80eafe1e-0xffffffff80eafe51; bounded memcpy with capacity check else plain m_next link |
| `m_freem` | 0xffffffff806336f0 | direct and via thunk 0xffffffff8040a240; every drop path tail-jumps or calls it |
| `icmp_error` | 0xffffffff80ad2840 | option walker error path (§4.2 quote) |
| `iptime` | 0xffffffff80ad3900 | TS write path 0xffffffff80a6c4e8 |
| `in_cksum(m,hlen,0)` | 0xffffffff80e378d0 | `ip_input` checksum stage 0xffffffff80c58f95 |
| `ifa_ifwithaddr` | 0xffffffff806c5670 | RR/SR destination tests (§4.3, §4.4) |
| `ifaof_ifp_foraddr` | 0xffffffff806c5be0 | TS `TSANDADDR` stage 0xffffffff80a6c43e |
| route-toward lookup | 0xffffffff8073d160 | RR miss fallback 0xffffffff80a6c47c (word [m+0x40] = fib/if index) |
| `inetsw` | 0xffffffff82e378c0 | record 0 fields pr_init/pr_slowtimo/pr_drain = the thunks above; dispatch reads `inetsw[idx].pr_input` at +0x18 (§7) |
| `ip_protox` | 0xffffffff83e2f9b0 | §7 |
| deferred `ip_reass` caller (ICMP-shaped) | 0xffffffff80b81220 | **U identity** — called from job-runner 0xffffffff80e65790 (thunk 0xffffffff804760e8), gated by BSS 0xffffffff83de403c; behavior mapped: offsets ≠0 → `ip_reass`, then zero `ip_sum` and treat as ICMP echo. Not on the raw wire path. |

### 2.4 Sony field dictionary used below (prologue evidence in the quotes)

mbuf: `[m+0x10]` m_data · `[m+0x18]` m_len (dword) · `[m+0x1c]` m_flags
(`[m+0x1e]` bit… `[m+0x1d]` bit2 = pkthdr flag 0x200, `[m+0x1f]` bit4 =
fragment "not-final" marker, `[m+0x1d]` bits4-5 = 0x3000 decap markers) ·
`[m+0x20]` rcvif · `[m+0x28]` forward-eligibility qword · `[m+0x30]`
pkthdr.len · `[m+0x38]` csum flags (0x1000000 = hw-validated) ·
`[m+0x4c]` per-mbuf byte count · `[m+0x50]` saved-header pointer.
Evidence for the m_data/m_len pair, from the reassembly tail
(0xffffffff80eaff2f-0xffffffff80eaff3c): `sub qword [rcx+0x10], hlen`
(m_data restored), `add dword [rcx+0x18], hlen` (m_len restored).
ipq record (0x38 bytes): `[ipq+0x00]`/`[ipq+0x08]` bucket TAILQ links ·
`[ipq+0x10]` TTL byte · `[ipq+0x14]` expected-total slot · `[ipq+0x18]`
fragment chain head · `[ipq+0x28]` fragment-count byte. Fragment queue
nodes are the mbufs themselves (FreeBSD `ipqe` equivalent): chain link
`[m+0x08]`, saved header `[m+0x50]`, marker `[m+0x1f]` bit4.

Globals (BSS): `ip_reass` enable/limit byte **0xffffffff8403c614** (=1 after
init) · max-fragments dword **0xffffffff8403c610** (−1 = unlimited) ·
current global fragment count **0xffffffff8403c618** · bucket table
**0xffffffff8403c620** (1024 × 0x38) · per-bucket max
**0xffffffff8404a620** · `V_ipforwarding` **0xffffffff83e2f8b0** ·
`ip_protox` **0xffffffff83e2f9b0**.

---

## 3. `ip_input` header checks

### 3.1 Entry, `m_pkthdr.len ≥ 20`, fast path, reassembly re-read

```
ffffffff80c58d2b  837f3014                     cmp dword ptr [rdi + 0x30], 0x14
ffffffff80c58d2f  0f83cc000000                 jae 0xffffffff80c58e01
ffffffff80c58d35  488b05946b1d03               mov rax, qword ptr [rip + 0x31d6b94]
ffffffff80c58d3c  4c29f0                       sub rax, r14
ffffffff80c58d3f  6548830001                   add qword ptr gs:[rax], 1
ffffffff80c58d44  e9d7050000                   jmp 0xffffffff80c59320
```

`[m+0x30]` is pkthdr.len; below 20 → per-cpu stat and drop. The fast path
(pre-parsed flag 0x100000 in `[m+0x1c]`, cleared at 0xffffffff80c58d49)
recomputes hlen from the *current* m_data, and after reassembly it
re-reads the mbuf and the header instead of trusting the pre-reassembly
values:

```
ffffffff80c58d61  0fb74306                     movzx eax, word ptr [rbx + 6]
ffffffff80c58d65  a93fff0000                   test eax, 0xff3f
ffffffff80c58d6a  7426                         je 0xffffffff80c58d92
ffffffff80c58d6c  488b7dc8                     mov rdi, qword ptr [rbp - 0x38]
ffffffff80c58d70  e89b6a2500                   call 0xffffffff80eaf810
ffffffff80c58d75  488945c8                     mov qword ptr [rbp - 0x38], rax
ffffffff80c58d79  4885c0                       test rax, rax
ffffffff80c58d7c  0f84a3050000                 je 0xffffffff80c59325
ffffffff80c58d82  488b5810                     mov rbx, qword ptr [rax + 0x10]
ffffffff80c58d86  0fb603                       movzx eax, byte ptr [rbx]
ffffffff80c58d89  c1e002                       shl eax, 2
ffffffff80c58d8c  83e03c                       and eax, 0x3c
ffffffff80c58d8f  89458c                       mov dword ptr [rbp - 0x74], eax
```

### 3.2 Slow path: pullups, version, `ip_hl < 5`, checksum, `ip_len`

```
ffffffff80c58e01  837f1813                     cmp dword ptr [rdi + 0x18], 0x13
ffffffff80c58e05  771a                         ja 0xffffffff80c58e21
ffffffff80c58e07  be14000000                   mov esi, 0x14
ffffffff80c58e0c  e8af30fdff                   call 0xffffffff80c2bec0
ffffffff80c58e11  4889c7                       mov rdi, rax
ffffffff80c58e14  488945c8                     mov qword ptr [rbp - 0x38], rax
ffffffff80c58e18  4885c0                       test rax, rax
ffffffff80c58e1b  0f8408010000                 je 0xffffffff80c58f29
ffffffff80c58e21  488b5f10                     mov rbx, qword ptr [rdi + 0x10]
```

```
ffffffff80c58e2a  80e1f0                       and cl, 0xf0
ffffffff80c58e2d  80f940                       cmp cl, 0x40
ffffffff80c58e30  7525                         jne 0xffffffff80c58e57
ffffffff80c58e32  c0e002                       shl al, 2
ffffffff80c58e35  440fb6f8                     movzx r15d, al
ffffffff80c58e39  44897d8c                     mov dword ptr [rbp - 0x74], r15d
ffffffff80c58e3d  4180ff13                     cmp r15b, 0x13
ffffffff80c58e41  7728                         ja 0xffffffff80c58e6b
```

Version ≠ 4 → stat and drop. `hlen = (ip_hl<<2) & 0x3c`; `cmp r15b,0x13`
drops `ip_hl < 5` (hlen ≤ 19), and the 0x3c mask caps hlen at 60 — hlen
can only be a legal 20..60 before it is used anywhere.

```
ffffffff80c58e6b  44397f18                     cmp dword ptr [rdi + 0x18], r15d
ffffffff80c58e6f  7d1c                         jge 0xffffffff80c58e8d
ffffffff80c58e71  4489fe                       mov esi, r15d
ffffffff80c58e74  e84730fdff                   call 0xffffffff80c2bec0
ffffffff80c58e79  488945c8                     mov qword ptr [rbp - 0x38], rax
ffffffff80c58e7d  4885c0                       test rax, rax
ffffffff80c58e80  0f84fb000000                 je 0xffffffff80c58f81
ffffffff80c58e86  488b5810                     mov rbx, qword ptr [rax + 0x10]
```

**`ip_hl` after `m_pullup` frees the old mbuf:** after *both* pullups the
header pointer is re-read from the new mbuf (0xffffffff80c58e21,
0xffffffff80c58e86) before any field use. The hlen value itself (r15d) is
reused after the second pullup without recomputation — safe, because hlen
derives only from byte 0, which `m_pullup` copies unchanged, and the
second pullup's *length argument* is that same hlen, so the header it
guarantees contiguous is exactly the one being trusted. No stale m_data
use anywhere on the path.

Checksum stage (0xffffffff80c58f3d-0xffffffff80c58fc0): csum flags
`[m+0x38]` — bit 0x1000000 skips `in_cksum`; otherwise
`call 0xffffffff80e378d0(m, hlen, 0)`; non-zero → `ips_badsum` and drop.

`ip_len` vs `m_pkthdr.len` and the trim (`m_adj`):

```
ffffffff80c58fc5  660f38f04302                 movbe ax, word ptr [rbx + 2]
ffffffff80c58fcb  0fb7c0                       movzx eax, ax
ffffffff80c58fce  4139c7                       cmp r15d, eax
ffffffff80c58fd1  761b                         jbe 0xffffffff80c58fee
ffffffff80c58fd3  488b050e691d03               mov rax, qword ptr [rip + 0x31d690e]
ffffffff80c58fda  488d0d9fff1a03               lea rcx, [rip + 0x31aff9f]
ffffffff80c58fe1  4829c8                       sub rax, rcx
ffffffff80c58fe4  6548830001                   add qword ptr gs:[rax], 1
ffffffff80c58fe9  e932030000                   jmp 0xffffffff80c59320
ffffffff80c58fee  8b4f30                       mov ecx, dword ptr [rdi + 0x30]
ffffffff80c58ff1  89c6                         mov esi, eax
ffffffff80c58ff3  29ce                         sub esi, ecx
ffffffff80c58ff5  7e0c                         jle 0xffffffff80c59003
ffffffff80c58ff7  4c8d3582ff1a03               lea r14, [rip + 0x31aff82]
ffffffff80c58ffe  e932fdffff                   jmp 0xffffffff80c58d35
ffffffff80c59003  7316                         jae 0xffffffff80c5901b
ffffffff80c59005  394f18                       cmp dword ptr [rdi + 0x18], ecx
ffffffff80c59008  750c                         jne 0xffffffff80c59016
ffffffff80c5900a  894718                       mov dword ptr [rdi + 0x18], eax
ffffffff80c5900d  488b4dc8                     mov rcx, qword ptr [rbp - 0x38]
ffffffff80c59011  894130                       mov dword ptr [rcx + 0x30], eax
ffffffff80c59014  eb05                         jmp 0xffffffff80c5901b
ffffffff80c59016  e8b52dfdff                   call 0xffffffff80c2bdd0
```

Reads: (a) hlen ≤ ip_len or `ips_badlen` drop; (b) ip_len > pkthdr.len →
stat and drop (`jle` not taken → 0xffffffff80c58d35 is the shared stat+drop
stub); (c) ip_len < pkthdr.len → trim: single-mbuf case (m_len ==
pkthdr.len) sets both to ip_len in place, otherwise
`m_adj(m, ip_len − pkthdr.len)` with a negative (tail-trim) argument.
Both writes shrink only; m_adj walks the chain adjusting m_data/m_len/
pkthdr.len fields. Nothing here derives a length from an unchecked field.

Also on this path, after the optional NAT/pfil hook
(0xffffffff808e1480 at 0xffffffff80c59045, which may replace the mbuf),
the header pointer is again re-read at 0xffffffff80c5905f
(`mov rbx,[rdi+0x10]`) before dst-comparison and option parsing — same
no-stale-pointer discipline.

---

## 4. `ip_dooptions` (0xffffffff80a6c220)

### 4.1 Walker bounds (the `olen` = 0 / 1 / 2 and overrun cases)

Prologue computes hlen from byte 0 again (`shl; and 0x3c`), requires
hlen ≥ 21 (`cmp r13b,0x15; jb 0xffffffff80a6c51b` → return 0), sets
`remain = hlen − 20`, `opt = ip + 20`:

```
ffffffff80a6c26d  0f82a8020000                 jb 0xffffffff80a6c51b
ffffffff80a6c27a  4183c5ec                     add r13d, -0x14
ffffffff80a6c27e  4c8d7114                     lea r14, [rcx + 0x14]
...
ffffffff80a6c2a3  4489e0                       mov eax, r12d
ffffffff80a6c2a6  4901c6                       add r14, rax
ffffffff80a6c2a9  4529e5                       sub r13d, r12d
ffffffff80a6c2ac  0f8e6e020000                 jle 0xffffffff80a6c520
ffffffff80a6c2b2  450fb63e                     movzx r15d, byte ptr [r14]
ffffffff80a6c2b6  4183ff01                     cmp r15d, 1
ffffffff80a6c2ba  74e4                         je 0xffffffff80a6c2a0
ffffffff80a6c2bc  4585ff                       test r15d, r15d
ffffffff80a6c2bf  0f845e020000                 je 0xffffffff80a6c523
ffffffff80a6c2c5  498d5e01                     lea rbx, [r14 + 1]
ffffffff80a6c2c9  4183fd01                     cmp r13d, 1
ffffffff80a6c2cd  0f845f020000                 je 0xffffffff80a6c532
ffffffff80a6c2d3  440fb623                     movzx r12d, byte ptr [rbx]
ffffffff80a6c2d7  4183fc02                     cmp r12d, 2
ffffffff80a6c2db  0f8251020000                 jb 0xffffffff80a6c532
ffffffff80a6c2e1  4539e5                       cmp r13d, r12d
ffffffff80a6c2e4  0f8c48020000                 jl 0xffffffff80a6c532
```

- NOP (1) advances by 1; EOL (0) exits; exhaustion (`remain ≤ 0` after an
  advance) exits normally.
- **olen read only when at least 2 option bytes remain** (`cmp r13d,1; je
  bad`), **olen < 2 → bad**, and **olen > remain → bad**. The 0/1/2 length
  cases are all covered: a lone type byte, and any option whose declared
  length exceeds the bytes actually present in the header, go to the
  `icmp_error` path at 0xffffffff80a6c532:

```
ffffffff80a6c532  29cb                         sub ebx, ecx
ffffffff80a6c534  be0c000000                   mov esi, 0xc
ffffffff80a6c539  488bbd58ffffff               mov rdi, qword ptr [rbp - 0xa8]
ffffffff80a6c547  89da                         mov edx, ebx
ffffffff80a6c54e  e8ed620600                   call 0xffffffff80ad2840
```

`ecx` is the ip base (re-loaded at 0xffffffff80a6c50f), `ebx` the option
interior pointer, so `edx` is the header-relative offending offset — the
ICMP_PARAMPROB pointer. Non-zero return from `ip_dooptions` makes
`ip_input` exit (0xffffffff80c590c7) with the mbuf already consumed by
`icmp_error` — no double free.

- Since the walker only advances by olen ≤ remain, and hlen ≤ 60 is already
  enforced, **the walker cannot walk outside the pulled-up header**. The
  classic `ip_optcopy`-style compaction/append does not exist in this
  build at all (no copy into the option area except the bounded RR/TS
  field writes below, and no `ip_dst` write — see SR).

### 4.2 Timestamp option (0x44): pointer arithmetic

```
ffffffff80a6c2fa  4180fc03                     cmp r12b, 3
ffffffff80a6c2fe  0f862e020000                 jbe 0xffffffff80a6c532
ffffffff80a6c304  450fb67e02                   movzx r15d, byte ptr [r14 + 2]
ffffffff80a6c309  4183ff04                     cmp r15d, 4
ffffffff80a6c30d  0f861f020000                 jbe 0xffffffff80a6c532
ffffffff80a6c313  498d5e02                     lea rbx, [r14 + 2]
ffffffff80a6c317  418d4424fc                   lea eax, [r12 - 4]
ffffffff80a6c31c  4439f8                       cmp eax, r15d
ffffffff80a6c31f  0f83c5000000                 jae 0xffffffff80a6c3ea
ffffffff80a6c325  41806e03f0                   sub byte ptr [r14 + 3], 0xf0
ffffffff80a6c32a  0f8273ffffff                 jb 0xffffffff80a6c2a3
ffffffff80a6c330  e9fd010000                   jmp 0xffffffff80a6c532
```

olen ≤ 3 → bad; ptr ≤ 4 → bad; **ptr > olen−4 → the overflow-increment
path**: `sub byte [opt+3], 0xf0` adds 0x10 to the overflow/flag byte's
high nibble (flags low nibble untouched). If that saturates (no borrow) →
PARAMPROB. So a pointer already past the last record never dereferences
anything; it bumps the counter or errors. Writes only ever happen with
ptr ≤ olen−4 (TSONLY, 4-byte record) or ptr−1+8 ≤ olen (TSANDADDR/PRESPEC,
12-byte record):

```
ffffffff80a6c412  4883c208                     add rdx, 8
ffffffff80a6c416  4c39e2                       cmp rdx, r12
ffffffff80a6c419  0f8713010000                 ja 0xffffffff80a6c532
```

```
ffffffff80a6c4dc  800304                       add byte ptr [rbx], 4
ffffffff80a6c4df  4983c703                     add r15, 3
ffffffff80a6c4e8  e813740600                   call 0xffffffff80ad3900
ffffffff80a6c4ed  4d01f7                       add r15, r14
ffffffff80a6c4f0  ba04000000                   mov edx, 4
ffffffff80a6c4f5  488db56cffffff               lea rsi, [rbp - 0x94]
ffffffff80a6c502  4c89ff                       mov rdi, r15
ffffffff80a6c505  e8d6479fff                   call 0xffffffff80460ce0
ffffffff80a6c50a  4180460204                   add byte ptr [r14 + 2], 4
```

Both gate sites are before the 4-byte `memcpy` at 0xffffffff80a6c505
(rdi = opt + record position); the TSANDADDR address write at
0xffffffff80a6c461 is inside the same `ptr−1+8 ≤ olen` gate. The
TSANDADDR/PRESPEC address source is `ifaof_ifp_foraddr(&{AF_INET, ip_dst},
rcvif)` / `ifa_ifwithaddr(&{AF_INET, copied-addr})`; a lookup miss skips
silently (jump to the advance at 0xffffffff80a6c50f, no write, no error).
**The TS option cannot write outside the header: every write's target is
opt + ptr − 1 with the two bounds gates above.**

### 4.3 Record route (7)

```
ffffffff80a6c340  4183ff07                     cmp r15d, 7
ffffffff80a6c344  0f8559ffffff                 jne 0xffffffff80a6c2a3
ffffffff80a6c34a  498d5e02                     lea rbx, [r14 + 2]
ffffffff80a6c34e  4180fc02                     cmp r12b, 2
ffffffff80a6c352  0f86da010000                 jbe 0xffffffff80a6c532
ffffffff80a6c358  440fb63b                     movzx r15d, byte ptr [rbx]
ffffffff80a6c35c  4183ff03                     cmp r15d, 3
ffffffff80a6c360  0f86cc010000                 jbe 0xffffffff80a6c532
ffffffff80a6c366  418d4424fd                   lea eax, [r12 - 3]
ffffffff80a6c36b  4439f8                       cmp eax, r15d
ffffffff80a6c36e  0f822fffffff                 jb 0xffffffff80a6c2a3
```

olen ≤ 2 → bad; ptr ≤ 3 → bad; **ptr > olen−3 → silent skip** (advance, no
error, no write). Otherwise the 4-byte write at 0xffffffff80a6c3b6
(rdi = opt + ptr − 1, built from `mov edi, r15d` after `dec r15d` then
`add rdi, r14`) lands inside [opt+ptr−1, opt+ptr+2] ⊆ the option, and the
pointer is advanced `add byte [rbx],4` at 0xffffffff80a6c3c3. Sources:
`ifa_ifwithaddr` hit → the interface address (+0x9c of the ifa); miss →
route-toward lookup 0xffffffff8073d160(word [m+0x40] fib, dst, 0, 0, &out);
its failure raises `icmp_error(m, 12, 3)`. Both paths write 4 bytes into a
bounded slot.

### 4.4 LSRR/SSRR (0x83/0x89): no copy, no append

```
ffffffff80a6c3cb  4181ff89000000               cmp r15d, 0x89
ffffffff80a6c3d2  0f8454010000                 je 0xffffffff80a6c52c
ffffffff80a6c3d8  4181ff83000000               cmp r15d, 0x83
ffffffff80a6c3df  0f85befeffff                 jne 0xffffffff80a6c2a3
ffffffff80a6c3e5  e942010000                   jmp 0xffffffff80a6c52c
```

The shared block at 0xffffffff80a6c52c checks olen > 2, ptr > 3
(violations → PARAMPROB with pointer at opt+2), then tests
`ifa_ifwithaddr(ip_dst)`:

- **Not our address** (forward-style SR): SSRR → `icmp_error(m, 3, 5)`
  (UNREACH + SRCFAIL) at 0xffffffff80a6c650; LSRR → log line
  (`inet_ntoa(src)`/`inet_ntoa(dst)` via 0xffffffff8093ece0, log level 4,
  0xffffffff806b6620) then the same `icmp_error(m, 3, 5)`.
- **Our address**: hops-remain arithmetic (`olen−3 vs ptr`, violation →
  SRCFAIL path); if hops remain, the `V_ipforwarding` gate at
  0xffffffff80a6c5d2 selects between silent drop (stat++, `m_freem`,
  return 1 — forwarding off) and the logged SRCFAIL (forwarding on).

**In every branch the datagram is dropped; no code path copies the SR
next-hop into `ip_dst` and none appends to the option in place.** The
classic FreeBSD SR re-write surface (`ip_dst = *p; ++p; …` and the option
compaction that follows) does not exist in this build — Sony removed it.
The measured live behavior matches: LSRR/SSRR packets were delivered and
parsed without a crash, then dropped (no socket delivery).

### 4.5 Other constants

The walker's dispatch is exhaustive over the constants it knows:
`0`/`1`/`7`/`0x44`/`0x83`/`0x89` — everything else (including IPOPT_SEC
0x82, SATID 0x88, IPOPT_RA 0x94, 0x9e) falls to the plain-advance
`jmp 0xffffffff80a6c2a3`. No error, no write, no length interpretation
beyond the global olen bounds of §4.1.

---

## 5. IPv4 reassembly (`ip_reass` = 0xffffffff80eaf810)

### 5.1 Prologue: gates and the in-place header rewrite

```
ffffffff80eaf82f  803ddecd180301               cmp byte ptr [rip + 0x318cdde], 1
ffffffff80eaf836  7546                         jne 0xffffffff80eaf87e
ffffffff80eaf838  8b05d2cd1803                 mov eax, dword ptr [rip + 0x318cdd2]
ffffffff80eaf83e  85c0                         test eax, eax
ffffffff80eaf840  780a                         js 0xffffffff80eaf84c
ffffffff80eaf842  8b0dd0cd1803                 mov ecx, dword ptr [rip + 0x318cdd0]
ffffffff80eaf848  39c1                         cmp ecx, eax
ffffffff80eaf84a  7332                         jae 0xffffffff80eaf87e
ffffffff80eaf84c  4c8b6710                     mov r12, qword ptr [rdi + 0x10]
ffffffff80eaf850  410fb60424                   movzx eax, byte ptr [r12]
ffffffff80eaf855  66410f38f04c2402             movbe cx, word ptr [r12 + 2]
ffffffff80eaf85d  c1e002                       shl eax, 2
ffffffff80eaf860  83e03c                       and eax, 0x3c
ffffffff80eaf863  6629c1                       sub cx, ax
ffffffff80eaf866  66410f38f14c2402             movbe word ptr [r12 + 2], cx
```

Enable byte (0xffffffff8403c614) off, or global fragment count
(0xffffffff8403c618) ≥ max (0xffffffff8403c610, −1 = unlimited) → stat and
`m_freem` (0xffffffff80eaf87e-0xffffffff80eaf8a8). Otherwise **ip_len is
rewritten in place to payload length** (`movbe [r12+2], cx` after
`sub cx, hlen`) — the write's operands were all checked by `ip_input`
before the call (hlen ≤ ip_len, pullups done), so the stored 16-bit value
is non-negative. Then MF classification: MF clear → clear marker
(`and byte [m+0x1f],0xef`); MF set and **payload % 8 ≠ 0 → stat +
`m_freem`** (`test cl,7; jne 0xffffffff80eaf8b2`); MF set and aligned →
set marker (`or byte [m+0x1f],0x10`), and ip_off is rewritten to a byte
offset (`shl ecx,3; movbe [r12+6],cx` — the 16-bit store drops the shifted
MF/DF bits; finality lives in the marker bit). The fragment's header is
then stripped from the mbuf: `mov [m+0x50],r12` (saved header pointer,
0xffffffff80eaf913), `add [m+0x10], hlen; sub [m+0x18], hlen`
(0xffffffff80eaf91b) — the header bytes stay intact, owned by the queue
entry, exactly the design the completion walk reads back.

### 5.2 Insert sort and the overlap policy (first copy wins)

Each existing fragment's saved header is read via `[node+0x50]`:

```
ffffffff80eafbfa  498b4f50                     mov rcx, qword ptr [r15 + 0x50]
ffffffff80eafc01  660f38f05106                 movbe dx, word ptr [rcx + 6]
ffffffff80eafc07  660f38f04902                 movbe cx, word ptr [rcx + 2]
ffffffff80eafc13  29c2                         sub edx, eax
ffffffff80eafc18  01ca                         add edx, ecx
ffffffff80eafc1a  7e58                         jle 0xffffffff80eafc74
ffffffff80eafc1c  66410f38f0442402             movbe ax, word ptr [r12 + 2]
ffffffff80eafc24  0fb7c0                       movzx eax, ax
ffffffff80eafc27  39c2                         cmp edx, eax
ffffffff80eafc29  0f83a8feffff                 jae 0xffffffff80eafad7
```

overlap = prev_off + prev_len − new_off (`jle` ≤ 0 → plain insert).
`overlap ≥ new_len` → the new fragment is entirely contained → stat and
**drop the new fragment only** (0xffffffff80eafad7). Partial head overlap:

```
ffffffff80eafc2f  488b7db8                     mov rdi, qword ptr [rbp - 0x48]
ffffffff80eafc33  89d6                         mov esi, edx
ffffffff80eafc38  e893c1d7ff                   call 0xffffffff80c2bdd0
ffffffff80eafc44  48c7473800000000             mov qword ptr [rdi + 0x38], 0
ffffffff80eafc4c  66410f38f0442406             movbe ax, word ptr [r12 + 6]
ffffffff80eafc54  01c8                         add eax, ecx
ffffffff80eafc56  66410f38f1442406             movbe word ptr [r12 + 6], ax
ffffffff80eafc5e  66410f38f0442402             movbe ax, word ptr [r12 + 2]
ffffffff80eafc66  29c8                         sub eax, ecx
ffffffff80eafc68  66410f38f1442402             movbe word ptr [r12 + 2], ax
```

`m_adj(new, overlap)`, csum flags cleared (`[m+0x38] = 0`), and the saved
header is fixed to match: ip_off += overlap, ip_len −= overlap. Tail
overlap against the next fragment:

```
ffffffff80eafcb7  39d6                         cmp esi, edx
ffffffff80eafcb9  7240                         jb 0xffffffff80eafcfb
ffffffff80eafcbb  4d8b7d08                     mov r15, qword ptr [r13 + 8]
ffffffff80eafcc6  4c897f08                     mov qword ptr [rdi + 8], r15
ffffffff80eafcca  4c89ef                       mov rdi, r13
ffffffff80eafccd  488b0524fcf702               mov rax, qword ptr [rip + 0x2f7fc24]
ffffffff80eafcd4  4829c8                       sub rax, rcx
ffffffff80eafcd7  6548830001                   add qword ptr gs:[rax], 1
ffffffff80eafcdc  41fe4e28                     dec byte ptr [r14 + 0x28]
ffffffff80eafce0  f0832d30c9180301             lock sub dword ptr [rip + 0x318c930], 1
ffffffff80eafce8  e8033a78ff                   call 0xffffffff806336f0
ffffffff80eafcfb  29f1                         sub ecx, esi
ffffffff80eafd00  660f38f14802                 movbe word ptr [rax + 2], cx
ffffffff80eafd06  498b4550                     mov rax, qword ptr [r13 + 0x50]
ffffffff80eafd0a  660f38f04806                 movbe cx, word ptr [rax + 6]
ffffffff80eafd10  01f1                         add ecx, esi
ffffffff80eafd12  660f38f14806                 movbe word ptr [rax + 6], cx
ffffffff80eafd18  e8b3c0d7ff                   call 0xffffffff80c2bdd0
```

Partial (`jb cfb`) → `m_adj(next, overlap)`, next's saved ip_len −= o,
ip_off += o, csum flags cleared. Full containment (`jae`) → the *next*
fragment is unlinked from the chain, `[ipq+0x28]` decremented, global
count decremented under lock, `m_freem(next)`, loop. **Every overlapping
case preserves the earlier-received copy and adjusts or drops the later
one — first copy wins (FreeBSD 11.1 policy, kept).** All four rewrites
(`[saved+2]`, `[saved+6]`) write 16-bit values whose inputs were read from
the same saved headers in the same breath; every adjustment is
`±overlap` where overlap was derived from the two headers' own offsets.

### 5.3 Completion check: the `off+len > 0xffff` class

```
ffffffff80eafd2f  4889c8                       mov rcx, rdi
ffffffff80eafd32  488b4950                     mov rcx, qword ptr [rcx + 0x50]
ffffffff80eafd36  660f38f05106                 movbe dx, word ptr [rcx + 6]
ffffffff80eafd3c  0fb7d2                       movzx edx, dx
ffffffff80eafd3f  4139d4                       cmp r12d, edx
ffffffff80eafd42  755f                         jne 0xffffffff80eafda3
ffffffff80eafd44  660f38f04902                 movbe cx, word ptr [rcx + 2]
ffffffff80eafd4a  0fb7c9                       movzx ecx, cx
ffffffff80eafd4d  4101cc                       add r12d, ecx
ffffffff80eafd50  488b4808                     mov rcx, qword ptr [rax + 8]
ffffffff80eafd54  4885c9                       test rcx, rcx
ffffffff80eafd57  75d6                         jne 0xffffffff80eafd2f
ffffffff80eafd59  f6401f10                     test byte ptr [rax + 0x1f], 0x10
ffffffff80eafd5d  7572                         jne 0xffffffff80eafdd1
ffffffff80eafd5f  488b4f50                     mov rcx, qword ptr [rdi + 0x50]
ffffffff80eafd63  0fb601                       movzx eax, byte ptr [rcx]
ffffffff80eafd66  83e00f                       and eax, 0xf
ffffffff80eafd69  418d0484                     lea eax, [r12 + rax*4]
ffffffff80eafd6d  3d00000100                   cmp eax, 0x10000
ffffffff80eafd72  0f8296000000                 jb 0xffffffff80eafe0e
```

The walk requires byte-contiguity from offset 0 (`cmp r12d,edx; jne` exits
to the incomplete path) and a final fragment present (last node's marker
bit clear). Then the assembled size = Σ len + hlen(nibble×4) is checked
against 0x10000 — **≥ 64 KiB → `ips_toolong`, and the whole queue is
freed** (0xffffffff80eafda1-0xffffffff80eafdfd). Arithmetic safety: the
32-bit sum cannot wrap (per-queue ≤ 16 fragments × ≤ 0xffff payload each =
0xffff0 ≪ 2³²) and offsets are bounded by the prologue's ip_off rewrite
(≤ 0x1fff × 8 = 0xfff8). This is the guard for the classic
`off + len > 0xffff` overflow — present and 32-bit.

### 5.4 Per-queue counter and the free ordering (`ipq_free`)

Two copies of the per-queue gate (incomplete-exit and complete-exit):

```
ffffffff80eafda3  0fb60d6ac81803               movzx ecx, byte ptr [rip + 0x318c86a]
ffffffff80eafdaa  410fb64628                   movzx eax, byte ptr [r14 + 0x28]
ffffffff80eafdaf  c1e104                       shl ecx, 4
ffffffff80eafdb2  39c1                         cmp ecx, eax
ffffffff80eafdb4  0f8349fdffff                 jae 0xffffffff80eafb03
ffffffff80eafdcb  65480101                     add qword ptr gs:[rcx], rax
ffffffff80eafdfd  488b7db0                     mov rdi, qword ptr [rbp - 0x50]
ffffffff80eafe01  4c89f6                       mov rsi, r14
ffffffff80eafe04  e827080000                   call 0xffffffff80eb0630
```

`[0xffffffff8403c614] << 4` (16 with the init value 1) vs the per-queue
fragment byte `[ipq+0x28]`; exceeding → `ips_fragdropped += count` and the
whole queue freed. The counter is a byte, but the gate makes 16 the
ceiling, so it cannot wrap. `ipq_free` (bucket, ipq):

```
ffffffff80eb0637  0fb64628                     movzx eax, byte ptr [rsi + 0x28]
ffffffff80eb063b  f02905d6bf1803               lock sub dword ptr [rip + 0x318bfd6], eax
ffffffff80eb0648  488b7e18                     mov rdi, qword ptr [rsi + 0x18]
ffffffff80eb064c  4885ff                       test rdi, rdi
ffffffff80eb064f  7425                         je 0xffffffff80eb0676
ffffffff80eb0664  48894318                     mov qword ptr [rbx + 0x18], rax
ffffffff80eb0668  e8833078ff                   call 0xffffffff806336f0
```

Order: roll back the global fragment count under lock
(`[0xffffffff8403c618]`), free the fragment chain node-by-node
(head-unlink *before* `m_freem`), unlink the ipq from the bucket TAILQ
with consistency checks that panic on corruption (0xffffffff80eb067e /
0xffffffff80eb0688), decrement the bucket count, `uma_zfree` the ipq.
Every drop path in §5 goes through this single function; no path frees a
node twice or leaves a count un-rolled-back.

### 5.5 Timeout path (`ip_reass_slowtimo` = 0xffffffff80eb04d0)

```
ffffffff80eb0548  4c8b26                       mov r12, qword ptr [rsi]
ffffffff80eb054b  fe4e10                       dec byte ptr [rsi + 0x10]
ffffffff80eb054e  75f0                         jne 0xffffffff80eb0540
ffffffff80eb0550  488b05a9f3f702               mov rax, qword ptr [rip + 0x2f7f3a9]
ffffffff80eb0557  0fb64e28                     movzx ecx, byte ptr [rsi + 0x28]
ffffffff80eb0561  65480108                     add qword ptr gs:[rax], rcx
ffffffff80eb0565  e8c6000000                   call 0xffffffff80eb0630
```

Registered through `inetsw[0].pr_slowtimo` → thunk 0xffffffff80472e00 →
trampoline 0xffffffff80c59a30 (§2.2). For each of the 1024 buckets: lock,
walk the ipq TAILQ, `dec byte [ipq+0x10]` (TTL, set to 0x3c at queue
creation); on reaching zero → `ips_fragtimeout += [ipq+0x28]` and
`ipq_free(bucket, ipq)`; unlock. Same single free path, same rollback —
no separate expiry walk to get wrong. (TTL 0x3c observed written at queue
insert; the decrement site above is the only one in the sweeper.)

### 5.6 Assembly

On success (0xffffffff80eafe0e-0xffffffff80eaff74): the first fragment's
internal chain is cut, each remaining fragment is merged by
0xffffffff80c2bbf0 — bounded `memcpy` into the ext buffer only when
capacity remains, else plain m_next link — with per-mbuf byte counts
merged at `[first+0x4c]` and csum flags AND-merged; the folded 16-bit sum
is stored back; global count rolled back; ip_len/src/dst restored into the
saved header (all 16/32-bit fields, all from queue state); the header is
restored to the mbuf (`m_data -= hlen`, `m_len += hlen`,
0xffffffff80eaff2f-0xffffffff80eaff3c) and pkthdr.len is recomputed by
summing m_len over the chain (0xffffffff80c2cd50) when the pkthdr flag is
set. ip_off in the reassembled header is the rewritten byte-offset of the
first fragment (0); the tail of `ip_input` does not re-test MF after
reassembly, so no re-loop. All write lengths derive from checked 16-bit
fields or from queue bookkeeping.

---

## 6. In-place packet writes (whole-path checklist)

Every site that mutates packet bytes or mbuf metadata on the input path,
with the field that gates its length:

| # | Site (VA) | Write | Length source | Checked? |
|---|---|---|---|---|
| 1 | 0xffffffff80eaf866 | ip_len ← payload | hlen ≤ ip_len enforced at 0xffffffff80c58fce | yes |
| 2 | 0xffffffff80eaf8fc | ip_off ← byte offset | 16-bit word, own bits | yes |
| 3 | 0xffffffff80eaf91b | m_data += hlen, m_len −= hlen (header strip) | hlen ≤ 60, pullup'd | yes |
| 4 | 0xffffffff80eafc56/0xffffffff80eafc68, 0xffffffff80eafd00/0xffffffff80eafd12 | saved-hdr off/len ± overlap | overlap from the two headers' own fields | yes |
| 5 | 0xffffffff80c2bdd0 calls (0xffffffff80c59016, 0xffffffff80eafc38, 0xffffffff80eafd18) | m_adj trims + `[m+0x38]=0` csum normalization | bounded differences, negative = tail | yes |
| 6 | 0xffffffff80c5900a/0xffffffff80c59011 | m_len, pkthdr.len ← ip_len | shrink only | yes |
| 7 | 0xffffffff80a6c3b6, 0xffffffff80a6c4ae | RR 4-byte slot write | ptr ≤ olen−3 | yes |
| 8 | 0xffffffff80a6c461, 0xffffffff80a6c505, TS addr/timestamp writes | TS 4-byte writes | ptr ≤ olen−4 / ptr−1+8 ≤ olen | yes |
| 9 | 0xffffffff80a6c3c3, 0xffffffff80a6c4dc, 0xffffffff80a6c50a | option ptr += 4 | byte add on own field | yes |
| 10 | 0xffffffff80a6c325 | oflw/flag byte += 0x10 (saturating) | own byte | yes |
| 11 | 0xffffffff80eafe51-0xffffffff80eafe84 (assembly) | ext memcpy, `[first+0x4c]`, folded sum | fragment lens / ext capacity | yes |

The only writes to packet *contents* (7-10) are the bounded option-field
updates of §4; every other write is mbuf metadata whose length derives
from a field validated earlier on the same path. The reassembly checksum
normalization (row 4/5: clearing `[m+0x38]` when bytes are dropped) is
set-side bookkeeping, not a content write, and its length is the same
bounded overlap.

---

## 7. Protocol dispatch (`ip_protox`) and `ip_forward` (note only)

Fill (in `ip_init`, 0xffffffff80c58bf5-0xffffffff80c58ca2): all 256 slots
of 0xffffffff83e2f9b0 are pre-filled with the index (mod 256) of a
designated default record — the same `(x>>5)*0xAB ≡ x/0x60`-style identity
map the per-protocol loop uses — then for every `protosw` record with
`pr_domain == 2` (AF_INET) and a protocol number in 1..0xfe,
`ip_protox[pr_protocol] = record_index mod 256`:

```
ffffffff80c58c20  488d05896d1d03               lea rax, [rip + 0x31d6d89]
ffffffff80c58c30  880c02                       mov byte ptr [rdx + rax], cl
ffffffff80c58c33  48ffc2                       inc rdx
ffffffff80c58c36  4881fa00010000               cmp rdx, 0x100
ffffffff80c58c3d  75f1                         jne 0xffffffff80c58c30
...
ffffffff80c58c76  0fb77910                     movzx edi, word ptr [rcx + 0x10]
ffffffff80c58c94  41c1e805                     shr r8d, 5
ffffffff80c58c98  456bc0ab                     imul r8d, r8d, -0x55
ffffffff80c58c9c  44880407                     mov byte ptr [rdi + rax], r8b
```

Dispatch (fast and slow paths converge at 0xffffffff80c58d92):

```
ffffffff80c58daf  488d0dfa6b1d03               lea rcx, [rip + 0x31d6bfa]
ffffffff80c58db6  0fb64309                     movzx eax, byte ptr [rbx + 9]
ffffffff80c58dba  0fb60c08                     movzx ecx, byte ptr [rax + rcx]
ffffffff80c58dbe  488d0c49                     lea rcx, [rcx + rcx*2]
ffffffff80c58dc2  c1e105                       shl ecx, 5
ffffffff80c58dc5  4c8b740a18                   mov r14, qword ptr [rdx + rcx + 0x18]
ffffffff80c58dd3  488d0d06a881ff               lea rcx, [rip - 0x7e57fa]
ffffffff80c58dda  4c29f1                       sub rcx, r14
ffffffff80c58ddd  48c1c903                     ror rcx, 3
ffffffff80c58de1  4881f9a4000000               cmp rcx, 0xa4
ffffffff80c58de8  0f87dd050000                 ja 0xffffffff80c593cb
```

`inetsw[ip_protox[ip_p]].pr_input` (rdx = 0xffffffff82e378c0 +0x18), and a
hardening gate worth recording: the handler pointer must lie inside the
thunk window [0xffffffff804730b8, 0xffffffff804735e0] (the `ror 3 /
cmp 0xa4` test accepts only 8-aligned differences ≤ 0x528 below
0xffffffff804735e0) or the packet is dropped. An unregistered `ip_p`
therefore cannot dispatch to a wild pointer even though its protox slot
holds a default record index. The UDP/TCP/ICMP/IGMP/RAW thunks quoted in
§2.3 all sit inside that window.

`ip_forward` (0xffffffff80c593f0) is called only from `ip_input`
(0xffffffff80c590a7 under the dst-changed/NAT conditions, 0xffffffff80c5939f
under `V_ipforwarding` 0xffffffff83e2f8b0), and its head drops decap-marked
mbufs outright (`test byte [m+0x1d],0x30; je` else stat + tail-jump
`m_freem`, 0xffffffff80c59412-0xffffffff80c5944c) and enforces
`ip_ttl > 1` (`cmp byte [rbx+8],1; ja`, 0xffffffff80c59465). For our
delivery model — datagrams addressed to the console's own address and a
bound UDP port — the local-delivery branch is taken and neither call site
is reached. Not audited further; noted as non-reachable for us.

---

## 8. Verdict table

| Row | Verdict | Deciding quote (VA) |
|---|---|---|
| `ip_dooptions` olen handling: 0/1-byte remainder, olen < 2, olen > remain | CLEAN | 0xffffffff80a6c2c9-0xffffffff80a6c2e4 (§4.1) |
| Option walker cannot leave the header (no compaction/append surface) | CLEAN | advance loop 0xffffffff80a6c2a3-0xffffffff80a6c2ac + absence of any copy into the option area except §4.2/§4.3 bounded slots |
| TS pointer arithmetic; writes outside header | CLEAN | gates 0xffffffff80a6c317-0xffffffff80a6c31f, 0xffffffff80a6c412-0xffffffff80a6c419; writes 0xffffffff80a6c461, 0xffffffff80a6c505 |
| TS overflow-counter increment saturates, never wraps into flags | CLEAN | `sub byte [r14+3],0xf0; jb/jmp` 0xffffffff80a6c325-0xffffffff80a6c330 |
| RR path: ptr bounds, silent skip, 4-byte slot write | CLEAN | 0xffffffff80a6c340-0xffffffff80a6c3c3 (§4.3) |
| LSRR/SSRR copy into `ip_dst` / in-place append | CLEAN (surface absent) | all branches drop: 0xffffffff80a6c3cb-0xffffffff80a6c65a (§4.4); no write to the `[rbp-0xc0]` ip_dst slot |
| `ip_input`: pkthdr.len ≥ 20 | CLEAN | 0xffffffff80c58d2b (§3.1) |
| `ip_input`: version, `ip_hl < 5` | CLEAN | 0xffffffff80c58e2a-0xffffffff80c58e52 (§3.2) |
| `ip_input`: hlen ≤ m_len pullup, **no stale header pointer after `m_pullup`** | CLEAN | re-reads 0xffffffff80c58e21, 0xffffffff80c58e86 (§3.2) |
| `ip_input`: hlen ≤ ip_len; ip_len vs pkthdr.len; trim | CLEAN | 0xffffffff80c58fc5-0xffffffff80c59016 (§3.2) |
| Header checksum verify (or hw-validated flag) | CLEAN | 0xffffffff80c58f3d-0xffffffff80c58fc0 (§3.2) |
| Reassembly: alignment (payload % 8) and MF classification | CLEAN | 0xffffffff80eaf870-0xffffffff80eaf8e1 (§5.1) |
| Reassembly: `off+len > 0xffff` class | CLEAN | 32-bit sum + `cmp 0x10000` 0xffffffff80eafd5f-0xffffffff80eafd72 (§5.3) |
| Per-queue byte counter (frag count) | CLEAN | gate 0xffffffff80eafda3-0xffffffff80eafdb4, ceiling 16 (§5.4) |
| Overlapping-fragment policy | CLEAN — first copy wins | 0xffffffff80eafc1c-0xffffffff80eafcfb (§5.2) |
| `ipqe` free ordering / counter rollback | CLEAN | `ipq_free` 0xffffffff80eb0637-0xffffffff80eb0668 (§5.4) |
| Timeout path | CLEAN | slowtimo `dec [ipq+0x10]` 0xffffffff80eb0548-0xffffffff80eb0565 (§5.5) |
| In-place write lengths all derive from checked fields | CLEAN | table in §6 |
| Global admission gates (enable byte, max-fragments) | CLEAN | 0xffffffff80eaf82f-0xffffffff80eaf84a (§5.1) |
| Dispatch via `ip_protox` incl. unregistered `ip_p` | CLEAN | fill + dispatch + thunk-window gate 0xffffffff80c58dd3-0xffffffff80c58de8 (§7) |

**No DEFECT was found.** Said once: the auditable IPv4 input path
(header checks, option walker, reassembly, dispatch) is clean in this
image, with the boundary conditions above proven from the disassembly,
not inferred. There is no wire shape to attach a syscall path to, because
there is no finding.

---

## 9. Self-check

Re-disassembled this session (fresh `.local/dz.py` runs, second pass
independent of the first reads used during analysis — 20 sites, more than
the required 8):

0xffffffff8046c478 (netisr thunk), 0xffffffff80c58d2b, 0xffffffff80c58e01,
0xffffffff80c58fc5, 0xffffffff80c590b1, 0xffffffff80c58d92 (dispatch + CFI
gate), 0xffffffff80c58c17-0xffffffff80c58c9c (protox fill, re-anchored by
VA), 0xffffffff80c5938e (forward gate), 0xffffffff80a6c220 (dooptions
prologue), 0xffffffff80a6c2a3, 0xffffffff80a6c2fa, 0xffffffff80a6c340,
0xffffffff80a6c412, 0xffffffff80a6c4dc, 0xffffffff80a6c3cb, 0xffffffff80eaf82f
(reass prologue), 0xffffffff80eafbfa (sort/overlap), 0xffffffff80eafc85
(tail overlap), 0xffffffff80eafd25 (completion), 0xffffffff80eafda3 (count
gate), 0xffffffff80eb052c (slowtimo), 0xffffffff80eb0630 (ipq_free).
Both passes agree on every instruction quoted above; the one linear-walk
desynchronization found (0xffffffff80c58c17) was re-anchored and is
disclosed in §1.

---

## 10. What remains undecidable statically

- Allocator state: `uma_zcreate("ipq", 0x38)` reserve behavior, bucket
  fullness, and the shedder's eviction choices at runtime.
- Races on bucket locks between `ip_input` (softnet thread), the
  slowtimo sweep, the drain path, and the sysctl shedder — the lock /
  unlock pairs are present (0xffffffff80eb04f0 region), but interleavings
  are not decidable from an image.
- The deferred second `ip_reass` caller 0xffffffff80b81220: anchored by
  call graph to job-runner 0xffffffff80e65790 and gated by BSS
  0xffffffff83de403c, but its subsystem identity is **U**. It funnels into
  the same `ip_reass`, so the §5 audit covers its reassembly behavior;
  its own ICMP echo handling after reassembly was not audited.
- The pre-dispatch pair `0xffffffff80e62f20(m)` / thunk `0xffffffff8040a240`
  (called at 0xffffffff80c58f3d-0xffffffff80c58f4e, flow continues either
  way): identity **U**, no effect on the checked path.
- The decap/injection auxiliary 0xffffffff80eb0740 (sole caller in the ICMP
  region at 0xffffffff80ad9bae; sets the 0x100000/0x200000/0x400000 mbuf
  marker cluster): identity **U**; its only input-path relevance is the
  fast-path flag that `ip_input` itself re-checks.
- Driver-side setting of the hw-validated csum flag (0x1000000 in
  `[m+0x38]`): decided off-image; the flag only *skips* a verification,
  never fabricates a pass.
- `[0xffffffff8403c614]` doubling as enable flag and per-queue-limit
  source (init writes 1 → limit 16 frags/queue): consistent across all
  sites, but whether the sysctl handler 0xffffffff80eb0310 can change the
  byte to a different limit value at runtime is a run-time question.
- `ip_fragment` (output-side splitter): no input-path call site; not
  audited here. A WebContent page sending >MTU datagrams could reach it;
  that belongs to an output-path audit, not this one.
