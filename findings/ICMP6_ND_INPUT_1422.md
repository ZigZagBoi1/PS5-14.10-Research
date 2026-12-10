# ICMPv6 neighbor discovery input, 14.22: audited from bytes

Scope: the path a user-space IPv6 socket reaches without privilege -
`ip6_input` -> `icmp6_input` -> `nd6_na_input` and the option walker that all
neighbor-discovery messages share. Every claim below is a quoted instruction from
`KIMUNAKI_PS5_kernel_1422.elf` (text `0xffffffff80210000`, size `0xce0000`).
Anchors: see `findings/ANCHORING_STRIPPED_KERNEL_14_22.md`.

## icmp6_input `0xffffffff80a61a30`

- `0xffffffff80a61a71 lea rsi,[r14+8]` / `0xffffffff80a61a7c cmp rsi,rax` where
  `rax = [mbuf+0x18] = m_pkthdr.len`: if `off + 8 > len` the code calls
  `m_pullup` (`0xffffffff80c2bec0`) and drops on NULL (`0xffffffff80a61b22`), so
  the fragment header is contiguous before it is read.
- `0xffffffff80a61a99 sub r12d,r14d` / `0xffffffff80a61a9c cmp r12d,7` / `ja`:
  `icmp6len = hdr_len - off` must be at least 8 bytes of ICMPv6 header.
- `0xffffffff80a61ae5 mov esi,0x3a` calls `0xffffffff80a445f0` with the mbuf,
  offset and length (checksum verification); a non-zero return drops before any
  type dispatch.
- Neighbor-advert branch: `0xffffffff80a6202a cmp r15d,0x18` /
  `jb 0xffffffff80a62797` rejects anything shorter than
  `sizeof(nd_neighbor_advert)` before `m_pullup 0xffffffff80c2af70` and the call
  at `0xffffffff80a62058`.

## nd6_options `0xffffffff80b68cf0`

Shared by NA, NS and RA option parsing. Ten iterations maximum (`r15d = 0xa`):

- `0xffffffff80b68d41 lea rdx,[rax+1]` / `0xffffffff80b68d45 cmp rdx,rcx` /
  `jae bad` where `rcx = [r14+0x88]` is the end pointer: the `nd_opt_len` byte is
  only read when it lies inside the buffer.
- `0xffffffff80b68d4d test rdx,rdx` / `je bad`: a zero length is rejected, so the
  walk cannot stall or divide by zero.
- `0xffffffff80b68d52 lea rdx,[rax+rdx*8]` / `0xffffffff80b68d5d cmp rdx,rcx` /
  `jbe accept`: `next = opt + len*8` must not overrun the end; equality is the
  legal termination.
- `0xffffffff80b68dc5 movzx ecx,byte [rax]` / `cmp ecx,0xe` / `ja skip` /
  `bt r12d,ecx` with `r12d = 0x4036`: the type is bounded before it indexes the
  option table, and only bits 1, 2, 4, 5, 13 and 14 are accepted
  (SOURCE_LINKADDR, TARGET_LINKADDR, PREFIX_INFO, MTU, RDNSS, ROUTE_INFO).

## Verdict

No reachable defect in this path at this revision: length-byte bounds, zero-length
rejection, next-pointer overflow, header minimum and checksum are all enforced
before the option walk. Grade C (read from bytes, not exercised on hardware).

Remaining unknown, stated so it is not mistaken for clean: `ip6_input`'s
hop-by-hop chain and `frag6_input`'s overlap handling sit on the same socket
interface and are **not** covered here. `frag6_input` is anchored at
`0xffffffff80659ef0` for the next pass.
