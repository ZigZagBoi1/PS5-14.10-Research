# Anchoring a stripped PS5 kernel: E9 thunk tables (14.22)

The 14.22 image (`KIMUNAKI_PS5_kernel_1422.elf`, ELF64, image base
`0xffffffff80200000`, text `0xffffffff80210000` size `0xce0000`, rodata
`0xffffffff80ef0000` file `0xcf0000`, RW data `0xffffffff81c95000` file
`0x1a95000`) ships without symbols, and the registration tables that matter
(`inet6sw`, `ip6_protox`, `inetsw`) live in BSS, so the file on disk holds zeros
there. Three natural approaches fail, and each failure is worth stating because
each produced a false "unanchored" verdict:

1. **Scan for the handler body VA in .data/.rodata** - 0 hits everywhere.
   Indirect call targets are stored as 8-byte linker thunks, not bodies.
2. **Scan for `movzx reg,[rip+table]` on a BSS table** - the table is zero on
   disk, so the load cannot be keyed on its contents.
3. **Scan for a plausible protosw stride over the RW segment** - the segment is
   dense with other pointer arrays; a stride-only test returns hundreds of false
   positives.

## The method

Two hops instead of one: body -> thunk -> table.

```
body VA B  ->  scan text for E9 <rel32> with  thunk + 5 + rel32 == B
thunk VA T ->  scan the data LOADs for the 8-byte value T
```

A hit lands inside a registration record whose leading qword is a protocol tag
(low 16 bits) plus flags, and whose following qwords are the remaining handlers.
The identification is self-validating: the record found for a known handler must
carry the protocol number that handler serves.

Worked example (14.22):

| step | value |
|---|---|
| body `icmp6_input` | `0xffffffff80a61a30` |
| unique `E9` thunk | `0xffffffff80473458` |
| thunk stored at | `0xffffffff82793bb0` |
| record tag | `0x0043003a` = proto 58 (IPPROTO_ICMPV6), flags 0x43 |

## Resolved with this method

| proto | record VA | thunk | body |
|---|---|---|---|
| 58 ICMPv6 | `0xffffffff82793bb0` | `0xffffffff80473458` | `icmp6_input` `0xffffffff80a61a30` |
| 44 fragment | `0xffffffff82793cd0` | `0xffffffff80473188` | `frag6_input` `0xffffffff80659ef0` |
| 17 UDP | `0xffffffff82793a30` | `0xffffffff80473170` | `0xffffffff80649cb0` |
| 6 TCP | `0xffffffff82793a90` | `0xffffffff804733f0` | `0xffffffff809e7a10` |

## Reaching the anchor without symbols

String literals in rodata are the entry point; the RIP-relative `lea` that
materialises one is inside the function that prints it.

| literal | VA of the literal | function reached |
|---|---|---|
| `Cannot enable an interface with a link-local address marked duplicate.` | `0xffffffff814d5048` | `in6_control` `0xffffffff80b69850` |
| `nd6_na_input: duplicate IP6 address %s` | - | `nd6_na_input` `0xffffffff80c97a10`, single caller `0xffffffff80a62058` |

`nd6_na_input`'s single caller identified `icmp6_input` independently of the
proto-58 record, and the record then confirmed it. Agreement in both directions
is the acceptance test for this method.

## Scope

The table above is 14.22. A 14.10 image is not byte-identical, so re-derive
rather than copy addresses; the method and the record layout are what transfer.
Any subsystem that registers a protosw, a domain, or a cdev table can be
anchored this way without symbols.
