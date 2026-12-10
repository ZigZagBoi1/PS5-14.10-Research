# `vm.phys_segs` probe audit (14.22)

Date: 2026-12-04. Source: `M:\PS5\V14.22\PS5_kernel_1422.elf`, function `0xffffffff8081fed0` identified as `sysctl_vm_phys_segs` in the 14.22 function map. This is static evidence, not a result from the user's 14.00/14.10 console.

## What the image establishes

- The handler calls `sysctl_wire_old_buffer`, then creates a sysctl sbuf and loops over the physical segment count. It calls `sbuf_printf` with a format string at `0xffffffff815bd8e8`, verified from the ELF as `free list: %p\n`.
- The segment base used by the loop is `0xffffffff8392d9a0`, RVA `0x371D9A0` relative to 14.22 text base `0xffffffff80210000`. The loop points `r13` at segment `+0x20`, loads `(%r13)` into the `%p` argument, then advances by `0x28` per segment. The previously documented `0x392D9A0` RVA is an arithmetic error for this field family.
- The `+0x20` field is outside the ELF segment's file-backed bytes. Its value is populated at runtime, so this image does not identify the printed pointer's target or prove it lies in static kernel data.
- The ELF contains a `phys_segs` OID descriptor at `0xffffffff8242c700`: name pointer `0xffffffff815b3136`, kind word `0x80000003` (read-only string), and handler pointer `0xffffffff80478b38`. The latter is a jump thunk to `0xffffffff8081fed0`. This ties the name to the audited handler; it is not merely an unused format string.

## What the first console result can mean

| Observation | Supported conclusion |
|---|---|
| Name-to-OID fails (`r2`) | The requested name did not resolve in that context; `r3` is not interpretable as the intended node. |
| Read fails (`r3`) | The node, MIB length, buffer, or access policy may have failed; this does not prove every leak avenue is closed. |
| ASCII includes `free list: 0x...` | The handler returned a pointer-shaped value. Validate its canonical range, stability, and owning object on that firmware before deriving KASLR. |
| PID verdict succeeds without text | Userland execution worked; the sysctl probe did not yield the expected text. |

The POC batch currently assumes a two-element MIB after `name2oid`. Upstream FreeBSD registers `phys_segs` directly under `_vm`, consistent with that length, and the local 14.22 descriptor matches its read-only string form. Sony's runtime registration still needs the returned `phys_segs_mib` and length checked on-console. A runtime pointer cannot be converted into a kernel base by subtracting the segment field's RVA unless the pointer is proven to point to that static field or another known same-build anchor.

Upstream registration reference: [FreeBSD `sys/vm/vm_phys.c`](https://cgit.freebsd.org/src/tree/sys/vm/vm_phys.c?id=1fee99800a79887b9037749a34d09f2acab082c0). This is comparison source, not proof of Sony's runtime policy.

`kernel-exploits/read_elf_strings.py` reproduces the format-string lookup by virtual address; `kernel-exploits/find_elf_xrefs.py` finds the file-backed `phys_segs` name references.
