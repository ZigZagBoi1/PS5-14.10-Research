# kernel-recon - near-source reconstruction notes (PS5 14.22)

Open, honestly-graded reconstruction of the PS5 kernel attack surface, built from static analysis of the
14.22 kernel ELF (a 26,424-function map, 8,319 named, ~1,649 decompiled C files). It exists to make
kernel bug-hunting and offset work faster.

Grades used throughout: **[M]** measured on a retail console (committed anchor), **[R]** reported /
external, **[I]** inferred from static analysis.

**Firmware reality:** the 14.00 kernel is still encrypted (entropy 8.0, no ELF), so there is **no native
14.00 decompilation**. Every 14.00 offset here is a **carryover from 14.22 plus live-console anchors**,
never a measured 14.00 binary diff. Nothing here is kernel read/write or a working jailbreak.

## Files

| File | What it is |
|---|---|
| [NEAR_SOURCE_INDEX.md](NEAR_SOURCE_INDEX.md) | Navigation map of the 14.22 decompilation corpus by subsystem, and where each known bug lives. |
| [kernel_types_14.22.h](kernel_types_14.22.h) | Recovered struct layouts (ucred, proc, thread, filedesc, sysctl_oid, IPMI ConnectRequest, etc.) with per-field offsets and grades. |
| [OFFSETS_14.22_AND_1400_PORT.md](OFFSETS_14.22_AND_1400_PORT.md) | Key globals and zones (14.22 absolute + RVA) and the honest 14.00 carryover method. |
| [BUG_SURFACE.md](BUG_SURFACE.md) | Each known kernel lead -> mechanism -> functions/RVAs -> confirmed vs unproven. |
| [KASLR_OFFSETS_POINTERS_GUIDE.md](KASLR_OFFSETS_POINTERS_GUIDE.md) | How base/slide/offsets/kernel pointers work and how to derive them on 14.00. |
| [symbols_named_14.22.csv](symbols_named_14.22.csv) | The 8,319 named 14.22 functions (address, size, name, FreeBSD match, module). |

See also the graded proof-of-concept writeups in [`../POCs/`](../POCs/), including the confirmed
[namedobj heap-spray primitive](../POCs/11-namedobj-heap-spray-primitive.md).
