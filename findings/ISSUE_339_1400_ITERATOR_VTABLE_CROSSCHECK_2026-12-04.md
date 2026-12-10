# Offline cross-check: sanechkin79 14.00 iterator / vtable-control data (issue #339, 2026-12-03)

Date: 2026-12-04
Type: offline external-repo cross-verification (no console run, no access to the
external bench's private repository — only the public issue #339 comment bodies
and this tree's committed evidence are analyzed).
Grades: arithmetic/static checks are **S**. All on-device claims by the external
bench are attributed to sanechkin79 and are **not** merged into local [M]
evidence. Repo-ledger measurements keep their original attribution.

Posted as https://github.com/ZigZagBoi1/PS5-14.10-Research/issues/339#issuecomment-7398629286

## Sources

| Source | What it provides |
|---|---|
| issue #339, sanechkin79 2026-12-03 17:47 / 17:54 / 18:20 UTC comments | 14.00 retail bench: gate-free `wrapper()` deref, fake `FontFace` in `m_faces`, vtable control, leaked `VT` and vtable entries, four open questions |
| issue #339, hex0x42424242 2026-12-03 17:59 UTC | `Ref<FontFace>` refcount-increment interpretation of the first spread pass and a survivable-increment recipe |
| `findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md` | validated Client-vtable walk fingerprint (`S0..S7` VP-relative deltas, `VP & 0x3fff == 0x1B28` canon) |
| `findings/ISSUE_339_1400_BENCH_CROSSCHECK_2026-12-02.md` | earlier #339 cross-check; the then-posted `0x170F978` delta failed the canon |
| `findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md` | 14.10 anchors: `0x724DB28` text base [M], `0x324DB28` text top, 64.00 MiB `.text`; image base unresolved between hypotheses A and B |
| issue #295, ng643 2026-11-30 comment; `p804-vtable-verify` constants | three-boot 14.10 measurement of `VP-S0 = 0x1710B78`, `S1=S0+0x30`, `S2=S4=S5`, `S2` delta `0x324C3D8` |
| issue #284, ZigZagBoi1 comments | 13.60 `s0` RVA `0xAF90FB0`; 14.10 section map (XO `.text`, readable `.rodata` above) |
| `findings/FONTFACE_ITANIUM_ABI_RESOLUTION.md`, `findings/COOP_ANALYSIS.md` | resolved 14.10 `FontFace` layout: `m_backing` at `+0x30`, secondary `Client` vptr at `+0x20` |
| `findings/EXPLOITATION_STATUS.md` | sys 608 `dynlib_get_info_ex` = -1 on 14.10; sys 593 module-bases note (ASLR bypass, not a committed WebKit-base read) |

## 1. The leaked vtable passes the validated family fingerprint (S)

From the 18:20 UTC comment: `VT = 0x83a08db28` (second slide `0x841e79b28`),
entries `V00=0x83897cfb0`, `V10=V20=V28=0x836e41750`, `V30=0x8385d3400`,
`V38=0x83897d810`.

| Entry | `VT - entry` | Reference fingerprint |
|---|---|---|
| `V00` | `0x1710B78` | `S0` (measured on three 14.10 boots in #295) |
| `V10` / `V20` / `V28` | `0x324C3D8` | `S2` / `S4` / `S5` (ICF-folded set) |
| `V30` | `0x1ABA728` | `S6` |
| `V38` | `0x1710318` | `S7` |

`VT & 0x3fff = 0x1B28` passes the canon, and the posted `+0x30` pair shape
matches the deleting-destructor pair. This is the first 14.00 walk on this
thread consistent with the reference family: the earlier `0x170F978` delta
flagged in the 2026-12-02 cross-check is corrected by these numbers.

Not pinned by the reference family and therefore not validated here: the
mapping of `V00/V30/V38` to a specific JS-visible virtual, and whether any of
them can produce a write with `this` = fake.

## 2. Why the seven base candidates cannot be right (S)

The 18:20 comment constrains `base > VT - 0x4000000` and
`base <= min(code pointers)`, then enumerates seven 2 MB-aligned candidates.
Those exhaustive candidates give `VT - base` in `[0x328DB28, 0x3E8DB28]`
(values `0x3E8DB28, 0x3C8DB28, ... 0x328DB28`), far below the vtable RVA family
measured in this tree (`0x724DB28` [M], `0xC6A1B28` hardcode).

The constraint assumes `VT` lies inside the 64 MiB `.text` window. In the
validated model, `.text = [base, base+0x4000000)` and the vtable is in readable
`.rodata` above it, so `base > VT - 0x4000000` does not apply to a vtable
leak. The bench's `read(VT - 0x2000000)` kill is consistent with the model:
that address is inside XO `.text` under either image-base hypothesis.
Repo-measured bases are 16 KB/256 KB aligned (`0x808e80000`, `0x83231c000`),
not 2 MB, so the 2 MB grid is also too coarse.

## 3. Candidate bases from the repo's anchors (14.00 hypotheses, not [M])

| Hypothesis | base | alignment | `V00 - base` | `V10 - base` |
|---|---|---|---|---|
| A: `VT` at the [M] 14.10 text-base RVA `0x724DB28` | `0x832e40000` | 256 KB | `0x5B3CFB0` (inside `.text`) | `0x4001750` (`+0x1750` above text top: either `V10` is not code or 14.00's text size differs) |
| B: rig hardcode RVA `0xC6A1B28` | `0x82d9ec000` | 16 KB | `0xAF90FB0` — exactly the 13.60 `s0` RVA cited in #284 | `0x9455750` |
| C: RVA `0x324DB28` | `0x836e40000` | 256 KB | `0x1B3CFB0` | `0x1750` |

C is the **text-top** anchor (bottom of the readable band), not a module image
base; it merely reproduces the `S0-BASE` / `S2-BASE` arithmetic quoted in the
#337 review. A and B are the two image-base hypotheses in the anchor taxonomy.
A magic-bearing read at `VT - 0x724DB28` versus `VT - 0xC6A1B28` discriminates
them on a boot where the header page is readable (the p817 scanner is built for
this); if XOM kills both reads on the 14.00 unit, a 14.00 ELF/build-ID remains
the only direct discriminator and is not present in this tree.

## 4. Responses to the bench's four questions

1. **14.00 WebProcess ELF / FontFace vtable RVA:** none in this tree. Available
   anchors are the 14.10 [M] set above and the 13.60 `s0 = 0xAF90FB0` from
   #284, which equals `V00 - base_B` exactly.
2. **Syscall route to module bases:** no committed one. `dynlib_get_info_ex`
   (608) returns -1 on 14.10; the sys 593 "39 module bases" note is an
   ASLR-bypass line, not a committed WebKit-base read. Our bases come from the
   rodata backwalk (`p809v25e37`, `p811`) and the APNG canvas leak — the same
   known-RVA-minus-leak method the bench is attempting.
3. **Write from vtable dispatch:** no 14.10 result shows a write with `this` =
   fake. The repo's write path is forged `MutableStyleProperties` plus
   `setProperty`/`Vector::append` (issue #284), not a COOP slot. `V00`/`V30`/
   `V38` match `S0`/`S6`/`S7`, which are dispatch-confirmed only.
4. **`m_backing` offset:** the bench's 14.00 layout puts `m_backing` at `+0x18`;
   the resolved 14.10 `FontFace` ABI puts it at `+0x30`, with the secondary
   `Client` vptr at `+0x20`. The bench is likely describing the Client
   subobject, not primary `FontFace`; the offset must not transfer to a 14.10
   fake without re-measurement.

## Limits

All arithmetic above is reproducible from the quoted public numbers. The
14.00 candidate bases are hypotheses, not measured [M] values, and the p817
discriminator has not been run by this team. No exploit JavaScript, firmware
image, console run, or raw log was added by this PR.
