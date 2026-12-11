# Issue #357 — 14.00 `0x1f0/0x41` RTM_GET raw-byte verdict (2026-12-11, offline)

Verdict on sanechkin79's comment `7612318378` (2026-12-11T06:36:04Z), fetched in
full via `gh api repos/ZigZagBoi1/PS5-14.10-Research/issues/357/comments?per_page=100
--paginate` (3 comments total). Offline only; nothing posted, nothing committed.

## Verdict: PARTIAL — grade S

The comment closes the exact gap named in the 2026-12-10T21:04:41Z addendum
(`7600400635`, commit `e330d1aa`): **raw 14.00 request + one full raw reply
(boot A) are published and byte-verified locally**. That upgrades 14.00 from
"reported low16 only, no raw bytes" to "raw-byte-backed for one boot" — but
**not to PROVEN**, because:

- Only **boot A's reply** is published as bytes. Boots B–E are a summary table
  (PID / slide / four qwords / truncated SHA-256 each) with no reply hex.
- The referenced host logs (`logs/2026-12-09/kaslr-leak-full-host.out`,
  `logs/2026-12-09/kaslr-leak-second-boot-full-host.out`,
  `logs/2026-12-10/kaslr-live-snapshot-host.out`) and the audit doc
  (`docs/14.00-EVIDENCE-RECONCILIATION-2026-12-11.md`, claimed SHA-256
  `f2bf1cb8…6857e2`) are **not present in this tree** (checked 2026-12-11:
  no `logs/2026-12-09/` or `logs/2026-12-10/` directory, no such docs file).
  Their SHA-256s are taken on trust.
- "No new console run; existing host logs only" (comment's own words) — no
  local console capture exists here, so per repo grading this is **S**
  (second-hand / reported with bytes), never M. The request's own boundary
  section agrees: absolute 14.00 slide still depends on MotoSquid's private
  pre-release `kernel_1400.elf`; `+0x180` is off by `-0x80000` on all five
  boots and is not a standalone anchor.

`STATUS.md`'s blanket "PATCHED on 14.00" claim (L16, `sa_len=255 write -> -1`)
is now **narrowed, not refuted**: it stands for whatever layout that probe
used, but it no longer supports "the `0x1f0/0x41` layout cannot leak on
14.00" — boot A's reply shows the oversized AUTHOR echoed with kernel data
past it, on the claimed 14.00 bytes. The two claims can both hold if the
2026-12-07 probe differed in shape (as probe 43o/53b did on 14.10); the
bytes here prove the `0x1f0/0x41` shape, not every `sa_len=255` shape.

## Byte-by-byte verification (python3, local)

### Request — claimed 496 bytes, `rtm_msglen=0x1f0`, RTM_GET, `rtm_addrs=0x41`

| Claim | Verified |
|---|---|
| Length 496; SHA-256 `8463a9b1…e63db4f` | ✅ 992 hex chars = 496 B; recomputed SHA-256 matches |
| `rtm_msglen=0x1f0` @+0 (`f001`) | ✅ |
| version=5 @+2, type=4 @+3 (RTM_GET=4 per `DISCOVERIES.md` L23) | ✅ bytes `05 04` |
| `rtm_addrs=0x41` @+12 (RTA_DST \| RTA_AUTHOR) | ✅ `41 00 00 00` |
| `rtm_seq=0x1234` @+20 | ✅ (also echoed in reply) |
| RTA_DST @+0x98: `sa_len=0x58`, AF_INET(2), 127.0.0.1 | ✅ `58 02 aa aa 7f 00 00 01` (`aaaa` port filler) |
| RTA_AUTHOR @+0xf0: `sa_len=0xff`, AF_INET6(28) | ✅ `ff 1c aa aa aa aa aa aa` |
| 14 qwords `0xdead000N` after AUTHOR header | ✅ 14 qwords LE `0x0000dead00000000`…`0x0000dead0000000d` @+0xf8…+0x167; then `0xaa` fill to end (136 B); AUTHOR `0xf0+255=0x1ef` fits the 496 B message |

All request claims match exactly. No discrepancy found.

### Reply, boot A — claimed 496 stored bytes, `recv -> 0x1c8`

| Claim | Verified |
|---|---|
| Length / SHA-256 `7efcba50…b673c49f` | ✅ 496 B stored; recomputed SHA-256 matches |
| `rtm_msglen=0x1c8` (456) @+0 (`c801`), version/type `05 04` | ✅ |
| `rtm_addrs=0x47` @+12 (DST\|GW\|NETMASK\|AUTHOR — route rebuilt, AUTHOR reflected) | ✅ |
| `rtm_seq=0x1234` echoed @+20 | ✅ |
| Trailing bytes +0x1c8…+0x1ef (40 B) | all zero — i.e. the published block is the 496 B receive buffer, of which the first `0x1c8` are the message |
| AUTHOR echo @+0xc8, 24 B `ff1c…dead0000,dead0001` | ✅ byte-identical to request AUTHOR prefix; kernel data begins @+0xe0 — exactly the structure `SESSION_2026-12-01.md` §16.15 erratum records for pid 217 |

### Leaked qwords at canonical offsets (boot A, reply-relative)

| Offset | In bytes | Claimed | Match |
|---|---|---|---|
| +0x110 | `ffffffff8cfb3db7` | `0xffffffff8cfb3db7` | ✅ |
| +0x138 | `ffffffff8ed4d910` | `0xffffffff8ed4d910` | ✅ |
| +0x170 | `ffffffff9012c310` | `0xffffffff9012c310` | ✅ |
| +0x180 | `ffffffff8d2d8650` | `0xffffffff8d2d8650` | ✅ |

Boot A values are internally consistent with the claimed slide `0xc5d0000`:
`leaked − (0xffffffff80000000 + slide)` = `0x9e3db7 / 0x277d910 / 0x3b5c310 /
0xd08650` for +0x110/+0x138/+0x170/+0x180.

### Comparison vs the repo's 14.10 pid-217 capture

No standalone pid-217 **raw reply hex** exists in this tree — grep over
`findings/` and `details/` finds only decoded qword listings
(`SESSION_2026-12-01.md` §16.4/§16.15, `DEAD_ENDS.md` entry 37) and unrelated
pid-217 fd-table captures. The pid-217 values themselves
(`+0x110=0xffffffffd3643db7`, `+0x138=0xffffffffd53dd910`,
`+0x170=0xffffffffd67bc310`, `+0x180=0xffffffffd3968650`) are therefore taken
from the ledger, not re-decoded from local bytes — the same trust level the
repo already applies to them (mechanical decoder in
`tools/tests/validate_slides.js` reads host logs not in this tree either).

Against those ledger values, boot A 14.00 matches on **every canonical
low16** (`3db7 / d910 / c310 / 8650`) and differs by a uniform `-0x46690000`
at all four sites — same over-read structure, same sites, different slide.
Offsets also match §16.15's corrected map (echo 0xc8–0xdf, kernel from 0xe0).

## Per-boot evidence table

| Boot | PID | Slide (claimed) | +0x110 low16 | +0x138 low16 | +0x170 low16 | +0x180 low16 | Evidence in comment | Verified here |
|---|---:|---|---|---|---|---|---|---|
| A | 86 | `0xc5d0000` | `3db7` | `d910` | `c310` | `8650` | full request + full reply hex | ✅ byte-for-byte (above) |
| B | 85 | `0x19ee0000` | `3db7` | `d910` | `c310` | `8650` | table row only | ⚠️ arithmetic only (below) |
| C | 83 | `0x5c9f0000` | `3db7` | `d910` | `c310` | `8650` | table row only | ⚠️ arithmetic only |
| D | 90 | `0x48e20000` | `3db7` | `d910` | `c310` | `8650` | table row only | ⚠️ arithmetic only |
| E | 80 | `0x92a0000` | `3db7` | `d910` | `c310` | `8650` | table row only | ⚠️ arithmetic only |

For B–E, what was checked is **internal arithmetic consistency of the
reported numbers**, nothing more: at each boot, `+0x138−+0x110=0x1d99b59`,
`+0x170−+0x138=0x13dea00`, `+0x180−+0x110=0x324899`, and
`leaked − (0xffffffff80000000 + claimed slide)` reproduces the identical
implied RVAs `0x9e3db7 / 0x277d910 / 0x3b5c310 / 0xd08650` as boot A. The
table is self-consistent and cross-boot uniform — but self-consistency of
reported qwords is not byte evidence. Reply SHA-256s for B–E are given only
truncated (`3b4ec08b…c031817`, `33e674a7…ca8d5f0b`, `0bcb736e…33e079e29`,
`329bea70…ace20cbd20`) and cannot be recomputed without the bytes.

The claimed `-0x80000` offset at +0x180 deserves one explicit note: across
all five reported boots +0x180 tracks the other anchors **uniformly**
(delta to +0x110 constant), so internally it behaves like the other sites.
The `-0x80000` must be measured against MotoSquid's expected RVA from the
private `kernel_1400.elf`, which neither this repo nor this review holds.
Taken on trust, and the comment itself flags it correctly ("not a standalone
anchor"). Do not use +0x180 alone for a slide.

## What was verified vs taken on trust

**Verified byte-by-byte locally:** request length/header/DST/AUTHOR layout
and SHA-256; boot A reply length/header/`0x47` addrs/seq echo/AUTHOR echo/
kernel-data boundary, all four canonical qwords, reply SHA-256; low16 and
uniform-delta agreement with ledger pid-217 values; B–E table arithmetic.

**Taken on trust (unverifiable in this tree):** that these bytes came from a
14.00 console at all (firmware attribution rests on the poster's host logs,
not present here); boots B–E qwords, PIDs, slides and truncated hashes;
the three log-file SHA-256s and the audit-doc SHA-256; the +0x180 `-0x80000`
offset and all absolute RVAs/slides (private `kernel_1400.elf`); "five
distinct cold boots" vs reloads (PID 111/114/122 repeating boot B's slide is
asserted, not shown).

## Repo record it is judged against (commit `e330d1aa` versions)

- `findings/research/relapse_variant_analysis.md` L28: "14.10 is
  raw-byte-proven here; the 14.00 case is weaker… sanechkin79 reports
  matching low16 sites on 14.00 but published no raw bytes… plausible but
  unconfirmed… must be re-verified with the `0x1f0/0x41` layout."
- `findings/state/DISCOVERIES.md` L37: same position ("reported
  (sanechkin79, no raw bytes) and NOT yet reconfirmed in this tree").
- `findings/state/STATUS.md` L16 (2026-12-07): "CVE-2026-3038 is PATCHED on
  14.00 — write() with oversized sockaddr (sa_len=255) returns -1"; L363:
  AUTHOR reflection DEAD on the three variants tried then.

Boot A's bytes satisfy the `e330d1aa` re-verification condition **for one
boot**. They do not satisfy it for five boots, and they do not by themselves
explain L16/L363 (different layout/probe presumably — unstated either way).

## Exact doc lines that would change on upgrade to raw-byte-backed (S)

Not edited here (docs edits are out of scope for this verdict); quoted so the
upgrade is mechanical when a maintainer applies it:

1. `findings/research/relapse_variant_analysis.md` L28 — replace "sanechkin79
   reports matching low16 sites on 14.00 but published no raw bytes" and
   "plausible but unconfirmed and must be re-verified" with: raw 14.00
   request+reply published on #357 (2026-12-11, boot A byte-verified in
   `findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`); 14.00 lane
   raw-byte-backed at grade S; boots B–E and absolute slide still
   reporter-only (private `kernel_1400.elf` anchors).
2. `findings/research/relapse_variant_analysis.md` L118 ("over-read returns
   kernel pointers on 14.00 and 14.10") — currently stated flatly and
   inconsistent with L28 after `e330d1aa`; on upgrade add the S-grade
   qualifier + boot-A-only caveat instead of leaving it unqualified.
3. `findings/state/DISCOVERIES.md` L37 — replace "reported (sanechkin79, no
   raw bytes) and NOT yet reconfirmed in this tree" with the boot-A
   raw-byte-backed S-grade wording; keep "read-only either way".
4. `findings/state/STATUS.md` L16 and L363 — add a dated narrowing note:
   the `sa_len=255`/`AUTHOR`-reflection dead verdicts hold for the layouts
   probed 2026-12-07; the `0x1f0/0x41` layout is now raw-byte-backed on
   14.00 (S, #357 boot A). Do **not** delete L16/L363 — their probes were
   real; narrow their scope, as `e330d1aa` did for 43o/53b.
5. `findings/DEAD_ENDS.md` entry 37 (L37) — already carries the 2026-12-09
   erratum; on upgrade append the 2026-12-11 S-grade 14.00 byte reference.

Suggested replacement text for (1)/(3) is drafted in
`.local/issue357-verdict-reply-2026-12-11.md`.

## Bottom line

14.00 `0x1f0/0x41`: **PARTIAL → raw-byte-backed for boot A (grade S)**.
Request layout, reply structure, and all four canonical low16 sites verify
exactly and match the 14.10 pid-217 ledger sites. The five-boot claim,
absolute slides, and firmware attribution remain reporter-asserted. No
kernel R/W is implied either way; this lane stays a read-only disclosure
until per-firmware RVAs are held locally.
