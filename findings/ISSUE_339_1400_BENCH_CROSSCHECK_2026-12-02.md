# Cross-check: sanechkin79 14.00 walk data (issue #339) against the repo's measured evidence

Date: 2026-12-02
Type: offline external-repo cross-verification (no console run, no access to the
private `sanechkin79/ps5-14.00-research` repository — only the three issue #339
comment bodies are analyzed).
Grades: static analysis of posted numbers is **S**. On-device claims by the
external bench are attributed to sanechkin79 and are **not** merged into local
[M] evidence. Repo-ledger measurements keep their original attribution.

## Sources

| Source | What it provides |
|---|---|
| issue #339, comments 1–3 (sanechkin79, 2026-12-02) | 14.00 retail bench: RIP reproduction, SELF/VP/VT walk data, two open limits |
| issue #339 comment (hex0x42424242) | 14.10 answer to the "TEXT pointer in 192B lane" ask |
| `details/INDEX.md` rows `p818-boundary-scan`, `p818-slot-offsets` (2026-11-18) | 14.00 bench: 8/8 slot deltas identical to the 14.10 family, 3 slides [M] |
| `details/INDEX.md` rows `p973-got-transfer-limit`, `p973-forgeread-bracket-method` | 14.00 bench: base-relative GOT does not transfer [M]; read bracketing [I] |
| `findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md` | validated walk fingerprint: per-slot VP-relative deltas and structural checks |
| `findings/FONTFACE_RECLAIM_LEAK_14_10.md` | 14.10 reclaim constraints (one success per WebProcess; write-after-getter timing) |
| `details/VP_LEAK_SESSION.txt` | 14.10 walk sessions: VP/SELF/FO/slot values |

## The validated reference fingerprint (14.10, tester-rig)

`findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md` pins the walk-validity gate. A
complete CSSFontFaceSet Client-vtable walk must satisfy:

| Check | Expected |
|---|---|
| deleting-destructor pair | `S1 == S0 + 0x30` |
| ICF-folded empty bodies | `S2 == S4 == S5` |
| `VP - S0` | `0x1710B78` |
| `VP - S1` | `0x1710B48` |
| `VP - S2/S4/S5` | `0x324C3D8` |
| `VP - S3` | `0x1710478` |
| `VP - S6` | `0x1ABA728` |
| `VP - S7` | `0x1710318` |
| all slots | nonzero, module-band |

The 14.00 p818 capture (`details/p818_fw1400_boundary_scan_20261118.txt`,
ledger rows 2026-11-18) satisfies all of these on 14.00: three slides, all
eight slots reconstruct one VP per slide (e.g. slide 2 → `0x82FB0DB28`), and
that VP passes the canon (`VP & 0x3fff == 0x1B28`). Ledger claim
`p818-slot-offsets` [M]: "All 8 slot deltas identical to 14.10".

## Analysis of the #339 walk data (S)

sanechkin79 posts (comment 3): `s0=0x81cf7cfb0`, `s2=0x7ec1c9d50`,
`s6=0x81da843f4`, and the claims "`VP & 0x3fff == 0x1b28` — your canon holds on
14.00" and "`VP - s0` is constant across boots (`0x170F978` in two different
runs)".

### 1. The claimed delta fails the poster's own canon check

`VP = s0 + 0x170F978 = 0x81E68C928`. `0x81E68C928 & 0x3fff = 0x0928`, not
`0x1B28`. The two claims in the same comment are mutually inconsistent: a VP
derived from their own stated delta does not satisfy the canon they affirm.

Substituting the reference-family S0 delta instead: `VP = s0 + 0x1710B78 =
0x81E68DB28`, and `0x81E68DB28 & 0x3fff = 0x1B28` — passes exactly. A VP that
satisfies the canon is one hex sub-page away from the claimed one; the
difference between `0x170F978` and `0x1710B78` is `0x1200`.

### 2. The posted slot triple fails the fingerprint

| Check | Result |
|---|---|
| `s6 - s0` | `0xB07444` — the family requires `S6 - S0 = 0x3A9BB0`. Fails. |
| `s2` band | `0x7EC1C9D50` sits in a `0x7E…` band while `s0`/`s6` sit in `0x81…`. No single canon-passing VP reconstructs both. Fails. |
| s1/s3/s4/s5/s7 | not posted — the ICF-collapse check (`S2==S4==S5`) and pair check cannot be applied. |

### 3. The vtable-dump sample shows the family structure

The same comment's dump excerpt ("we saw 0x81cf7fb0, 0x81cf7fe0, …") shows two
consecutive entries `0x30` apart — the deleting-destructor pair shape
(`S1 == S0 + 0x30`). The first dump value also differs from the posted `s0`
(`0x81cf7cfb0`) by one missing hex digit in the prose (`0x81cf7c(fb0)` →
`0x81cf7fb0`, `0x81cf7c(fe0)` → `0x81cf7fe0`), so the dump and `s0` are
mutually consistent. The pair structure is right; the *delta family* posted
with it is not.

### Verdict (S)

The 14.00 walk output as posted does not pass the validated fingerprint, and
its headline delta (`VP - s0 = 0x170F978`, "constant across boots") is
arithmetically incompatible with the canon claim made in the same comment.
The most parsimonious reading — consistent with p818's 8/8 match [M] — is
that the 14.00 Client-vtable layout equals the 14.10 family and the posted
delta/slot values contain a derivation or transcription error (a wrong VP
anchor, slot readings mixed across runs, or digit truncation as seen in the
dump excerpt). This is not provable offline: their raw beacons are needed.

**Why it matters:** any ROP target is computed as `VP - <slot delta>`. A
`0x1200`-wrong delta family lands every gadget at the wrong address. The
`0x170F978` figure should not be treated as a measured 14.00 constant until
the raw per-slide slot beacons reproduce it under the fingerprint gate.

**Concrete ask back to the bench:** beacon all eight slots per slide
(`VT-ENTRY-<i>=<addr>` style, as p817/p818 did) so the offline gate
(`validWalkSlots()` criteria above) can be run on 14.00 data. If the full
triple reproduces `0x170F978` with all structural checks passing, the 14.00
layout differs from 14.10 and p818's `p818-slot-offsets` row needs a
correction row — that would be a real cross-firmware finding, not an error.

## Limit A: "text reads crash" (S, evidence-backed)

Their observation (reading code addresses kills the WebProcess on 14.00) is
corroborated by repo-ledger 14.00 measurements:

- p818 methodology: the page at the 14.00 module base is execute-only (EPT);
  the ELF-magic read used to find the 14.10 RVA kills WebProcess on 14.00
  (SIGBUS, not a catchable JS exception). The 14.10 magic scan (PR #240)
  succeeded — the readable-base behavior is per-firmware, and the 14.10 base
  page is readable where 14.00's is not.
- p973 [M]: a 14.10 base-relative GOT RVA hard-faults on 14.00 (control read
  at `VP-0x100` succeeded in the same UID). Only VP-relative vtable deltas
  transfer between the firmwares.

Answer to their question: on 14.10 the repo has **no** mid-`.text` oracle byte
read either — the gadget chain was measured VP-relative (p817 VT-ENTRY
distances), never dumped as bytes. The full text dumps in
`details/phase17_new_vectors/1215a`/`1214c`/`1186a` came from the 13.20
kernel R/W path (module-info + text dump), which is not available to a
browser-only 14.00 bench. Practical route for 14.00 gadgets: publish the
validated 14.00 slot fingerprint, then derive gadget addresses as
`VP - <delta>` and identify gadget semantics offline against a WebKit 14.00
module image, rather than reading code bytes on device.

## Limit B: "the walk kills the dispatch" (S, hypothesis + constraints)

Their observation: dispatch fires only when the lane is planted immediately
after SELF is found; after a walk, the load resolves and survives.

Repo evidence bearing on it:

- `findings/FONTFACE_RECLAIM_LEAK_14_10.md` (14.10 [M]): a successful reclaim
  works **once per WebProcess**; after it, the process stops inside `load()`
  on the next attempt. A walk-then-dispatch sequence spends process state the
  dispatch path needs.
- p817 key fix (ledger, 14.10 bench): the dispatch requires `status = 0`
  (Loading) and `m_ranges.size = 1` before PH3. Walk activity that advances
  face status is a plausible reason the later load resolves instead of
  dispatching.

Proposal grounded in their own data (S): the full VT search is unnecessary
for gadget addressing. Their chain is `SELF → L1/L2 → FO → VP` — VP comes
from `FO`, not from the VT dump. With a validated 14.00 fingerprint, all
eight gadget-relevant deltas are constants, so the run sequence can be
`SELF → FO → VP → plant lane → trigger immediately`, with no VT dump between
VP and dispatch. That removes the expensive/state-changing step from the
critical path instead of trying to make the process survive it.

## Corroborations worth recording

- The `SELF → L1/L2 → FO → VP` chain shape and the `b0a=[0,0x80]` low-byte
  reduction, `b2Ref = (L2>>16)&0xFF` ordering, ~487k-read OOM ceiling, and
  the stale-`localStorage` resume trap are new practical 14.00 datapoints
  from sanechkin79's bench (attributed, external [M]). They do not change any
  14.10 grade.
- The "192B lane never contains a TEXT pointer directly" conclusion
  (hex0x42424242, comment 1) matches our 14.10 record: p563/p564 leaks show
  only `+0x00=1`, `+0x58`/`+0x68` heap pointers
  (`findings/FONTFACE_RECLAIM_LEAK_14_10.md`).

## Not done here

- No console contact, no payload, no PUP.
- No access to `sanechkin79/ps5-14.00-research` (private; invite went to
  ZigZagBoi1). Everything above derives from the issue #339 comment bodies.
- No grade changes: p818-slot-offsets stays [M] pending the bench's raw
  beacons; no doc sweep triggered (no shared address/layout claim changed in
  *this* repository's own evidence).
