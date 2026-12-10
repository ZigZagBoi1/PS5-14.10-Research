# Cross-check: independent second-retail 14.10 p691 walk (issue #295) against committed evidence

Date: 2026-12-05
Type: offline reconciliation (no console run, no new capture). Issue #295 was
read in full via `gh issue view 295 --json title,body,comments`: body by
hex0x42424242 (2026-11-17, “Independent bench: p691 walk on second retail
14.10”) plus all 44 comments, including the ask-3 confirmations in comments
1, 35 and 40 and the preference-table follow-up in comment 3. Comments 4–34
and 36–44 are the later session/canvas thread grew into; they are grouped at
the end of this doc and are not re-graded here except where they bear on the
original asks.
Grades: static analysis of posted numbers is **S**. On-device claims by the
external bench are **R** here (referenced, not measured in this run) and are
**not** merged into local [M] evidence — the body’s capture `df9aa1c9` is not
committed in this repo (see “Committed-capture search” below), so its
externally claimed [M] stays [R] until a capture lands. Repo-ledger
measurements keep their original attribution. Grades per `CONTRIBUTING.md:36-45`.

## Sources

| Source | What it provides |
|---|---|
| issue #295 body (hex0x42424242) | second-retail 14.10 p691 walk, Client vtable, slot0 delta, forward map, two negatives (p690, p692) |
| #295 comment 1 (MoistRecognition69) | VP-RVA reconciliation table vs `0x724DB28`; ask 3 |
| #295 comment 3 (hex0x42424242) | preference-name identification of the `VP+0x10CC48` records; downward-read faults |
| #295 comments 35, 40 (jsrkamal2002, ng643) | independent ask-3 confirmations from committed p818 data and a third bench |
| `findings/ISSUE_339_1400_BENCH_CROSSCHECK_2026-12-02.md:23-44` | validated reference fingerprint and canon gate (pattern for this doc) |
| `findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md:12-17,37-55` | the three VP distances (`0x724DB28`/`0x324DB28`/`0xC6A1B28`), image-base hypotheses A/B |
| `findings/WEBKIT_VTABLE_RVA_SOURCE_ANALYSIS_2026-11-12.md:31-47,73-96,103-116` | leaked VP is FontFace’s secondary `CSSFontFace::Client` vtable; slot identities |
| `findings/FONTFACE_ITANIUM_ABI_RESOLUTION.md:33-37` / `findings/COOP_ANALYSIS.md:18,38-51` | secondary vptr at `FontFace+0x20`; offset-to-top −32; text-relative slot RVAs |
| `details/p809v25e37_try17_rodata_backwalk.md:41-46,74-75,97-104` | `0x724DB28` upgraded to [M]; offset-to-top −32, RTTI NULL measured [M] |
| `details/p818_fw1400_rva_20261118.md:114-129` | 14.00 slot deltas identical to 14.10 across 3 slides [M] |
| `findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md:19-23,33-40,82-84` | fail-closed fingerprint; parser regression explicitly reproduces #295 |
| `probes/phase13_webkit/data-gather/probe-modules.html:145-153,219` | `validWalkSlots()` gate; `BASE=VP-0xC6A1B28` labelled assumption |
| `probes/phase13_webkit/p691-walk-forge-fixed.html:461-463,469,478` | p691 walk code: computed S0, hardcoded S2 (typo, below), GOT read at `VP+0x2000`, rig BASE |
| `tools/parse_beacons.py:15-17,35-51` | “Issue #295 measured the same slot deltas with VP_RVA 0x724DB28” |
| `details/STATE.md:16,20` | local state: rig `BASE=VP-0xC6A1B28` assumed; anchor taxonomy done 2026-12-02 |

## Committed-capture search (the grading ceiling for this doc)

Searched this repo for `df9aa1c9`, `0x8158edb28`, `0x1000e10ce0`,
`0x10003e6e88`, `0x10CC48`, `VisualViewportAPIEnabled`, `sanechkin79`,
`second retail`, and `0x1710B78`:

- **No raw capture of the #295 body bench is committed.** No `df9aa1c9`
  capture/log exists, and the body VP `0x8158edb28`, L1 `0x1000e10ce0`, FO
  `0x10003e6e88` and the `VP+0x10CC48` records appear nowhere in
  `details/`, `findings/`, `probes/` or `tools/browser_runner/beacon_logs/`.
  `sanechkin79` hits belong to issue #339 only
  (`findings/ISSUE_339_1400_BENCH_CROSSCHECK_2026-12-02.md:1-16`).
- The body SELF value `0x1000e32280` *does* appear in committed later
  captures — as a stale hint, not as the body walk:
  `probes/phase13_webkit/p693-coop-vp-dispatch.html:416` (hint list) and
  `P693-HINT-STALE-0x1000e32280` in
  `tools/browser_runner/beacon_logs/beacons_534e0534-…log:1444,1620` (the
  2026-11-18 session of comments 4ff., cf. `findings/SESSION_2026-11-18.md`).
  A stale-hint reuse in a later probe is not a capture of the body walk.
- Consequence: every #295-bench measurement below is graded **[R]** here,
  however well it matches committed [M] evidence. Matching the committed
  fingerprint is recorded as AGREES / CONSISTENT-BUT-UNVERIFIED, never
  upgraded to local [M] without the capture files listed at the end.

## The validated reference fingerprint (for comparison)

`findings/ISSUE_339_1400_BENCH_CROSSCHECK_2026-12-02.md:28-38` and
`findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md:33-40` pin the gate, implemented
in `probes/phase13_webkit/data-gather/probe-modules.html:145-153`:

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

## Offline arithmetic (computed here, S)

All values below were recomputed from the numbers printed in the issue and
in the committed docs named above; no value is taken on assertion.

Canon — every candidate distance passes, so the canon does not discriminate:

```
body VP 0x8158edb28 & 0x3fff = 0x1B28        (body VP & 0xfff = 0xB28)
0x724DB28 & 0x3fff = 0x1B28   (text_base, taxonomy:12)
0x324DB28 & 0x3fff = 0x1B28   (text_top,  taxonomy:13)
0xC6A1B28 & 0x3fff = 0x1B28   (rig hardcode, taxonomy:14)
0x724DB28 - 0x324DB28 = 0x4000000 = 64.00 MiB exactly (taxonomy:22)
0xC6A1B28 - 0x724DB28 = 0x5454000 = 84.27 MiB pre-text span (taxonomy:55, hyp. B)
```

Comment 1’s reconciliation table (`VP_RVA = 0x724DB28`) recomputes exactly:

```
0x724DB28 - 0x1710B78 = 0x5B3CFB0  ✓ (s0, COOP_ANALYSIS.md:44)
0x724DB28 - 0x1710B48 = 0x5B3CFE0  ✓ (s1; = s0_RVA + 0x30, COOP_ANALYSIS.md:45)
0x724DB28 - 0x1710478 = 0x5B3D6B0  ✓ (s3, COOP_ANALYSIS.md:47)
0x724DB28 - 0x1ABA728 = 0x5793400  ✓ (s6, COOP_ANALYSIS.md:50)
0x724DB28 - 0x1710318 = 0x5B3D810  ✓ (s7, COOP_ANALYSIS.md:51)
0x724DB28 - 0x324C3D8 = 0x4001750  ✓ (s2=s4=s5 common stub, COOP_ANALYSIS.md:46-49)
0x724DB28 - 0x76DB28  = 0x6AE0000  (comment 1 text-size row; vs XO ~0x6AD7000, Δ=0x9000, “≈” as stated)
0x724DB28 mod 0x4000  = 0x1B28     ✓ (but see canon note above — all three pass)
```

Cross-checks on committed beacon values (recomputed):

```
VP 0x80f4b9b28 (VP_SLOT_DELTAS_CORRECTED.md:17-26): VP-s0=0x1710B78, VP-s1=0x1710B48,
  VP-s2=0x324C3D8, VP-s3=0x1710478, VP-s6=0x1ABA728, VP-s7=0x1710318
VP 0x8402e9b28 (VP_LEAK_SESSION.txt:15,23-31):     same six deltas exactly
ng643 comment 40, three boots: VP-s0 = 0x1710B78 three times, each VP & 0x3fff = 0x1B28;
  first boot also gives VP-s2 = 0x80ce59b28-0x809c0d750 = 0x324C3D8 ✓
```

The s2 typo, quantified (body §3; `p691-walk-forge-fixed.html:463` still
carries `VP-0x324C3DD8n` in this repo):

```
0x324C3DD8 - 0x324C3D8 = 0x2F277A00
body VP - 0x324C3DD8 = 0x7E3429D50   (below text_base 0x80E6A0000 for that VP: s2_RVA = -0x2B2762B0)
body VP - 0x324C3D8  = 0x8126A1750   (= text_base + 0x4001750 ✓)
16 * 0x324C3D8 = 0x324C3D80, so the typo constant = 16*correct + 0x58 (comment 38 “factor of 16” is approximate)
```

Preference-record cross-check (body §6 vs comment 3) — passes internally:

```
string lengths: VisualViewportAPIEnabled=24, WebAPIStatisticsEnabled=23,
  WebAPIsInShadowRealmEnabled=27, WebAnimationsCompositeOperationsEnabled=39  (all exact)
body ptr diff (len24 - len23)      = 0x815eb80a3 - 0x815e899ae = 0x2E6F5
comment 3 implied ptr diff         = 0x2C417A - 0x295A85       = 0x2E6F5  ✓ identical
(VP-ptr) sums: 0x5CA57B + 0x295A85 = 0x860000 and 0x59BE86 + 0x2C417A = 0x860000
  → the §6 boot and the comment-3 boot differ by a page-aligned slide of 0x860000;
    the issue never states the §6 boot’s VP, so this reconciliation is derived here [I/S], not quoted.
“two pointers differ by 0x22” = 34 = 33-byte string + NUL ✓ in principle; the pair is not identified.
```

Terminology arithmetic for comment 40’s caution (see claim 3 below):

```
VP-relative delta VP-s0 = 0x1710B78 is NOT an RVA. Text-relative s0 RVA = 0x724DB28-0x1710B78 = 0x5B3CFB0.
Image-relative s0 RVA under taxonomy hyp. B = 0xC6A1B28-0x1710B78 = 0xAF90FB0.
Comment 40 branch 1: base = VP-2*0x1710B78 = VP-0x2E216F0; & 0x3fff = 0x438 → misaligned ✓ as stated.
Comment 40 branch 2 (“s0 would sit 0x50 below the base”): does NOT reproduce.
  Address-point reading (VP_RVA=0x1710B78): s0_RVA = 0. Vtable-start reading (VP-0x10 is the start): s0_RVA = +0x10.
```

## Claim-by-claim verdicts

### Body §1 — p691 walk reproduces on a second retail 14.10 — CONSISTENT-BUT-UNVERIFIED [R]

Chain shape (`SELF → L1/IM → FO → VP`, `WALK-STOP` alive) agrees with the
committed walk (`details/phase13_webkit/p691_walk_forge_fixed_20261109_235425.txt`
walk chain; `tools/parse_beacons.py:15-17` already records #295 deltas).
The printed values (SELF `0x1000e32280`, L1 `0x1000e10ce0`, IM `0x1000f91000`,
FO `0x10003e6e88`, VP `0x8158edb28`) pass the canon (`& 0x3fff = 0x1B28`) and
no internal contradiction was found, but capture `df9aa1c9` is not committed
(see search above), so this stays [R]. “Same delta `0xed0000` between two
boots” is page-aligned and plausible, but no VP pair is printed to check.

### Body §2 — VP is the Client secondary vtable, offset-to-top −32 — AGREES [S locally; instance R]

`[VP-0x10] = 0xFFFFFFFFFFFFFFE0` (−32 signed) with `[VP-0x08] = 0` is exactly
the committed model: secondary vtable at `FontFace+0x20`
(`findings/FONTFACE_ITANIUM_ABI_RESOLUTION.md:33-37`), offset-to-top −32 measured
in p809 (`details/p809v25e37_try17_rodata_backwalk.md:46,74-75`,
`findings/COOP_ANALYSIS.md:18`), RTTI NULL in this non-RTTI build (p809:75).
Meaning: VP is the address point inside the Client subobject’s vtable; the
header word at `VP-0x10` says the complete `FontFace` object sits 32 bytes
before the Client subobject (`FO-32` in the body’s garbled rendering), which
is the `+0x20` secondary-base placement. The #181 decider the body cites is
#181-external; the committed source/p809 evidence independently agrees.

### Body §3 — slot0 delta, dtor pair, ICF collapse, s2 typo — AGREES [instance R], title wording CONFLICTS

All printed relations match the fingerprint table above and
`details/p818_fw1400_rva_20261118.md:118-125` (identical on 14.00 and 14.10).
One terminology conflict, flagged already by ng643 (comment 40): the title’s
“slot0 RVA `0x1710B78`” conflates a **VP-relative delta** with a module RVA.
`0x1710B78` is `VP-s0`; the text-relative s0 RVA is `0x5B3CFB0` (computed
above). Comment 40’s caution is correct in direction and its first branch
recomputes (`0x438` misalignment), but its second-branch “−0x50 below the
base” figure does not reproduce (0 or +0x10 depending on reading) — a minor
erratum in the comment, not in the body. The s2 typo diagnosis agrees with
committed probes (`probe-modules.html:151`, `p804-vtable-verify.html:10` use
`0x324C3D8`); the committed p691 probe still carries the typo at
`p691-walk-forge-fixed.html:463` — a follow-up patch item for the maintainer,
outside this doc’s scope. Comment 38’s “factor of 16” is approximate
(off by `0x58`, computed above).

### Body §4 — L1 `& 450` not necessary — CONSISTENT-BUT-UNVERIFIED [R]

Compute check passes (`0x1000e10ce0 & 0xfff = 0xce0`). No committed capture
of either the #181 “7/7 &450” set or this `&ce0` winner was found in this
repo, so the necessity refutation stands only as [R]. It is consistent with
the committed gate, which does not test L1 low bits at all
(`probe-modules.html:145-153`). Treat `&450` as a bench-local forward signal,
not a hard gate.

### Body §5 — forward map `VP+0x10000..0x120000`, DYN at `VP+0x120000` — CONSISTENT-BUT-UNVERIFIED [R]; DYN label NEEDS-FOLLOWUP

Method agrees with committed p809 (`p809-elf-got-reader.html:520-522`
coarse scan `VP+0x10000..VP+0x120000`, `:584-587` FWD beacons), and the
`VTAB`/relro and GOT-like classes are plausible for that band. The `DYN`
hit itself needs follow-up: the committed classifier labels a page `DYN`
when ≥3 `(tag,val)` pairs have `tag ∈ KNOWN_DT` and `val>0`
(`p809-elf-got-reader.html:437,451-456`), and tag 1 (`DT_NEEDED`) is in
`KNOWN_DT` — so “eight tag=1 then NULL” trips `DYN` by construction even if
the page is the preference-record table bleeding into the scan window. The
absence of `DT_PLTGOT` (tag 3) and of SCE `0x610000xx` tags in the detail
read argues against a confirmed ELF `.dynamic`. This matches the repo’s own
open item (`TODO.md:53-56`). Ask 1 stays open; no committed
`VP+0x120000` page dump was found to settle it.

### Body §6 + comment 3 — 24-byte records at `VP+0x10CC48` — AGREES internally [computed S]; instance CONSISTENT-BUT-UNVERIFIED [R]

Comment 3 answers ask 2 as far as an [R] identification can: the records are
WebKit preference-key `.rodata` (`kind=5`, length, misaligned string pointer,
extra), not dynstr. The identification is internally strengthened here by
the exact length matches and the `0x2E6F5` / `0x860000` cross-checks above —
the §6 records and comment 3’s named strings are the same table on two boots
differing by a `0x860000` slide. Still [R]: no raw 192 B dump or pointee
capture is committed. The 128 B read at `VP-0x343F87` is also length-
consistent (33+35+50 chars + NULs = 121 B, next name cut by the window).

### Body negatives — p690 variant 1, p692 `unicodeRange` — CONSISTENT-BUT-UNVERIFIED [R]; p692 NEEDS-FOLLOWUP wording

No committed capture of either negative was found. For p692, scope matters:
later committed calibration shows the `fonts.check` range pair *is* read by
the engine on a UAF-forged lane (`findings/SESSION_2026-11-18.md:8`,
`findings/FONTS_CHECK_ORACLE_POLARITY_FIX_2026-11-19.md:6-8`; the committed p690
header at `probes/phase13_webkit/p690-walk-forge-oracle.html:9-11` describes
the same `+0x20` aim mechanism). The body negative therefore refutes only
the specific setter/spray reproduction on that bench/night — “sprayed
`CSSFontFace+0x20` stayed 0” — not the #284 oracle mechanism in general.
Do not cite it as a general refutation of `unicodeRange@+0x20`.

### Comment 1 — VP RVA resolution table — arithmetic AGREES [S]; label NEEDS-FOLLOWUP

Every row recomputes exactly (above), and the `0x724DB28` anchor itself is
committed [M] as the text-base distance
(`details/p809v25e37_try17_rodata_backwalk.md:41-42`,
`findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md:12`). Two label cautions:
(1) “`WebProcess_base + 0x724DB28`” conflates text base with image base —
per the taxonomy (`:37-55`) `0x724DB28` is VP−text_base, and whether text
sits at image offset 0 (hyp. A) or `0x5454000` into the image (hyp. B) is
still open, discriminator = magic reads (`:64-70`). The comment 3 downward
fault at `VP-0x724DB28` is consistent with hyp. B/XO text but, by the
author’s own overshoot note, not decisive. (2) The canon row and the
“round base `0x800000000`” row are non-discriminating as evidence: all three
candidate distances pass the canon (`:16-17`), and the round base arises
only for the specific committed VP `0x80C6A1B28`
(`tools/parse_beacons.py:40`; `0x80C6A1B28-0xC6A1B28 = 0x800000000`), not for
the body VP (`0x8158edb28-0xC6A1B28 = 0x80924C000`). The GOT.PLT
readability note (`VP+0x2000..0x4000`) agrees with committed p691-got-scan
(`details/INDEX.md:3486`, [M] locally; `p691-walk-forge-fixed.html:469`).

### Comment 2 — summary — AGREES except one unsupported attribution NEEDS-FOLLOWUP

Points 1–3 and the s2-typo note agree with the fingerprint above. Point 4,
“the `0xC6A1B28` candidate was the 13.60 RVA”, is not supported by committed
evidence: the repo treats it as an unverified rig assumption of unknown
anchor (`findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md:14,94-97`;
`details/STATE.md:16`; `details/INDEX.md:3489` records it as hardcoded in
the rig, to be recomputed against a 13.60 capture — not as 13.60’s RVA).

### Comment 3 — downward faults — CONSISTENT-BUT-UNVERIFIED [R]; tension NEEDS-FOLLOWUP

Faults at `VP-0xF00000`…`VP-0x3AD1000` all lie *above* text_top
(`VP-0x324DB28`) and far above text_base, i.e. inside the span the taxonomy
calls readable rodata (`:39`). They therefore indicate holes in that span
and/or the stated `face.style` overshoot, and cannot be used against either
anchor; the readable side of text_top was explicitly not bracketed in the
taxonomy (`:13`). The `VP-0x724DB28` fault is the expected discriminator
outcome under hyp. B but is not decisive via an overshooting read. The
author’s decision to stop the downward search is recorded, not graded.

### Comments 35 and 40 — ask 3 — AGREES (arithmetic + fingerprint), with the comment-40 erratum above

Comment 35’s citations check out (`details/p818_fw1400_rva_20261118.md:118-129`,
noting its “CSSFontFaceSet vtable” label is the superseded one corrected by
`findings/WEBKIT_VTABLE_RVA_SOURCE_ANALYSIS_2026-11-12.md:75-96`).
Comment 40’s three boots recompute exactly. Ask 3 (“slot0 delta and −32
against other 14.10 dumps”) is therefore **confirmed at the committed-
evidence level**: delta family and offset-to-top agree across committed
14.10 [M], 14.00 [M], #295 [R], comment 1 [R] and comment 40 [R]. The only
correction is wording: say “VP−s0 = `0x1710B78` (VP-relative)”, not
“slot0 RVA `0x1710B78`”.

### Older committed doc that conflicts (not a #295 fault) — NEEDS-FOLLOWUP for maintainer

`findings/VP_SLOT_DELTAS_CORRECTED.md:34,36` lists `VP-s2 = 0x2CEC3D8` and
`VP-s6 = 0x14BA728`, which contradict its own beacon values at `:17-26`
(recomputed here as `0x324C3D8` / `0x1ABA728`) and are superseded by
p818/data-gather. Anyone citing that older table against #295 would get a
false conflict; the current fingerprint above is the correct comparator.

### Later thread (comments 4–34, 36–44) — out of scope for re-grading here

These comments evolve #295 into the 2026-11-18 oracle/yield session and the
C768 canvas digests. Two scope notes only: (1) hex0x42424242’s 2026-11-18
session captures *are* partially committed (e.g. `beacons_534e0534-…`,
`findings/SESSION_2026-11-18.md`) — distinct from the uncommitted body capture
`df9aa1c9`; (2) the C768 zero-load digests (comments 31–34, 36–39, 41–44)
carry no walk/vtable claim and do not affect any verdict above. A separate
cross-check would be needed to grade that material.

## Arithmetic discrepancies found (summary)

1. Title wording: `0x1710B78` is a VP-relative delta, not an RVA (see §3).
2. Comment 40, branch 2: “s0 would sit 0x50 below the base” — irreproducible
   (0 address-point / +0x10 start).
3. Comment 38: s2 typo is `16×correct + 0x58`, not exactly a factor of 16.
4. Comment 2: “`0xC6A1B28` was the 13.60 RVA” — unsupported in committed evidence.
5. Comment 1: “WebProcess_base” label for the `0x724DB28` anchor should read
   text_base (taxonomy hyp. A/B still open); canon/round-base rows do not
   discriminate candidates.
6. Committed `findings/VP_SLOT_DELTAS_CORRECTED.md:34,36` s2/s6 deltas are wrong
   vs their own beacon values (pre-existing, superseded).

No arithmetic discrepancy was found in: the body VP canon, comment 1’s
table, comment 40’s three boots, the §6/comment-3 preference cross-checks,
or the fingerprint deltas themselves.

## What would upgrade this to [M]

Commit, with server timestamps and probe/UID provenance, the raw captures
behind the body and comments 1/3/40:

1. Body walk capture `df9aa1c9`: `capture-df9aa1c9-*.jsonl` +
   `beacons_df9aa1c9-*.log` (tools/browser_runner/beacon_logs/ layout)
   containing SELF/L1 beacons, `WALK-IM/FO/VP`, the 64 B+ vtable dump or
   `VT-s0..s7` beacons, the 16 B read at `VP-0x10` (offset-to-top + typeinfo),
   and `WALK-STOP`; plus the exact probe HTML used (path/hash) and whether
   `boundary()` was the pre- or post-polarity-fix version. A second-boot
   capture with its VP/s0 pair would also check the `0xed0000` slide claim.
2. Preference table: the raw 192 B dump beacon at `VP+0x10CC48` for a stated
   per-boot VP, plus pointee string-read beacons for at least the four named
   strings (admits the `0x860000` slide reconciliation above to be checked
   instead of derived).
3. Forward map: the p809-style `FWD-*` coarse-scan beacons for
   `VP+0x10000..VP+0x120000` and the `DT-*` detail-read beacons at
   `VP+0x120000` (or the scanMap export), to settle ask 1.
4. Negatives: p690 variant-1 and p692 `unicodeRange@+0x20` beacon logs
   showing the R0/R1 tags and the `+0x20` readback, if those negatives are
   to be cited as [M].
5. Downward faults (only if kept as a claim): `PRE-EDGE` beacons with the
   faulting address, requested vs returned byte counts (overshoot).

With (1) the walk/Client/slot claims can be run through
`tools/parse_beacons.py` / `validWalkSlots()` and entered in the ledger at
[M] for that bench. Until then they remain [R] here.

## Not done here

- No console contact, no payload, no PUP, no probe run.
- No commits, no branch switches, no GitHub posts; no edits to
  `details/INDEX.md`, `details/STATE.md`, `TODO.md`, `findings/STRATEGY.md`,
  `findings/progress.json` or `tools/verify_offline.py`.
- No grade changes to committed rows: p809/p811 `0x724DB28` [M], p818 [M],
  taxonomy S, and the #295 bench claims [R] all keep their existing grades.
- Open for the maintainer: patch the s2 typo at
  `probes/phase13_webkit/p691-walk-forge-fixed.html:463`; decide whether to
  close ask 2 at [R] (preference-table identification) and ask 3 as
  confirmed-with-wording-fix; settle ask 1 (DYN classifier) with a committed
  `VP+0x120000` dump; optional errata asks to comment 40 (−0x50) and
  comment 2 (13.60 attribution).
