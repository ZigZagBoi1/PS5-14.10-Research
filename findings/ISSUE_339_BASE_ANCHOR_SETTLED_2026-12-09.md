# Base anchor settled: galberik statics x device measurements x fingerprint canon (issue #339, 2026-12-08 comments)

Date: 2026-12-09
Type: offline cross-verification of issue #339 comments from 2026-12-08
(hex0x42424242 12:32Z id=7517034175, sanechkin79 18:23Z id=7526727519,
hex0x42424242 18:28Z id=7526862802). No console contact. galberik
userland cloned and pinned at Andrew-dll/galberik-userland @ f453bcf
(full SHA f453bcfe382e93b473bd7420fb8ee31bf1429ebf, commit title "Add
prominent not-a-jailbreak warning"); offsets read from
`document/en/ps5/src/firmware/offsets/14.10.js`, annotated "verified
against dump/14.10 (Neko.1400)".
Grades: static arithmetic verification S; external on-device numbers
attributed, not merged. No ledger [M] rows change.

## 1. The claim under test

hex0x42424242: the galberik statics settle the 14.00/14.10 Client-vtable
slot fingerprint conflict (0x170F978 vs 0x1710B78) in favour of
0x1710B78, and correct every bench's reported BASE anchor: the client
address point RVA is 0x324DB28, so `BASE = VP - 0x324DB28` (hypothesis
C), and the inherited `BASE = VP - 0x724DB28` (hypothesis A) arithmetic
is exactly 0x4000000 (64 MiB) high.

sanechkin79 accepts the correction on their side, fixes the inverted
taxonomy ("C was listed as not a base while A was the fallback"),
records `0x1710B78` as canonical in their docs (0x170F978 was a stale
line in one recipe file), and confirms they hold only V00/V10/V30/V38 —
the full eight-entry VT-ENTRY-0..7 dump is still not posted.

## 2. Galberik statics at f453bcf (14.10.js)

```
wk_client_ap:          0x324db28
wk_function_ap:        0x3145ab0
wk_function_slot2:     0x7e0b60
wk_fake_client_vtable: 0x324d8a0
wk_ret:                0x1750
```

The header comment: "verified against dump/14.10 (Neko.1400)" and
"libkernel offsets aligned with 14.00 (same libkernel build, confirmed
by runtime LK_PROBE...)". The README states 14.00 and 14.10 NKWebKit
LOAD segments are byte-identical (shared offsets) — a claim, graded
here as external-static, not [M].

## 3. Arithmetic verification (all four checks close exactly, local)

| Check | Computation | Result |
|---|---|---|
| wk_client_ap low bits vs fingerprint canon | 0x324DB28 & 0x3FFF | 0x1B28 OK (canon: 0x1B28; sanechkin79's per-boot VT & 0xFFF = 0xB28) |
| wk_fake_client_vtable = VT - 0x288 | 0x324DB28 - 0x288 | 0x324D8A0 OK (matches sanechkin79's empirically-found working table VT-0x288) |
| wk_ret = VT - S2/S4/S5 delta | 0x324DB28 - 0x324C3D8 | 0x1750 OK (fingerprint S2/S4/S5 delta 0x324C3D8 -> slot RVA; ng643 p818 s2 RVA 0x1750 [M]) |
| slot0 (S0) = VT - VP-S0 family delta | 0x324DB28 - 0x1710B78 | 0x1B3CFB0 OK (ng643 p818 s0 RVA 0x1B3CFB0 [M]) |

The A-vs-C spread: 0x724DB28 - 0x324DB28 = 0x4000000 = 64 MiB exactly,
matching the taxonomy doc's text-size arithmetic
(`findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md:22`).

Consistency note: this repo's `tools/validate_galberik_offsets.py` —
written for PR #335 before the correction — already models the two
bases as the same anchor modulo the fixed 0x4000000 text-to-image bias
(EXTERNAL 0x324DB28 + bias = LOCAL 0x724DB28) and passes OK on the
current tree. The validator's invariant ("the two numbers differ by
exactly the text size") is what the correction asserts; only the
semantics change: the galberik statics name the image-base side of the
bias (C), not the text-base side (A).

## 4. Consequences for this repo's open items

1. Fingerprint conflict: three independent sources now agree on
   0x1710B78 — our 14.10 p818 [M] row (8/8), sanechkin79's corrected
   14.00 walk, and the galberik statics (the wk_client_ap/wk_ret
   numbers only reproduce the observed deltas if VT is the client
   address point at RVA 0x324DB28, which forces slot0 to 0x1B3CFB0).
   The ask for the raw 8-slot VT-ENTRY beacons stands as a structural
   confirmation, but it is no longer blocking: the conflict itself is
   settled by the statics. sanechkin79 explicitly confirms they do not
   hold the full dump and are not claiming the structural gate.

2. Image-base hypotheses A/B/C (taxonomy doc): the galberik statics
   name C (0x324DB28) as the image base and demote A from "[M] text
   base, candidate image base" to "text base only". The BASE values
   reported across hex's 46+ walks are arithmetic-only errata (-0x4000000
   uniform shift); no measurement is invalidated because the style-read,
   walk, and scans operate on absolute VAs. The same applies to any
   absolute BASE arithmetic in this repo derived from the A anchor —
   the distances are right, the anchor name was wrong. sanechkin79's
   page-oracle bounds are consistent with C (VT - 0x76E000 as the top
   of an ~44.9 MB XO .text) and inconsistent with A (which would imply
   a ~111 MB .text nobody has observed).

3. `BASE = VP - 0xC6A1B28` (the data-gather rig hardcode, graded [I]
   assumption in the taxonomy): sanechkin79 pins 0xC6A1B28 as a 13.60
   s0 fingerprint, not a 14.00/14.10 base. The taxonomy's verdict —
   "matches neither [M] anchor" — stands and is now explained:
   it is a correct number from the wrong firmware. The rig's hardcode
   remains unverified-by-capture but its provenance is closed.

4. The p817 A/B magic-read discriminator (TODO.md "Resolve image base
   A vs B") is overtaken by the statics for the 14.00/14.10 base
   question — no boot needed. The only read-based item left from that
   taxonomy section is bracketing the text-top readable side, which the
   ng643 kill-boundary capture already half-covers.

## 5. Cross-bench protocol state (for the record)

- Wednesday protocol accepted by both benches: hex will post the exact
  beacon sequence and per-run source hashes for the stock chain
  (galberik @ f453bcf) and the mw=2 arm (p575b commit) — the first
  two-gate increment measurement across builds. sanechkin79 is not
  duplicating the run; a divergent result is a data point, not a
  dispute.
- The 14.22 kernel ELF provenance question is closed on hex's side:
  they hold no kernel ELF from any firmware; the 14.22 analysis in
  ng643's PR #345 (`pub/anchor-1422` branch: frag6_input disassembly,
  ICMP6_ND_INPUT_1422.md, SYSCALL_ID_MAP_14_10.md) is analysis text,
  and any source-ELF provenance sits with the upstream bench, not with
  either commenter. Both sides treat unverifiable AIO claims as notes,
  not cross-checks — consistent with this repo's grading discipline.

## Not done here

- No console contact, no execution of galberik JS, no host server.
- No edits to the taxonomy doc, TODO.md, or the validator semantics —
  this doc records the settlement; a follow-up edit pass (taxonomy
  erratum section, TODO item closure with this citation) is the next
  session's call.
- External on-device numbers (hex's 46+ walks, sanechkin79's 20 VERDICT
  runs, per-unit table_shift table) remain attributed, not merged.
