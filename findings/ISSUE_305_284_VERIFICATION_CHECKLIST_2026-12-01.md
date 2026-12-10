# Verification checklist — issues #305 and #284 (WebKit FontFace chain)

Scope: offline tracking only. No console was run for this document. Grades follow
the repository convention in `findings/RESEARCH_EVIDENCE.md` and `CONTRIBUTING.md`.

## Issue #305 — TEXT pointer at 0x1XXXXXXXX via oracle +2 scan

| # | Claim | Stated grade | Needs to close |
|---|---|---|---|
| 1 | FontFace UAF spray reclaim of 192-byte bmalloc slot, 100% reliable | [M] (issue) | Re-run on a second 14.10 unit; confirm slot size and reclaim rate |
| 2 | SELF detection (marker +0x38, L2 high dword +0x6C) | [M] (issue) | Reproduce marker stability across >=3 boots |
| 3 | Oracle bsearch u32 via `document.fonts.check()`, 21 calls/u32 | [M] (issue) | Re-measure call budget and OOM threshold on current build |
| 4 | Text pointer extraction via +2 offset scan | [M] (issue) | Reproduce byte4 separation on a second unit; publish raw beacon log |
| 5 | Text pointer `0x10001A201` (varies per boot) | [M] (issue) | Provide per-boot values + VP-relative delta |
| 6 | P3 object layout (qword0 text, qword1 large, qword2 zero/small, qword3 tiny) | [M] (issue) | Cross-check against 14.00 equivalent object |
| 7 | VP extraction at base + 0x724DB28 | [I] (issue) | Confirm against 14.00 VP distance 0x7F00000 (#299) |
| 8 | forgeRead upgrade using SELF + text base | [I] (issue) | Demonstrate chosen-address read on a second unit |

## Issue #284 — deterministic known-address read primitive

| # | Claim | Stated grade | Needs to close |
|---|---|---|---|
| 1 | Two-stage FontFace/CSSFontFace UAF via `@font-face` + `document.fonts.load()` | [M] (issue) | Re-run with current harness; confirm deletion ordering |
| 2 | 192-byte reclaim with `Uint8Array` sprays | [M] (issue) | Reproduce on second 14.10 unit |
| 3 | Deterministic 4096-byte `Vector<UnicodeRange>` at leaked address M | [M] (issue) | Publish allocation timing and reclaim success rate |
| 4 | Forged chain at M+0x30 reads arbitrary bytes at chosen address | [M] (issue) | Reproduce against heap marker and module address |
| 5 | ASLR defeat: APNG canvas leak yields module pointer P, base = P - 0x7f850 | [M] (issue) | Reproduce on second unit; confirm page alignment |
| 6 | No JS-visible write of a chosen module address yet | [I] (issue) | Track as open blocker; not a measurement |
| 7 | Module write is the remaining blocker | [I] (issue) | Same |

## Cross-check anchors
- `details/p818_fw1400_rva_20261118.md` — 14.00 VP-to-first-XO distance [M]
- `details/p973_fw1400_got_transfer_20261118.md` — GOT transfer negative [M]
- `findings/GALBERIK_USERLAND_CROSSCHECK_2026-11-29.md` (PR #335) — external 14.00 attribution rules

## Notes
- This document does not upgrade or downgrade any grade; it records the
  replication and evidence needed before issue claims can be promoted.
- 13.20 cross-firmware datapoints, if obtained, must be labelled 13.20 and
  must not be presented as 14.10 measurements.
