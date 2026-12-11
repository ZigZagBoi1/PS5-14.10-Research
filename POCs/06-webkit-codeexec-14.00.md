# POC 06: WebKit userland code-execution path on firmware 14.00

## Summary

The repository carries a complete WebKit userland code-execution path for PS5 firmware 14.00: a FontFace UAF read primitive, firmware-keyed 14.00 offsets and heap calibration, and a forged-vtable dispatch ROP chain derived from public galberik userland work. The 14.00 CSSFontFace Client vtable geometry (VP-relative RVA and all eight slot deltas) is measured on device and matches 14.10. A full end-to-end 14.00 run (`VERDICT 88` plus on-console notification) is an externally attributed on-device result, not a local measurement.

## What it proves

- A 14.00-specific offset file and heap-calibration file exist in the tree, flagged `calibrated: true`, with concrete WebKit gadget RVAs and geometry values. [M-in-repo]
- The 14.00 CSSFontFace Client vtable sits at VP-relative RVA `0x7F00B28` (16 KB-precision distance `0x7F00000` + VP page offset `0xB28`), measured across 16 ASLR slides. [M]
- All eight CSSFontFace Client vtable slot deltas (s0–s7) are byte-for-byte identical between 14.00 and 14.10, verified across 3 ASLR slides on 14.00; this is what lets a VP-relative 14.10 gadget chain transfer to 14.00. [M]
- The FontFace UAF read primitive, 192-byte reclaim, and CSS-serialization read that the 14.00 path relies on are measured (on 14.00 and 14.10). [M] / [R]
- The userland code-execution technique and several offsets derive from public scene research (galberik's userland work); the repo credits this and keeps third-party attribution in the relevant files. [M-in-repo]
- An external retail-14.00 run of the pinned galberik commit reported the full returning-native-chain beacon sequence (`PACKED_SELF_READ`, `ROUNDTRIP_GATE exact=1`, `READER restored=1`, `PIVOT_POST delta=0`, `SETTER_RETURN pass=2`, `VERDICT 88`, plus the on-console notification). [R]

## What this does NOT prove

- No kernel read/write on 14.00. This POC is a userland (WebProcess) code-execution path only; no kernel memory is read, written, or corrupted. [I]
- The end-to-end 14.00 code-execution run is **reported / externally attributed**, not locally measured: the `VERDICT 88` and notification come from an external tester (sanechkin79) running a pinned external commit, with no local console contact. Treat 14.00 end-to-end code-exec as [R], in-progress-verified, not [M]. [R]
- The absolute 14.00 base is NOT settled as [M]. The VP-to-boundary **distance** `0x7F00000` is [M], but the absolute RVA `0x7F00B28` depends on an unresolved `.text`-image-offset assumption (layout A vs. layout B, `0x1000` ambiguity) and is graded [I] in the source. A separate base hypothesis (`BASE = VP − 0x324DB28`, the Client address-point RVA) is argued from galberik statics but is static-arithmetic [S], not merged into measured rows.
- The shared 14.00/14.10 offset table is a **claim** (galberik README asserts the two NKWebKit LOAD segments are byte-identical). It is not locally corroborated: the 14.00 NKWebKit/WebProcess SHA-256, build ID, and `PT_LOAD` map could not be recovered (execute-only first page, no 14.00 image/PUP in corpus, blocked loader fd). Only the narrow VP-relative vtable-slot transfer is corroborated [M]; a 14.10 base-relative import-GOT RVA faulted on 14.00 [M]. [R] / [I]
- Most of the 14.00 `wk_*` gadget RVAs (pivot/capture, pop/store gadgets, GOT slots, fake-client vtable, libkernel values) have no local byte or symbol confirmation. Only `wk_client_ap` (`0x324DB28` → image-relative `0x724DB28`) and the common stub `wk_ret` (`0x1750` → `0x4001750`) are numerically corroborated against local evidence. [I]
- The stock 14.00 calibration indices are not universal: an external unit saw calibration drift and converged on different indices, and the repo's committed 14.00 calibration (`early_string_index=670`, `early_dash_index=673`) differs from the externally reported `1510/1511` sweep result — calibration is per-unit/per-build. [R] / [M-in-repo]

## Method & tools

- Delivery: `host.py` serving the User's Guide WebView over HTTPS with a `manuals.playstation.net` DNS override (external run used port 443). [R]
- Read primitive: FontFaceSet UAF — a JS-created face plus a CSS-rule face, `face.loaded` / `FontFace.prototype.then` getter reentrancy, rule removal, forced layout, and an in-getter 192-byte `ArrayBuffer` spray that reclaims the freed `CSSFontFace`; the reclaimed face is selected via engine-written pointers at `+0x58`/`+0x68`. [M]
- Base recovery on 14.00: `.rodata → .text` boundary scan (the ELF header page is execute-only on 14.00, so ELF-magic scanning fails; the probe steps downward from the vtable pointer VP in 256 KB then 16 KB increments until a read faults, each fault reloading with a new ASLR slide; state survives server-side). [M]
- Code-execution path: forged-vtable dispatch planting a callback that uses a real module-resident vtable (heap-resident counterfeit vtables failed locally), with VP-relative gadget offsets transferred from the 14.10 chain. [M] / [R]
- Firmware routing: version-keyed offset/calibration files under `exploit/firmware/`, auto-selected per firmware.

## Steps to reproduce

Base/slot geometry (local, 14.00):

1. Serve the boundary-scan probe to a retail PS5 on 14.00 via the Guide redirect.
2. Run the FontFace UAF forgeRead, then the coarse (256 KB) and fine (16 KB) downward boundary scan from VP.
3. Confirm each slide reports `crash=0x7f00000` and `RVA=0x7f00b28`, with the near-VP cross-checks (offsets 0 / +1 MB / +2 MB / +4 MB) all readable.
4. Read the eight CSSFontFace Client vtable slots (Phase B) and confirm the VP−slot deltas match the 14.10 reference.

End-to-end code-exec (external, 14.00 — reported):

5. Serve the pinned galberik userland commit from `host.py` on 443 with the DNS override; load the User's Guide WebView.
6. Allow stock calibration to converge for the unit (external run needed a same-unit sweep, landing on `early_string_index/dash` ≈ `1510/1511`).
7. Observe the beacon chain `PACKED_SELF_READ → ROUNDTRIP_GATE exact=1 → READER restored=1 → PIVOT_POST delta=0 → SETTER_RETURN pass=2 → VERDICT 88` and the on-console notification.

## Evidence

- `exploit/firmware/offsets/14.00.js` — 14.00 WebKit gadget RVAs, `calibrated: true`, `wk_client_ap=0x324db28`, `wk_function_ap=0x3145ab0`, `wk_function_slot2=0x7e0b60`, `wk_ret=0x1750`, etc.; header notes "verified against dump/14.00 (Neko.1400)". [M-in-repo]
- `exploit/firmware/calibration/14.00.js` — 14.00 heap geometry, `calibrated: true`, `early_string_index=670`, `early_dash_index=673`, `stage_bias_cells=11`, `winner_anchor=41`. [M-in-repo]
- `details/p818_fw1400_rva_20261118.md` — boundary-scan write-up: distance `0x7F00000` [M] over 16 slides, RVA `0x7F00B28` [I] (image-offset ambiguity open), and the s0–s7 slot-delta table "MATCH 14.10" [M]. [M] / [I]
- `details/p818_fw1400_boundary_scan_20261118.txt` — raw per-slide beacons (16 measurements, all `RVA=0x7f00b28`), coarse+fine scan counts, XCHK rows. [M]
- `findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md` — records p818's measured VP−first-exec distance `0x7F00B28` (133.2 MB) and the anchor taxonomy. [M] / [I]
- `findings/VP_SLOT_DELTAS_CORRECTED.md` — the 14.10 reference slot values (VP=`0x80f4b9b28`, s0=`0x80dda8fb0`, …) and corrected VP−slot deltas used for the 14.00 match. [M]
- `findings/GALBERIK_USERLAND_CROSSCHECK_2026-11-29.md` — provenance and scope: galberik commit pin, offset-origin normalization (`0x324DB28`+`0x4000000`=`0x724DB28`; `0x1750`+`0x4000000`=`0x4001750`), the external retail-14.00 `VERDICT 88` datapoint attributed to sanechkin79 (galberik issue #4), the shared-table [R] status, the boundary conflict, the blocked 14.00 binary-identity ask, and the four-boot module-relative geometry table. [R] / [S] / [I]
- `findings/ISSUE_339_BASE_ANCHOR_SETTLED_2026-12-09.md` — static-arithmetic settlement of the Client-vtable slot fingerprint (`0x1710B78`) and the `BASE = VP − 0x324DB28` hypothesis; graded [S], external numbers attributed, no measured ledger rows changed. [S]
- `README.md` (Credits) and `CONTRIBUTORS.md` — galberik attribution for the userland technique/offsets and the external 14.00 console datapoints (sanechkin79 "galberik calibration/VERDICT 88"). [M-in-repo]
- `findings/PROGRESS_AUDIT.md` — scoring context: userland code-execution / RIP control credited, kernel R/W explicitly unproven. [M-in-repo]

## Scope & limits

This POC documents the 14.00 userland code-execution **path** and the confirmed-in-repo 14.00 offset/calibration files plus the measured 14.00 vtable base/slot geometry. On-device 14.00 end-to-end code execution is reported by an external tester, not locally measured, and is best treated as in-progress/externally-attested. The underlying technique and several offsets are credited to public galberik userland work. Nothing here establishes kernel read/write, controlled kernel corruption, or a jailbreak on 14.00. The absolute 14.00 image base and the byte-identity of the 14.00/14.10 WebKit LOAD segments remain unresolved pending a 14.00 image from the local corpus or a kernel-side read on a unit where execute-only memory can be bypassed.
