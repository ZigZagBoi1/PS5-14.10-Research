# POC: WebKit `FontFaceSet::load()` use-after-free with a script-readable heap-pointer disclosure (PS5 14.10, cross-confirmed 14.00)

## Summary

`FontFaceSet::load()` on the PS5 guide browser (WebKit 605.1.15 / "Version/17.0") frees a `CSSFontFace` while the engine still holds a pointer to it. Script reclaims the freed 192-byte chunk with an `ArrayBuffer`, and the engine's continuation writes two live WebProcess-heap pointers into that buffer, which script reads back. This is a JavaScript-only address disclosure; it is **not** a kernel read, a kernel write, or controlled memory corruption.

## What it proves

- [M] A `CSSFontFace` object can be freed from script via the `FontFaceSet::load()` UAF trigger, and the freed 192-byte chunk is reclaimable by a same-size `ArrayBuffer` allocated inside the triggering getter.
- [M] After reclaim, two live WebProcess-heap pointers are written by the engine into the attacker-readable buffer at offsets `+0x58` and `+0x68`, and script reads them. A control page without the free leaves the buffer byte-clean.
- [M] The two leaked qwords track the heap across page loads / navigation (they are pointers, not constants), and lie in the WebProcess heap range (`0x10…`).
- [M] The engine accepts the reclaimed chunk back as a live object when `+0x58`/`+0x68` are templated with the engine's own leaked pointers (page survives a second stage; "p564 survival trick").
- [M] A second reclaim is reproducible in the fresh-face-per-phase + intervening-GC page shape (`p599`, `p590`).
- [R] Cross-firmware: the same UAF and leak are reported confirmed on 14.00 as well as 14.10 by independent benches (issue #155).
- [I] The three upstream FontFace UAF fixes (WebKit bugs 312202 / 313577 / 322233) were committed in 2026, after the 605.1.15 branch point, and are assessed absent from the shipped PS5 build.

## What it does NOT prove

- It does **not** prove a kernel read or a kernel write of any kind. The leaked values are userland WebProcess heap addresses only; no kernel pointer is involved.
- It does **not** prove controlled kernel corruption, or controlled memory corruption of any object chosen by the attacker.
- It does **not** disclose the address of attacker-owned memory (no self-address). The leaked pointers are the engine's own internal allocations (`WeakHashSet` impl at `+0x58`, `WeakPtr`/`m_wrapper` impl at `+0x68`), so a fake object / fake vtable still cannot be aimed.
- It does **not** establish a full jailbreak or any post-exploitation capability.
- The disclosure window is **unstable**: the same page on the same console either reports the pointers or dies in the continuation, and the outcome is decided by heap state not settable from JS. A clean scan is inconclusive; a death only shows a small-class buffer took a chunk still in use.

## Method & tools

- Target: PS5 retail firmware 14.10 guide browser (DNS/HTTPS redirect entry). UA observed `PlayStation 5/14.10`, `AppleWebKit/605.1.15`, `Version/17.0`. The UA string does not by itself identify the exact WebKit source revision.
- Technique: `FontFaceSet::load()` UAF (tracked as CVE-2026-43715) → free `CSSFontFace` inside a `FontFace.prototype.then` getter → spray same-size `ArrayBuffer`s to reclaim the 192-byte chunk → read engine-written pointers → optionally template the buffer to survive.
- Probes: `probes/phase13_webkit/p563-fontface-reclaim-leak.html`, `p564-fontface-reclaim-template.html`, combined `probes/phase23_info_leak/p682_fontface_canvas_arbread.html`; second-reclaim shape `probes/phase13_webkit/p599-gc-destructor-test.html`, `p590-two-uaf-test.html`. All measurements are on-console captures; this doc runs no console.

## Steps to reproduce

1. Load the probe page in the 14.10 guide browser on a fresh WebProcess (one successful reclaim per process; relaunch the guide to retry).
2. Create a JS `FontFace` (`f0`) and a `@font-face` style rule (`s0`); add the JS face and touch `.loaded`.
3. Install a `FontFace.prototype.then` getter. Inside it: drop the last reference to the style element (`remove()`, clear `textContent`, null it), `document.fonts.delete(this)`, force layout (`document.body.offsetHeight`), then spray `ArrayBuffer`s across size classes 64…2048 (8 each) and keep them.
4. Call `document.fonts.load('1em f0, s0', 'AB')`.
5. ~80 ms later, scan the 192-byte buffers for ≥3 non-zero bytes; read qwords at `+0x58` and `+0x68` — these are the leaked heap pointers.
6. (Optional, survival) Template every 192-byte buffer: refcount `1` at `+0x00`, and write the leaked pointers back at `+0x58`/`+0x68` so the engine's continued use does not crash the process.

## Evidence

- [M] Reclaim + leak measurement, member mapping, control page, repeatability table, constraints — `findings/FONTFACE_RECLAIM_LEAK_14_10.md`
- [M] Minimal trigger, leaked-value table, buffer-templating survival code, device results (2026-11-05 P682v2) — `findings/FONTFACE_HEAP_LEAK_TECHNIQUE.md`
- [M] Device capture (p563/p564 FontFace two-stage run, stored under the pre-split name) — `details/phase13_webkit/p564_canvas_force_reclaim_20261028.txt`, `details/phase13_webkit/p563_canvas_crosstype_reclaim_20261028.txt`
- [M] Second-reclaim in fresh-face+GC shape (`P2:HIT`, forged-table survival) — `details/phase13_webkit/p599v4f-two-phase-uaf_20261104_051500.txt`, `details/phase13_webkit/p599v4i-null-spray-test_20261104_054400.txt`
- [M] Two consecutive UAF in one WebProcess (`TWO_UAF=YES`) — `details/phase13_webkit/p590_two_uaf_test_20261103.txt`
- [M/analysis] Reconciliation of the two page shapes (which shape reclaims in stage 2) — `findings/FONTFACE_SECOND_RECLAIM_RECONCILIATION_2026-11-06.md`
- [R] Cross-firmware confirmation on 14.00 and 14.10 (independent benches) — `findings/ISSUE_155_CROSS_FIRMWARE_ANALYSIS.md`
- [I] Upstream fix absence / branch-point analysis (bugs 312202/313577/322233) — `findings/UPSTREAM_FONTFACE_UAF_ANALYSIS_2026-10-31.md`; UA-string caveat in `findings/WEBKIT_FINDINGS.md`
- [M/context] Finding 12/13, DoS-vs-leak distinction, CVE-2026-43715 write-up assessment — `findings/WEBKIT_FINDINGS.md`

## Scope & limits

- Firmware identity is as reported by the captured session; this is an offline documentation pass, not independent reproduction or firmware attestation.
- The leak is a first-stage address disclosure with an unstable window, not a corruption primitive. Per the project's own audit, no controlled kernel corruption, kernel read, or kernel write has been demonstrated; see `findings/PROGRESS_AUDIT.md`.
- Combined FontFace-leak + Canvas-UAF arbitrary-read (P682) reached the forge stage but did not yield a confirmed arbitrary read at a known address; the self-address blocker remains open (`findings/FONTFACE_HEAP_LEAK_TECHNIQUE.md`).
