# POC: Canvas2D use-after-free (CVE-2026-43720) - bidirectional R/W over Canvas2D fields

## Summary

A `getContext('2d', opts)` reentrancy bug (CVE-2026-43720) is unpatched on PS5 firmware 14.10, letting a stale `CanvasRenderingContext2D` JS wrapper alias a freed-and-reclaimed context. This gives a bidirectional read/write channel over the Canvas2D transform matrix and several numeric fields. This is a WebProcess (browser-side) primitive only; it is not kernel read/write and does not corrupt kernel memory.

## What it proves

- CVE-2026-43720 is unpatched on PS5 14.10 (WebKit 605.1.15 / Version 17.0): a `desynchronized` getter re-enters `getContext('2d')` during dictionary conversion, yielding two distinct wrappers (`outer !== inner`) for the same canvas. [M]
- The stale `inner` wrapper points at a freed 768-byte FastMalloc slot that is reclaimed same-type by spraying 80 fresh Canvas2D contexts. [M]
- A bidirectional alias is established: writes through the stale wrapper are visible from a spray context, and writes through that spray context are visible through the stale wrapper. [M]
- The aliased channel covers the 6 transform-matrix doubles (a,b,c,d,e,f) plus `lineWidth`, `globalAlpha`, `shadowBlur`, `shadowOffsetX`, `shadowOffsetY`, `miterLimit`, `lineDashOffset`, and `save()`/`restore()` operate on the reclaimed state. [M]
- The probe completed without a crash and is reported repeatable. [M]

## What this does NOT prove

- This is a WebProcess / browser-side primitive, not kernel read/write. No kernel memory is read or written. [I]
- No controlled kernel corruption, and no WebProcess-to-kernel pivot, is demonstrated. [I]
- It is NOT an arbitrary read/write even inside the WebProcess: values pass through Canvas2D getters/setters and are interpreted as floats. [M]
- No info leak of a heap pointer: DAZ (Denormals-Are-Zero) in the 14.10 MXCSR returns 0.0 for heap pointers read as float64, so this primitive does not by itself leak a pointer or defeat WebProcess ASLR. [M]
- Cross-type reclaim (ArrayBuffer spray into the 768-byte Canvas2D size class) is dead on this build. [M]

## Method & tools

- Delivery: `host.py` DNS spoofing + HTTPS via the PS5 User Guide redirect. [M]
- Trigger: define a getter on `opts.desynchronized` that calls `canvas.getContext('2d')` on first access, then call `canvas.getContext('2d', opts)`; the getter fires during argument/dictionary processing so the inner context is replaced while its JS wrapper remains live. [M]
- Reclaim: spray 80 Canvas2D contexts with sentinel transforms; one lands in the freed slot (reported as `spray[9]`). [M]
- Verify: read/write the transform matrix and numeric properties through both the stale wrapper and the aliased spray context, and exercise the save/restore state stack. [M]

## Steps to reproduce

1. Serve the probe to a retail PS5 on 14.10 via the Guide redirect (`host.py`, DNS + HTTPS).
2. Load `probes/phase13_webkit/p553-canvas-uaf-write-confirm.js`.
3. Observe the beacon sequence: `TRIGGER` (`same=false`), `SPRAYED n=80`, `CHANNEL-OK`, `WRITE-OK`, `ALIAS-FOUND`, `REVERSE-OK`, the `PROP-*` checks, `STATE-RESTORE1/2`, and `ALIVE`.
4. Confirm written matrix/property values read back identically through both the stale wrapper and the aliased spray context.

## Evidence

- `details/phase13_webkit/p553_canvas_uaf_rw_20261104_194910.txt` - full 20-marker beacon run, mechanism writeup, 6-double + 7-property channel, no crash (2026-11-04). [M]
- `details/phase13_webkit/p553_canvas_uaf_write_confirm_20261026.txt` - on-device beacon sequence with concrete readback values and the `spray[9]` alias; records the DAZ info-leak blocker and dead cross-type reclaim (2026-10-26, reconstructed from session beacon data). [M]
- `probes/phase13_webkit/p553-canvas-uaf-write-confirm.js` - the probe source that produced the above runs. [M]
- `findings/WEBKIT_FINDINGS.md` - Finding 14 and status table: CVE-2026-43720 marked UNPATCHED on PS5, bidirectional R/W confirmed, browser arbitrary R/W and code execution marked NOT demonstrated (info leak blocked by DAZ). [M]
- `findings/PROGRESS_AUDIT.md` - scores this as a browser-side primitive with no controlled kernel corruption; kernel read/write remains 0/10. [R]

## Scope & limits

- Firmware: 14.10 (WebKit 605.1.15 / Version 17.0). One run reports elanonimo832 confirming the same markers on PS5 Pro 14.20 (same WebKit branch); this doc grades that as reported, not independently measured here. [R]
- The `p553_canvas_uaf_write_confirm_20261026.txt` capture notes it was reconstructed from session memory because the original beacon output (`host.py` stdout) was not persisted at run time; the 2026-11-04 run is a persisted 20-marker log. [M]
- The primitive is confined to the WebProcess and to Canvas2D float fields. Advancing past it requires a heap-pointer info leak (blocked by DAZ) and a kernel pivot, neither of which is demonstrated.
