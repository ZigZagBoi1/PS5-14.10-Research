# Probe audit — phase23 p565–p569, 572a, and APNG malformed-decoder probe (2026-12-05)

Offline audit only. No probe was executed against a console, nothing was
committed, pushed, or posted. Branch: `offline-fixes` (unchanged).

## Scope and method

Read in full: `probes/phase23_info_leak/p565_fontface_self_addr.js`,
`p566_canvas2d_layout.js`, `p567_feature_detect.js`,
`p568_arraybuffer_768_reclaim.js`, `p569_fontface_canvas_combo.js`,
`572a_errno_deep.lua`. Compared against `CONTRIBUTING.md` (probe rules:
beacon contract, `pcall`/`try-catch`, never hardcode addresses), the
known-good same-directory probe `p682_fontface_canvas_arbread.html`, the
`phase13_webkit` FontFace/Canvas probes, `details/INDEX.md`,
`findings/PROBE_INDEX.md`, `findings/ALL_PROBES.md`, and
`findings/WEBKIT_INFO_LEAK_STRATEGY.md`. TODO items are cited by their wording
as read at audit start (the 2026-10-28-header version of `TODO.md`,
Priority 0 lines for P567/P568/P569/P565/P566, the two APNG items, and
Priority 1 item 572a). Note: during this audit the parent session
concurrently rewrote `TODO.md`, `findings/STRATEGY.md`, `findings/ALL_PROBES.md`
and `probes/phase13_webkit/p691-walk-forge-fixed.html` in the same working
tree; none of those edits are mine, none were reverted, and the maintainer
should reconcile the old-vs-new Priority 0 framing when landing this audit.

**Numbering-collision warning.** `phase13_webkit/` has its own
`p565-bmalloc-delta.html` … `p569d-then-isolation.html` series (FontFace
bmalloc/refcount probes). These are *different files* from the
`phase23_info_leak/` `p565_*.js` … `p569_*.js` fragments audited here,
under colliding numbers. INDEX rows `p565`/`p566` (2026-10-28,
`details/phase13_webkit/p565_canvas_offset128_20261028.txt`,
`p566_canvas_full_reclaim_20261028.txt`) are phase13 canvas probes, not
evidence that the phase23 `.js` files below were run. Any bench run must
name the directory explicitly.

## Checks run offline (all results)

| Check | Command (essence) | Result |
|---|---|---|
| JS syntax, p565–p569 pre-edit | `node --check` each file (node v24.22.2) | all 5 OK |
| JS syntax, p565/p566/p568/p569 post-edit | `node --check` each file | all OK |
| JS syntax, p567 Wasm bytes | extracted byte array, `new WebAssembly.Module/Instance` in Node, `i64.load` of `0x10DEADBEEF` | OK (`WASM-OK bigint …10deadbeef`) — bytes are valid, no fix needed |
| Lua syntax, 572a post-edit | `.venv` lupa (Lua 5.5) `load(src)` compile-only; no 5.1 interpreter on this host | compiles (`True`); edits use only 5.1-safe constructs. Compile-only is not execution |
| Beacon acceptance | `tools/browser_runner/capture.decode_request` on synthetic p565/p568/p832 paths | all `accepted` (`/beacon/<msg>` and `/beacon.php?tag=…` are capture formats, README lines 44–50) |
| `parse_beacons.py` | run on synthetic phase23-format log in `/tmp` | `no beacon runs found`, exit 1 — **by design**: that tool only parses the data-gather `MOD-…?u=UID` rig (`BEACON_RE`, line 55). Phase23 beacons are for `capture.py`/`serve.py`, not `parse_beacons.py`. Not a defect in these probes |
| p832 HTML parse | Python `html.parser` feed | OK |
| p832 JS syntax | extract `<script>` → `node --check` | OK |
| p832 builders | slice `__P832_BUILDERS_START/END` block, run in Node, assert CRCs/lengths/IEND presence per variant | all assertions pass (table in APNG section) |

Harness scripts live in `/tmp/opencode/p818check/`, deliberately outside
the repo (file budget: one new probe + this doc).

## Verdict summary

| Probe | Verdict | Run evidence for *this file* | Bugs fixed here |
|---|---|---|---|
| p565_fontface_self_addr.js | **SUPERSEDED-BY-p691** (and phase13 p565-bmalloc-delta/p566-fullmap) | none in INDEX/PROBE_INDEX as phase23 file | `.then` once-guard added |
| p566_canvas2d_layout.js | **SUPERSEDED-BY-p647** | none in INDEX/PROBE_INDEX as phase23 file | DONE beacons on UAF/alias failure |
| p567_feature_detect.js | **RUN-READY** (no edit) | not run as phase23 file, but questions partly answered by p660/p672/p693 (see below); BigInt/Worker rows still open | none — Wasm bytes validated in Node; BigInt/Wasm/SAB paths are detected under try/catch, never assumed |
| p568_arraybuffer_768_reclaim.js | **SUPERSEDED-BY-p682** (AB(768) cross-type lane dead per p648/p650) | none in INDEX as phase23 file; header's v11 crash claim is an author note, not an INDEX capture | DONE beacons on 5 early returns |
| p569_fontface_canvas_combo.js | **SUPERSEDED-BY-p682** (+p691 self-address) | none in INDEX as phase23 file | Phase-4 destructive sweep removed (native-crash bug) |
| 572a_errno_deep.lua | **SUPERSEDED-BY-54i/572a_vm_info_reshape** (sys572 core); errno sub-goal DEAD offline | no INDEX row for `572a_errno_deep.lua`; sys572 answered by 54i + phase17 reshape | 591 silent-negative prints added |
| p832_apng_malformed_decoder.html (new) | **RUN-READY (bench)** | n/a — drafted here, zero console runs | n/a |

"Superseded" probes below were given only minimal, demonstrable-bug fixes;
none was rewritten to imitate its successor. That is intentional: when a
bench operator picks an old TODO line, the file should at least not crash
spuriously or vanish silently — fixing the *method* would duplicate p682/p691.

---

## p565_fontface_self_addr.js — SUPERSEDED-BY-p691

**What it tries:** groom 200×192B buffers, take the FontFace `.then`-getter
free, reclaim with 96×192B buffers, scan at +120ms for the engine writes
(refcount 1 at +0x00, pointers at +0x58/+0x68), report non-zero map.

**Run evidence:** no INDEX/PROBE_INDEX row for this phase23 file. The
question it asks (is the leaked pointer at a predictable distance from our
buffers?) was answered more rigorously by phase13 `p565-bmalloc-delta.html`
(two-stage delta measurement) and `p566-bmalloc-fullmap.html` (full-map,
ng643 corrections), and then closed at a higher level by p691's SELF
oracle: INDEX 2026-11-09 `p691` [M] "Walk chain complete … SELF=0x1000384480"
and 2026-11-14 `p691-run3` [M] SELF/VP/slots. Self-address via forgeRead scan
made the distance-prediction design obsolete.

**Checklist:** syntax OK pre/post. Beacons: `/beacon/P565-<tag>-<extra>?t=`
with `encodeURIComponent` — capture-accepted; unpooled `new Image()` per
beacon (deviation from p682's 300-Image pool; doses of beacons may be lost
if the page dies, but this is era-typical, not a syntax bug — documented,
not fixed). No hardcoded addresses (only struct offsets +0x58/+0x68 and a
loose heap-range check). No BigUint/Wasm/SAB use. 192B is the correct
CSSFontFace size class. Error handling: weak — no try/catch around the
trigger/scan; a throw in the getter kills the scan silently.

**Bugs found:**

1. **No once-guard on the `FontFace.prototype.then` getter (fixed).**
   Every known-good trigger install (`p682` lines 66–67 `firedHere`,
   phase13 p565/p566) guards re-entry. Without it, a second `.then`
   access re-frees, re-sprays, and re-beacons, corrupting the scan counts
   and leaving the hijack armed for unrelated FontFaces.
   Fix: `firedHere` flag at `p565_fontface_self_addr.js:72,75-76`
   (post-edit lines).
2. Documented, **not fixed** (superseded; fixing = rewriting): single scan
   at 120ms vs p682's 80/200/400ms rescans; no p564 survival templating
   (all 192B buffers templated with leaked pointers) before continuing,
   so the engine continuation can kill the process before the scan;
   Phase E never actually computes a distance (dead `p58Lo/p58Hi` reads
   at old lines 229–230, dumps only); the groom-buffer scan is dead logic
   because pre-free allocations cannot take the freed slot.

## p566_canvas2d_layout.js — SUPERSEDED-BY-p647

**What it tries:** Canvas UAF (`desynchronized` getter) → same-type spray
alias → write 13 sentinel float64 fields → precision round-trips through
the stale wrapper → pixel-alias checks through `getImageData`.

**Run evidence:** none for this phase23 file. The 768B layout question was
answered by phase13 `p647-canvas2d-layout-map` (PROBE_INDEX: DONE,
"Same-type sentinel → AB reclaim field-offset map of the 768B
CanvasRenderingContext2D struct", 2026-11-05), with `p629` DONE and the
p647–p650 series closing the forge lane (PROBE_INDEX p650: "Canvas2D forge
path 100% dead across all 13 probes"). Note the INDEX `p566` row is the
phase13 strings-reclaim probe (`NO-RECLAIM … h=21`), a different file.

**Checklist:** syntax OK pre/post. Beacons capture-accepted (same form as
p565). No hardcoded addresses. No BigUint/Wasm/SAB assumptions. The 768B
figure is the correct Canvas2D bmalloc class, but the probe's own comments
(old lines 183–189) admit it cannot dump raw 768B bytes: ArrayBuffers do
not reliably land in that class (strategy doc: cross-type reclaim
"Different bmalloc classes | p554/b/c"), so *as titled* ("768B layout
mapping") its goal is unreachable — the API-level sentinel/precision/pixel
data it does collect was superseded by p629/p647/p553-line work. Error
handling: per-property try/catch exists for the extra-prop scan, but the
main alias/precision/pixel sequences are unguarded, and early returns
emitted no terminal beacon.

**Bugs found:**

1. **Missing DONE on failure exits (fixed).** `UAF-FAIL` (old line 43) and
   `ALIAS-FAIL` (old line 86) returned without `DONE`, leaving a bench
   capture indistinguishable from a hang. Fix: `B('DONE','result=uaf-fail')`
   at `p566_canvas2d_layout.js:43` and `B('DONE','result=alias-fail')` at
   line 87 (post-edit lines).

## p567_feature_detect.js — RUN-READY (no edit)

**What it tries:** pure detection — BigInt/BigUint64Array/
DataView.getBigUint64, SAB/Atomics, Wasm (+ minimal `i64.load` module),
OffscreenCanvas/createImageBitmap, AB transfer/resize, structuredClone,
WeakRef/FinalizationRegistry, inline Worker, timer precision, Path2D,
TextEncoder, crypto — beaconing every row, plus functional BigUint-read
and Wasm-i64 read tests and an inline-Worker liveness test.

**Run evidence / staleness:** not run as a phase23 file (no INDEX row), but
several rows are already answered elsewhere: PROBE_INDEX `p660` (TODO-free
fingerprint, 2026-11-06: WebAssembly absent because `ENABLE_WEBASSEMBLY`
hard-depends on JIT-default, JIT-off ⇒ Wasm-off; SAB global option-gated
default-false), `p672-wasm-sab-feature-detect.html` (Wasm/SAB/transfer/
resize gates), INDEX `p693` [V-D] "OffscreenCanvas-absent", INDEX
`preflight-p721` [D] "OffscreenCanvas=undefined". Rows **not** answered by
those: `BigUint64Array`/`DataView.getBigUint64` functional read,
`Atomics`, `structuredClone`, `FinalizationRegistry`, inline-Worker
round-trip, timer-granularity figure. That residue is the probe's remaining
value; it is CRASH_CLASS-none by construction (detection only), so it is
safe to run first in a bench session.

**Checklist:** syntax OK. Beacons `/beacon.php?tag=P567-…&t=` — the exact
p682/capture-accepted form. No hardcoded addresses. **Detects rather than
assumes** (the audit specifically checked this): `typeof` probes cannot
throw on missing globals; Phase B (`new BigUint64Array`) and Phase C (Wasm)
are wrapped in try/catch beaconing `BIGINT-READ-ERR`/`WASM-ERR`; the Wasm
module bytes were executed in Node during this audit and correctly
returned `0x10DEADBEEF` via `i64.load`, so there is no byte-stream bug to
fix. (Branch history already fixed the Worker-timeout leak, commit
`ace6ddfb`.) Residual risk, documented not fixed: the `performance.now`
spin `while(t1===t0)` has no iteration cap — if a future WebKit froze the
timer the probe would hang after `BOOT` rather than beacon a row; on
WebKit 17 the timer advances, so this is speculative hardening, not a
demonstrable bug. Verdict: **RUN-READY as-is**; a bench operator may skip
the already-answered Wasm/SAB/OffscreenCanvas rows but the file is harmless.

## p568_arraybuffer_768_reclaim.js — SUPERSEDED-BY-p682

**What it tries:** v12 header states the v11 lesson (zeroed AB spray
crashes every C++ method; only `webkitBackingStorePixelRatio` survives),
then: (A–G) live second-context reclaim alias test via `globalAlpha=0.777`
plus method probes, (H–I) second UAF + 128×AB(768) spray looking for a
non-zero overlap buffer, dumped via `BigUint64Array`.

**Run evidence:** no INDEX row for this phase23 file (INDEX `p568` rows are
Lua probes; phase13 `p568-refcount-monitor` is a different FontFace probe).
The v11 crash statement is a probe-header/author claim, *not* an INDEX
capture — graded here as source-only. Its questions were closed by:
p553 same-type alias (already confirmed before this file), PROBE_INDEX
`p682` RUN sweep (this file's live-context/combo successor, 178 boots
across variants), and the p647–p650 series (PROBE_INDEX p648/p650:
AB(768) cross-type forge DONE—DEAD END; "Canvas2D forge path 100% dead").

**Checklist:** syntax OK pre/post. Beacons `/beacon/<encoded msg>` —
capture-accepted, `window._p568log` passthrough harmless. No hardcoded
addresses. `BigUint64Array` use (Phase I) is inside try/catch
(`HEX-ERR`) — detects, does not assume. **768B size correct** (the
Canvas2D class), but the vehicle is the known-dead one: Phase H's own
`NO-OVERLAP` fallback concedes AB(768) cross-type reclaim misses, matching
strategy-doc "Different bmalloc classes". Error handling is the best of
the five JS files (per-phase try/catch) *except* terminal beacons.

**Bugs found:**

1. **Five early returns without DONE (fixed).** Old lines 40, 42, 52, 177,
   179 (`UAF-ERR`, `UAF-FAIL`, `CTX2-FAIL`, `UAF2-ERR`, `UAF2-FAIL`) returned
   silently, same parseability defect as p566. Fix: `B('DONE','result=…')`
   before each return — post-edit lines 40, 42, 52, 177, 179.
2. Documented, not fixed (superseded): Phase H re-trigger on `canvas2`
   (`getContext` on a canvas that already has a context) is unproven in
   any INDEX capture; the whole AB-spray half duplicates the dead
   p648/p650 lane. Do not run this file expecting Phase I overlap.

## p569_fontface_canvas_combo.js — SUPERSEDED-BY-p682 (crash bug fixed)

**What it tries:** FontFace leak (`ff.load()` + 100ms-delayed 192B sentinel
spray after `ff=null`) then Canvas UAF + 512×AB(768) sentinel spray,
near-pointer combo scan, then a Phase-4 bidirectional sweep.

**Run evidence:** none for this phase23 file. The combo was done properly
by `p682_fontface_canvas_arbread.html` in this same directory (PROBE_INDEX
`p682`: RUN 10-variant sweep, v4 stage-B exercised in 30 completes), and
self-address was closed by p691 [M]. Branch history already applied one
fix here (`f881aecf` release FontFace before spray — present at line 61).

**Checklist:** syntax OK pre/post. Beacons capture-accepted. No hardcoded
addresses (heap checks are ranges: `hi < 0x8000`/`0x10000`). AB(768)/192B
sizes both correct as classes; vehicles are the unreliable ones (see
bug 2). DataView getUint32-pair reads correctly avoid float64/DAZ.

**Bugs found:**

1. **Phase 4 destroyed the object it then read — native crash, DONE never
   sent (fixed).** Old lines 282–316 zero-filled the entire reclaimed
   buffer (`u8.fill(0x00)`, destroying the vtable at +0x00), then swept
   Float64 1.0/0.5, *then* read `inner.globalAlpha` inside try/catch. Per
   p568's own v11 header ("ALL C++ methods crash on zeroed ArrayBuffer
   spray") and p682 Phase B (read first, then restore), the first post-fill
   read faults in native code where no catch can intercept it: any bench
   run reaching `hitIdx>=0` dies there with no `BIDI-*`/`DONE` beacon.
   Fix: removed the destructive sweep; Phase 4 now beacons
   `BIDI-SKIP` with the rationale (`p569_fontface_canvas_combo.js:290`
   post-edit; header comment lines 280–289). The read-only CTX-DUMP/
   CTX-PTR evidence above it is unchanged. Bidirectional aliasing needs
   no re-proof (p553/p682 Phase C).
2. Documented, not fixed (superseded — fixing means rewriting to p682):
   the FontFace half uses a GC-timing free (`ff.load()` on an invalid
   truncated-WOFF2 data URI, `ff=null`, spray 100ms later regardless of
   promise settlement) instead of the proven `document.fonts.load()` +
   `.then`-getter free used by p563/p564/p682. INDEX `p692-diag` [M]
   records the neighbouring lesson: `.loaded` hangs, `fonts.delete` does
   not free the backing object, "p692 free mechanism wrong". This file's
   free mechanism is likewise unproven; a bench run of p569 should expect
   `FONT-NO-RECLAIM` and learn little beyond p682.

## 572a_errno_deep.lua — SUPERSEDED-BY-54i (sys572); errno goal DEAD offline

**What it tries:** enumerate modules via sys593, discriminate gate-vs-handle
errors for 656/591/599/660, sweep sys572 shapes/cmds 0–15 with sentinels,
599 arg-shape sweep, 660-vs-593 byte diff per handle.

**Run evidence:** no INDEX row for `572a_errno_deep.lua`. Its sys572 core
was already answered: PROBE_INDEX `54i` (2026-10-18: "sys 572: ret=-1 for
addr layout, ret=0 but empty for cmd layouts 0–5. No useful VM metadata")
and INDEX 2026-10-28 `572a_vm_info_reshape` (phase17, a *different* file
with the same probe number — collision again). Strategy doc syscall table:
572 ret-0-but-empty, 591 resolves userland not kernel, 656 gate-blocked,
660 "already fully tested". TODO's Priority-1 framing ("571a sentinel may
have masked writes") is stale against 54i + reshape.

**Checklist (CONTRIBUTING Lua rules):** `pcall` around risky ops via
`safe_rd/rq/wd/wq` + `call_sc` — compliant. No hardcoded addresses
(alloc-relative) — compliant. `uint64()` for 64-bit values — compliant.
Lua 5.1 constructs only (`unpack`, no `//`, no goto) — compiles (lupa
5.5 compile-only check; see Checks table for the honest limitation).

**Bugs found:**

1. **Errno capture is dead code; the probe's headline goal cannot happen
   as written (documented, not fixed).** `errno_addr` is always `nil`
   (line 59) and `capture_errno()` (lines 60–66) is never called anywhere
   (grep confirms definition only). `call_sc` returns only ret + `"ERR"/"OK"`
   tag. Implementing real `__error` TLS resolution needs loader-specific
   knowledge that cannot be demonstrated offline and must not be invented
   as a hardcoded address. Phase B still yields weaker discrimination
   (same ret across handles ⇒ gate), which is why this is "dead sub-goal"
   rather than "dead probe".
2. **Sys591 sweep passes plain names where NIDs are required, silently
   (partly fixed).** Lines 138–155 pass `"sceKernelGetProcessTime"` etc.
   verbatim; the comment at line 136 correctly states the SHA1/base64url
   NID encoding, but no encoder exists in the file, so every call is
   malformed input — and old lines 174–177 printed *only on hit*, making a
   dead sweep indistinguishable from a hang in the capture.
   Fix: print every negative (`ret=%d (no resolve)`) in both 591 loops —
   `572a_errno_deep.lua:180` and `:202` (post-edit). The NID encoding
   itself is **not** implemented here: whether the Lua loader exposes a
   SHA1 primitive is a bench-side fact; inventing one offline would be
   exactly the unproven-address class of bug this audit exists to catch.
3. Documented, not fixed: 599 shape loops likewise print only on
   non-(-1) (lines 307–343) — same silent-negative class, left as-is
   because Phase E already prints `mod>0` cases and 599's value is low
   (strategy doc: userland loader path). Phase B's `break` after the first
   handle (line 122) is intentional per its comment.

---

## APNG: history, p832 design, and what a bench run proves

### Prior art (why a new probe is still justified — narrowly)

- **V674** (pastawithpesto claim, "1651 heap pointers" / stages 5/8 APNG
  ASLR defeat per `README.md`): our replication
  `details/phase13_webkit/v674_canvas_api_info_leak_20261029.txt` —
  API-level canvas reads all zero; verdict in-file: the original claim
  "must have used a DECODER-level overread (malformed APNG with truncated
  zlib stream), not API-level canvas operations".
- **V674b** (`v674b_apng_decoder_overread_20261029.txt`): conforming
  truncations, `ptrs=0` in every phase.
- **p595 / p595b / p595c / p621 / p657**: progressively wider malformed
  files. PROBE_INDEX `p657`: DONE—DEAD END, "7 malformed APNG variants …
  zero heap residue, decoder robust" (2026-11-05);
  `findings/ATTACK_PRIORITY_REFERENCE.md:129` concurs; `findings/EXTERNAL_AUDIT_2026-11-11.md`
  grades the V674 contradiction CONSISTENT internally.
- **Gap:** every file above terminates correctly — IEND present (verify:
  `mkIEND()` at the end of each p595/p621/p657 variant) with correct
  chunk CRCs, and truncation only ever means "valid zlib stream yielding
  fewer rows" (conforming shortfall). None ships (a) a chunk whose
  declared length overruns the file, (b) a corrupted CRC, or
  (c) EOF-without-IEND mid-row. WebKit's PNG decoder error paths for
  *those* conditions are the untested surface TODO names ("truncated IDAT
  mid-row, missing CRC, missing IEND … beyond conforming truncation") and
  strategy-doc P1/P2 hypothesises (P2: decoder writing into a UAF-aliased
  canvas). That residual surface is what p832 targets — and nothing more.
  A null result closes it; it does not resurrect V674.

### Number choice: p832

`probes/phase13_webkit/` already occupies p570, p571, … continuously
through p817, and `phase23_info_leak/` holds p565–p571, p573, p682.
Checked at integration: `git grep p832` over tracked
`probes/ findings/ details/` is empty, and p832 follows pending PR #337's
probe range (p819–p831, not yet merged). **p832** collides with nothing.
File: `probes/phase23_info_leak/p832_apng_malformed_decoder.html`
(single file, same delivery directory/mechanism as p682).

*Integration correction (2026-12-05, parent session):* this probe was
drafted as `p818`, then renamed before landing. The audit's original
"repo grep for p818 is empty" was scoped to probe directories only —
repo-wide it is false: `details/p818_fw1400_rva_20261118.md` documents
an earlier, distinct p818 boundary-scan measurement on 14.00 (VP −
first-exec `0x7F00000` [M], cited by the VP anchor taxonomy), which the
new probe's number/beacon tag would have shadowed. The offline harness
directory `/tmp/opencode/p818check/` keeps its original name.

### Variants and bench semantics

| Tag | Construction | Bench datum |
|---|---|---|
| A | valid 2-frame APNG (red IDAT, green fdAT), CRCs+IEND correct | control: `A-SCAN` row0 must be red (255,0,0,255); proves harness/decode path |
| B | IDAT zlib cut at 40% **mid-row**, honest length, CRC correct over truncated data, **no IEND** | `B-LOAD` vs `B-LOADERR`; if loads, row-63 `nz`/`ptrLike`/`hexAt` expose any unfilled-region leak |
| C | IDAT length declares full 16459 B, file carries 6583 B then EOF: **no CRC bytes, no IEND** (after 0x41-groom) | decoder EOF-inside-chunk path; same scan; `GROOM` beacon proves pattern was staged |
| D | full valid IDAT, **CRC-32 corrupted**, no IEND | CRC-error path (reject vs ignore-and-decode) |
| E | fcTL 64×64 frame-2, fdAT = 1 row, CRCs correct, IEND present | conforming-short contrast (p657-class) run back-to-back in the same page/boot as B–D |
| F | UAF lane (below) | stale-vs-alias pixel comparison |

**Phase F (canvas-UAF lane), deliberately read-only:** trigger with the
p682 bitmaprenderer/`alpha`-getter pattern, reclaim same-type with 80
4×4 contexts carrying transform sentinels `a=100+i` (p566 method), locate
the alias via `innerCtx.getTransform()`. Then draw the loaded control
image **via the alias** (F2) and, if variant B loaded, the truncated image
**via the stale wrapper** (F3), beaconing *before* each draw, scanning
`alias.canvas` pixels after each. No `m_stateStack` forging, no AB(768)
forge spray, no writes beyond `drawImage` — the arbitrary-read forge
(p682 Phase B) is a different probe with different risk, and p648/p650
already closed cross-type forging. CRASH_CLASS in the file header:
MODERATE (decoder + UAF; reboot/relaunch between runs as usual).

**Beacon/page structure:** copied from the nearest existing probe in the
same directory (`p682_fontface_canvas_arbread.html`): header comment with
class + goal, `no-cache` meta, `<pre id=out>` + `say()`, 300-Image beacon
pool, `bk(tag,data)` → `/beacon.php?tag=P832-…&data=…&t=Date.now()`
(capture-accepted, demonstrated above), `window error` beacon,
`/reload.txt` poller, `ALIVE-10s` watchdog, terminal
`DONE complete|error:…`. Per-variant 4s load timeout guarantees B–E each
produce a terminal beacon even on decoder hang. Image builders reuse the
p595/p657 construction pattern (CRC table, stored-zlib, chunk writers),
with two additions: declared-length override + optional CRC omission
(variant C) and CRC corruption (variant D).

**Offline verification of the file itself** (no console): HTML parses
(`html.parser`); extracted script passes `node --check`; the pure builder
block (between `__P832_BUILDERS_START/END` markers) was executed in Node
with these results — A: 33087 B, IEND present, IDAT CRC valid; B: 6686 B,
no IEND, IDAT len 6583 < full 16459, CRC valid over truncated data;
C: 6682 B, IDAT declared 16459 > available 6583 (overrun true), no IEND;
D: IDAT CRC mismatch (expected false), no IEND; E: fdAT len 272 (1 row),
IEND present. Harness in `/tmp/opencode/p818check/` (`run_builders.js`).

**What a bench run proves:** (1) whether WebKit 17.0's PNG decoder
rejects, truncates, or overreads on length-overrun / bad-CRC / missing-IEND
inputs *in the same boot* as a valid control — a clean B/C/D `LOADERR`
set with A/E decoding normally closes the malformed-APNG residual surface
for this firmware; (2) whether any accepted truncated frame leaves
non-zero, pointer-shaped bytes in rows 63 (never encoded) — `ptrLike>0`
with heap-range hi-words and non-zero `hexAt` would be the first
decoder-level leak signal, to be graded [M] only from the capture;
(3) whether drawing through a UAF-aliased canvas alters readback vs the
alias alone (F2/F3 scan diff). It does **not** prove pastawithpesto's
stages 5/8 claim either way beyond these variants, and a process crash
mid-sequence is itself a datum (last `*-BEFORE`/variant beacon bounds it).

## TODO disposition (for the maintainer — TODO.md not edited here)

Against the TODO wording as read at audit start:

| TODO item (old Priority 0/1) | Disposition from this audit |
|---|---|
| P567 feature detection | **Leave open** as a bench task; probe is RUN-READY unchanged. Wasm/SAB/OffscreenCanvas sub-rows already answered (p660/p672/p693) — retitle to the BigInt/Worker residue when scheduling. Not closed by an offline audit |
| P568 768B AB reclaim | **Close as superseded** — answered dead by p648/p650 + p682; file kept with DONE fixes for archaeology |
| P569 FontFace+Canvas combo | **Close as superseded-by-p682**; crash bug fixed so the file is safe to touch |
| P565 FontFace self-address | **Close as superseded-by-p691** [M] SELF oracle + phase13 delta/fullmap |
| P566 Canvas2D 768B layout | **Close as superseded-by-p647** (DONE 2026-11-05) |
| Investigate pastawithpesto APNG ASLR defeat (stages 5/8) | **Leave open** — p832 narrows the untested decoder surface; only a bench run (or upstream disclosure) resolves the claim |
| APNG malformed decoder probe (truncated IDAT / CRC / IEND) | **Close the "draft the probe" half** (p832 written + offline-checked); bench run remains open |
| OffscreenCanvas readback (Priority 0) | **Stale — close**: INDEX p693 [V] "OffscreenCanvas-absent" + preflight-p721 [D] `undefined` already answer availability; readback is moot |
| 572a errno capture (Priority 1) | **Close sys572 core as superseded** (54i + phase17 reshape); errno sub-goal DEAD as written (dead `capture_errno`, no NID encoder) — reopen only with loader-side `__error`/SHA1 facts |

The concurrent parent-session rewrite of TODO.md (new Priority 0:
module-write aiming / image-base A-vs-B / kernel read) already retires
the "info leak sole blocker" framing; the table above maps the *old*
items onto it. No TODO lines were changed by this audit.

## Files changed by this audit (working tree, uncommitted)

- Edited (minimal bug fixes only): `p565_fontface_self_addr.js` (+3),
  `p566_canvas2d_layout.js` (+2), `p568_arraybuffer_768_reclaim.js`
  (5 DONE beacons), `p569_fontface_canvas_combo.js` (Phase-4 removal),
  `572a_errno_deep.lua` (+6 print lines). `p567_feature_detect.js`:
  **unchanged**.
- Created: `probes/phase23_info_leak/p832_apng_malformed_decoder.html`,
  `findings/PROBE_AUDIT_P565_P569_APNG_2026-12-05.md` (this file).
- Explicitly not touched: `details/INDEX.md`, `details/STATE.md`,
  `TODO.md`, `findings/STRATEGY.md`, `findings/progress.json`,
  `tools/verify_offline.py` (the first four show parent-session changes
  in the same tree — not mine; see Scope note).
