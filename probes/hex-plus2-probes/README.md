# hex +2-scan replication bundle — Issue #305 (ZigZagBoi1/PS5-14.10-Research)

Prepared 2026-12-01 by cobrajet302gt for hex's bench. Goal: replicate Jason's
+2 text-pointer scan on a third console (hex's bench, sliding ASLR) and answer
whether the PATH-B derivation works there.

## What the +2 scan is

Jason's bench found a TEXT/code pointer via an oracle +2 scan at P3+0x18
(T14R–T14V, boots 349–363; ZigZagBoi1 called it significant). The scan does
not read `.text` bytes — `.text` is execute-only and unreadable. Instead it
sweeps candidate addresses with the `rr()` oracle and applies the `s6p` rule
to reconstruct 48-bit pointer values stored in data, looking for values that
land in the `.text` range. A hit is a pointer *to* text, not text itself.
The next step after a hit is confirming it is a vtable with a boot-stable
offset to the module base, then walking back to the ELF base (see v701.html).

## Files

- `oracle_walki.js` — THE oracle. `rr(addr)`, `s6p(rv)`, `rf(rv)`,
  `setR(addr)`, `chk(c)`, `put32`, `wr48`, `initOracle`, `cleanup`.
  Drop-in for the walk pages. The +2 parse-offset rule lives in its header.
- `p691_walk.html` — walk-forge-fixed. The base walk probe: UAF + reclaim,
  forgeRead crash fix, PR #237 walk corrections. Creates the oracle face.
- `p692_addrof.html` — p691 + P692 ADDROF stage. Maps engine-visible spray
  cells to absolute addresses (pool anchor + addrof) with a closed loop:
  bytes written -> found at computed addr -> engine reads them back.
- `p694_w.html` — p692 + p694 CAL-W stage. Gated engine-append into a
  JS-owned ArrayBuffer (calibration write). Only if you need CAL-W.
- `p695_w.html` — p692 + p695 phase-0 deterministic FontFace-UAF leak
  (ZigZagBoi1 p563 shape, once per session; walk suppressed on leak load).
  Use it if you need your own code-pointer anchor to scan from.
- `p597_joint.html` — the scan driver. Loads `oracle_walki.js` +
  `lib44308.js`, runs SELFTEST, then batch sweeps with per-1023 heartbeat.
  This is where the +2 scan actually runs (`sweep()`, `s6p2()`).
- `lib44308.js` — CVE-2024-44308 confusion trigger (verbatim from
  p593_44308.html). Required by p597_joint.html.
- `p697_oracle.html` — deterministic read oracle (venue-fused). Phase A
  (p563 reclaim, engine writes two pool pointers into a 192B buffer) then
  Phase B (rebuild CSSFontFace layout, forge m_ranges {data=TARGET, size=1},
  status byte +0x82 = 0). Alternative/verification oracle path.
- `v701.html` — ELF backward-walk (spec-ready, base pointer required).
  Paste a leaked code pointer as `#0x...` in the URL hash; walks back by
  16KB pages looking for the ELF header. Uses `readQWORD` (defined inline).
- `walk0_ref.html` — reference walk bootstrap (T9F). Spray + leak + walk
  reference implementation. Start here to verify the bootstrap on your bench.
- `findings/c305-t14s.md` — the `rr()` decode rule and getter-write physics
  (T14S outbox post).
- `findings/c305-t14t.md` — paste-ready `rr()` algorithm (verbatim
  `oracle_walki.js` source) plus corrected cost accounting (T14T outbox post).

## Run order

1. Serve this directory as a web root. `p597_joint.html` loads
   `/lib44308.js` and `/oracle_walki.js` by absolute path, so the bundle
   dir must be the server root (or remap those two `<script src>` paths).
   Probes beacon to `/beacon/<TAG>-...` (fire-and-forget XHR/Image); run
   the kit's `serve.py` or any server with a `/beacon/` endpoint. The
   on-page `<pre>` also shows output.
2. `walk0_ref.html` — verify the UAF + spray + leak bootstrap on your bench.
3. `p691_walk.html` — the base walk. Confirm the oracle face forms.
4. `p692_addrof.html` — get absolute addresses for your spray cells.
5. `p695_w.html` — only if you need a code-pointer anchor (phase-0 leak).
6. `p597_joint.html` — watch the beacon ladder:
   `P597-BOOT -> P597-L1-<hex> -> P597-ORACLE-OK -> P597-SELFTEST-{PASS|FAIL}`.
   **Do not trust any sweep unless SELFTEST passes (see below).**
   The sweep + `s6p2()` calls are the +2 scan.
7. `p697_oracle.html` — cross-check any hit with the deterministic oracle.
8. `v701.html` — after a TEXT pointer lands, walk back to the ELF base.

## Oracle lane (u32-pair fonts.check() reader)

`chk(c)` returns whether `document.fonts.check('1em zz' + zi, codepoint(c))`
is false. `setR(addr)` points the oracle face's unicodeRange at `addr`.
`rr(addr)` bisects the codepoint space to recover the two bound values
`[lo, hi]` the engine parses from the target bytes (capped at `0x10FFFF`;
target dwords above that read as `E`, the kit sentinel). The finder uses a
x2/x3 interleaved seed scan (seeds any band wider than a few codepoints in
<=22 probes), then two edge bisections. Same lane on both benches, so the
port is mostly plumbing.

## The +2 parse-offset rule

`s6p(rr(A)) = le48 @ A+2` — the returned pair reconstructs a 48-bit
little-endian value located at `A+2`, valid iff `byte[0] == byte[1] == 0`
at the target (else the parse short-circuits). Two `rr()` calls recover six
bytes at +2 offset from the written VA. The +2 is the backer layout's parse
offset on Jason's bench; if your struct's field layout differs, one
probe-pair against your own spray block (you know its VA *and* its contents
— a perfect self-calibration anchor, no external memory needed) fixes your
offset in place. Cost: one 6-byte read = 2 `rr()` = <=132 checks worst case
(per `rr()` ≈ 66: 2 endpoints + ~22 finder + 2x21 edge bisections; the
mapped-zero fast path is 2 checks). `setR` is O(n_bufs): it writes +0x20
across all ~1000 spray bufs per `rr()` call, so a 1000-probe sweep is ~1M
DataView stores plus the checks. If you can pin *which* buf answers for your
target face (identity tell), one store per read — a 1000x sweep speedup.

## PATH-B derivation (open question)

PATH-B: derive a text-family pointer as `VT - 0x10000`, where VT is a
neighbor vtable pointer (e.g. the FontFace secondary CSSFontFace::Client
vtable). On Jason's bench the VP vtable sits at a fixed offset from the
module base (VP = WebProcess base + 0x724DB28; cross-boot VT DELTA invariant
0x1710B78, n=10). The question hex was asked: **does PATH-B work on a
sliding-ASLR unit?** If it does, the +2 scan gives your bench its first
text-family pointer without the VP-RVA dependency. The replication run
answers this: if the +2 scan lands a TEXT pointer on your bench and
`VT - 0x10000` agrees with it, PATH-B holds under sliding ASLR.

## ASLR — do not hardcode the base

Jason's `text_base` is FIXED at `0x800000000` on his unit. Hex's bench
slides: 46 unique WebProcess BASE values, none at `0x800000000`, range
`0x7f6f24000`–`0x83647c000`, all page-aligned. Combined with Jason's 21/21
sliding and the fixed-base console, that is three consoles in three ASLR
states. **Nobody should hardcode `text_base = 0x800000000` without a
one-boot classification on their own unit.** Classify your base first (one
boot), or derive it from a leaked pointer via the ELF base hunt (v701.html)
or PATH-B.

## Construction gating (seed + query must agree)

forgeRead is construction-gated: the FontFace needs `style: 'italic'` AND
`unicodeRange: 'U+0041'` seeded at construction. Seed + query agreement is
a venue law: seeding `font-style: italic` makes faces match *only* italic
requests, so the loader and the seed must agree on style or the bootstrap
resolves zero faces (`NO_FACE`). Re-target the spray to the italic face
specifically, or seed ALL faces italic so the query cannot miss.

## SELFTEST gate — the T14U dead-air lesson

Jason's own T14U post self-reported that the `rr()` channel had never been
live on his unit #3 at that time: across 521 ORACLE-OK boots SELFTEST never
passed and the pair/scan fixtures never matched (379 consecutive scan-nil
boots). The sweeps were fast for the wrong reason — reading dead air, with
the no-seed early-out firing on a face whose unicodeRange never re-parsed.
Root cause was a generation mismatch: the p597 backer layout differs from
the p692-era slot map (strings inlined where pointers used to be, 32-bit
heap pointers where 64-bit anchors used to be). **Every struct offset
carries its exploit-generation stamp** (page, build, kit era); cross-generation
offset transfer is how both benches accumulated calibration bugs. The channel
was later revived and the +2 scan landed the TEXT pointer — but the lesson
stands: **run SELFTEST first (`P597-SELFTEST-PASS`), and only trust scan
results on a passing fixture. A rate table that survives page death is the
only scan budget anyone can trust.**

## Hard constraints

- ONE UAF per browser session (a second trigger OOMs).
- Number-only arithmetic (BigInt hangs the PS5 browser).
- Oracle cap `0x10FFFF` — values above read as `E`.
- XO guard: never `rr()` into `text_base..text_base+256MB` (on Jason's unit
  `0x800000000..0x810000000`). The +2 scan reads pointer *values* in data,
  never `.text` bytes.
- Property-gating law: only CSS descriptor getters and
  `document.fonts.check()` survive after the trigger; `document.fonts.load()`
  and relayout are lethal. Descriptor-getter-only hygiene after the trigger.

## Not in this bundle (and why)

- `p690_oracle.html` — SUPERSEDED by `p691_walk.html` (p691 = p690 +
  forgeRead crash fix + PR #237 walk corrections). The staged copies in
  `serve_kit/staged-20261110/` are byte-identical to the `exploit/` versions
  (verified by md5); no separate copy needed.
- `v42.html`–`v53.html` — a different probe series (WebGL / ImageBitmap /
  capability-map lenses, V705 beacons), not the oracle. The "v42/v43/v44"
  version numbers in the T14 outbox posts refer to revisions of the oracle /
  hunt probes, not these files.
- PR #327 offline grader — lives in the GitHub repo (jsrkamal2002's PR,
  merged 2026-11-28, includes the full-width byte-echo tier). Not on this
  box. Use it to validate scan output offline.
- `v674b.html` — APNG-shape probe; calls `rr()` incidentally, not a scan
  driver. Not included.
