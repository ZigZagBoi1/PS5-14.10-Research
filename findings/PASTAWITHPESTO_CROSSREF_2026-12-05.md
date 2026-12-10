# Cross-reference: pastawithpesto/PS5-14.10-Jailbreak-Research vs local evidence — 2026-12-05

**Type:** offline cross-reference (TODO.md item: *"Cross-reference
pastawithpesto's PS5-14.10-Jailbreak-Research for CVE-2026-43720 chain progress
and vtable offset issue (#47)"*). No console run, no commit, no GitHub posting;
read-only `gh`/`webfetch` access only.

**Evidence grades** per `CONTRIBUTING.md`: **[M]** measured on device,
**[I]** inferred, **[S]** source-derived, **[R]** referenced from an external
source, not measured in this run. Every pastawithpesto claim below is **[R]**
in this repo unless a local capture is cited beside it. External attestations
are never upgraded to local [M] by repetition here.

## Sources actually read

### External — pastawithpesto/PS5-14.10-Jailbreak-Research

Pinned tree: `master` @ **`92780e1fe6740384219276de7830e3045fdbbae4`**
(committer date 2026-10-25T11:49:40Z; `gh repo view` shows pushedAt
2026-11-05T23:23:10Z, default branch `master`). Issue threads below postdate
that tree, which matters — the tree and the threads disagree in places.

| Source | What was taken from it |
|---|---|
| `README.md` @ master | Chain table: UAF Trigger / Same-Type Reclaim / Alias R/W / Crash Oracle / ASLR Defeat all "CONFIRMED"; Arbitrary R/W "DESIGNED"; Code Exec "NEXT"; Kernel "BLOCKED". Bug snippet (bitmaprenderer outer + `alpha` getter), planned 8-step path, IsoHeap-OFF / Gigacage-OFF / config-unfrozen / DAZ claims |
| `findings/bugs/canvas-getcontext-uaf.md` | Trigger rules (outer MUST be `bitmaprenderer`, defineProperty not Proxy, never trigger twice per page), V573/V630 device-evidence table, primitive table (lineWidth @ State+48, miterLimit @+64, globalAlpha @+0, lineDash @ State+168 …), crash-oracle recipe, "ASLR Defeat (V674): APNG overread leaks 1651 heap pointers … via canvas getImageData" (one sentence, no probe details), key offsets (+112 m_stateStack, +128 inline State[0], +592 m_unrealizedSaveCount) |
| `findings/bugs/metadatatable-overflow.md` | CVE-2026-64784 / bug 317632 arithmetic (38,348,816 × 112 wraps to 100,096), entry layout, "BLOCKED — sweep crashes" verdict, device-test table incl. p146/p147 rows |
| `findings/VP_DEAD_END_INVESTIGATION.md` | Claims ValueProfile is inline in `op_call::Metadata` and "p146 already proved it on device" (see Contradiction C1 — its VP is *ValueProfile*, not the local vtable-pointer VP; do not conflate) |
| `findings/CONFIRMED_VULNS.md` | §1 Canvas: "Current blocker: INFO LEAK … 10 dedicated info leak paths exhausted"; §2 CSSFontFace "DoS-only, sole 192B occupant", Timer RELEASE_ASSERT blocker |
| `findings/DEAD_ENDS.md` | "Info Leak Paths (Canvas UAF Context) — None produce a raw heap pointer"; 10/10 info-leak paths dead; canvas backing store `tryFastCalloc` zero-init |
| `findings/RESEARCH_MAP.md`, `findings/STRATEGY.md`, `findings/PROGRESS_AUDIT.md`, `CHANGELOG.md`, `details/progress.json` | All repeat "APNG overread leaks 1651 heap pointers (V674)" while simultaneously listing info-leak as the current blocker / `in_progress` / `current_blocker: info_leak_aslr_defeat` |
| `findings/analysis/struct-layouts.md` | Only JSString / StringImpl / ArrayBuffer / MarkedBlock layouts — **no CSSFontFaceClient vtable-slot discussion at any offset** |
| `probes/canvas-uaf/v573.html`, `v630.html`, `v650.html` | The actual trigger/spray/oracle code (see agreement table) |
| Issue #61 (2026-10-31) | Independent 14.00 A/B/C/D re-entry matrix + negative controls |
| Issue #64 (2026-11-04, closed) | 14.00 replication of V573/V630/V650; "the probe isn't in the repo" (V674); AB-reclaim-as-infoleak dead end; cobrajet302gt correction comment 2026-11-06 |
| Issue #67 (2026-11-06) | Crash-oracle attribution audit: cobrajet302gt geometry laws + MotoSquid V652/V655 bookkeeping review (33 offline tests) |
| Issue #70 (2026-11-15, open) | "Reconcile V674 ASLR-leak claims with remaining arbitrary R/W blocker" — asks repeatability, Pro vs standard, pointer class, dated evidence link. Only reply: project unmaintained, check ZigZagBoi1 repo |
| Issue #72 (2026-11-19) | Second-console report contradicting external "CSSFontFace DoS-only": p563/p564 replay + self-address scan |
| Issue #75 | 14.00 bench: V573 reclaim idx=8; v599 state-buffer path dies at first read; p657/p621 APNG probes `SPRAY-NO-PTRS`; asks V674 essentials (canvas vs frame size, chunks, getImageData dims) |

### External — issue #47: **unreachable, deleted**

This is the one access blocker in an otherwise reachable repo, recorded
precisely because the local README links it for the vtable-offset claim:

```
$ gh issue view 47 -R pastawithpesto/PS5-14.10-Jailbreak-Research --comments
GraphQL: Could not resolve to an issue or pull request with the number of 47.

$ gh api repos/pastawithpesto/PS5-14.10-Jailbreak-Research/issues/47
{"message":"This issue was deleted", … "status":"410"}
gh: This issue was deleted (HTTP 410)

$ webfetch https://github.com/pastawithpesto/PS5-14.10-Jailbreak-Research/issues/47
→ page body: "This issue has been deleted."
```

Nothing about #47's contents (author, date, claimed offset, evidence) can be
recovered from GitHub in this environment, and no copy exists in the pinned
tree (`gh search code "vtable offset"` → 0 hits). Anything below about #47 is
therefore *blocked-on-deleted-source*, not verified either way.

### Local counterparts read

`findings/WEBKIT_FINDINGS.md` (Findings 1–14 + §13*), `findings/WEBKIT_CANVAS_UAF_STATUS.md`,
`findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md`, `findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md`,
`findings/WEBKIT_INFO_LEAK_STRATEGY.md` (P1/P2), `findings/EXTERNAL_AUDIT_2026-11-11.md` §1,
`findings/ATTACK_PRIORITY_REFERENCE.md:115-130`, `TODO.md:22-23,27`, `README.md:106,278,533-535`,
`details/INDEX.md:3231,3416-3417` (p595 / v674 / v674b rows, grade `?`),
`details/phase13_webkit/v674_canvas_api_info_leak_20261029.txt`,
`details/phase13_webkit/v674b_apng_decoder_overread_20261029.txt`,
`details/phase13_webkit/p595-apng-overread_20261104_220908.txt`,
`probes/phase13_webkit/p553-canvas-uaf-write-confirm.js`,
`probes/phase13_webkit/p657-apng-overread-leak.html`,
`probes/phase13_webkit/p595c-truncated-idat.html`, `CONTRIBUTING.md` (grades).

Caveat on local v674: the v674 capture file states it was *reconstructed from
session memory* (original beacons not persisted), so its "all zero" verdict
rests on v674b's persisted beacon log + p595/p657 captures, not on v674 alone.

## Agreement table (claim-by-claim)

| # | Claim | External [R] | Local | Verdict |
|---|---|---|---|---|
| 1 | CVE-2026-43720 re-entrancy: getter runs during dictionary conversion, before the new context is installed; no post-conversion `m_context` recheck in WK-1400 | `canvas-getcontext-uaf.md`; fix commit 2693828e8d73 not in tree | [M] p553/p635; upstream fix 040ef6e21ffa analysed in `WEBKIT_FINDINGS.md:25` | **Agree.** Same bug, same fix absence |
| 2 | Trigger form | Outer `bitmaprenderer` + `alpha` getter creating inner `2d`; MUST use defineProperty, not Proxy; never trigger twice per load | [M] p553 used **`desynchronized` getter, outer `2d`** (80-canvas spray, alias idx 9). External issue #61 (14.00) A/B/C/D matrix shows *both* forms DIFF: B = 2d-outer/desynchronized, C = bitmap-outer/alpha | **Agree, broader than either single probe.** Both spellings reach the conversion window; neither repo's "MUST" is exclusive |
| 3 | Freed slot is 768B; same-type Canvas2D spray reclaims it; stale wrapper aliases the spray context | V573: 500-spray, alias idx 9/11 | [M] p553: 80-spray, `spray[9]`; external issue #75 (14.00): idx 8 | **Agree.** Index ~8–11 is heap-history, not an offset |
| 4 | Alias R/W scope | V562/V630: all 12 Canvas2D APIs, 500-elem `setLineDash`, save/restore cycles [R] | [M] p553: bidirectional 6×float64 transform + 7 numeric props, save/restore functional; p629/p635 extend | **Agree** on typed-field R/W; both agree it is *not* arbitrary-address R/W |
| 5 | DAZ on; float64 pointer reads flush to 0; BigUint64Array bypasses for integer reads | README + canvas doc [R] | [M] p567 (BigUint64Array available), Finding 14 DAZ caveat | **Agree** |
| 6 | IsoHeap OFF, Gigacage DISABLED, JSC config unfrozen → ABs share the FastMalloc heap | Asserted from WK-1400 source [S-in-external] | Mixed: p563 AB(192) demonstrably lands in the CSSFontFace chunk and receives engine pointer write-back [M]; but `ATTACK_PRIORITY_REFERENCE.md:130` (p658) infers IsoHeap isolation from zero AB matches in the state-buffer arm [measurement M, allocator inference I] | **Open locally.** External source reading is one side; local allocator conclusion is unsettled — do not cite either as closed |
| 7 | Crash oracle: forge `m_stateStack` (m_buffer @ ctx+112 ← target), read `lineWidth` → 8 bytes at target+48 | V650–V655 [R]; canvas doc says m_size u32 @ AB+120, V650 code comment says m_size @ +124 — internally inconsistent | Issue #67 thread (external repo): canonical cells m_buffer+112 / m_capacity+120 / m_size+124, all-words fill dead by construction (destroys the header it relies on); local issue-#75 bench: v650 dies on first target even with a FontFace-leaked heap pointer | **Mechanism plausible [R]; mapped/unmapped attribution not established** — see C4 |
| 8 | APNG overread leaks 1651 heap pointers (V674) = ASLR defeat | README/STRATEGY/PROGRESS_AUDIT/CHANGELOG: CONFIRMED. Same-commit `CONFIRMED_VULNS.md`/`DEAD_ENDS.md`/`progress.json`: blocker is still INFO LEAK, 10/10 paths dead | [M] negatives: v674b `ptrs=0` in every phase (29 beacons); p595 variants VA–VF return only their own planted pixels; p657 7 variants → zeros/red pixels; external issue #75: p657/p621 `SPRAY-NO-PTRS` on 14.00 | **Contradiction — see C2.** External claim is internally unreconciled and locally unreplicated |
| 9 | Arbitrary R/W via forged lineDash Vector + vtable hijack / `startOfStructureHeap` overwrite | README: DESIGNED / NEXT (correctly not claimed done) | [I] design only; p658/p649 arms negative locally | **Agree it is undesigned-to-undemonstrated.** README's own grading here is honest |
| 10 | MetadataTable overflow CVE-2026-64784: 32-bit accumulator wraps, ~100KB alloc, 4.29GB forward sweep | `metadatatable-overflow.md`: BLOCKED, sweep unsurvivable, max spray ~240MB < 6% of sweep | [M] Finding 1: arithmetic/compilation reached on device; controlled corruption **not demonstrated**; p146 81400 result retracted (814-char literal ×100), V480 0/14 with verified strings | **Agree on BLOCKED/no-corruption.** External p146/p147 rows are stale — C1 |
| 11 | CSSFontFace UAF is DoS-only (Timer RELEASE_ASSERT, sole 192B occupant) | `CONFIRMED_VULNS.md` §2 + `progress.json` "dead" [R] | [M] p563/p564: AB(192) reclaim reads two live engine heap pointers (+0x58/+0x68); V65/V88 forge+RIP. External issue #72 reports same on a second retail console | **External tree superseded** — by local [M] and by its own issue #72 |
| 12 | "Stages 5/8 confirmed" (local README.md:278,533) | External README table has 5 CONFIRMED rows of 8; external `RESEARCH_MAP.md` uses a different 1–5 stage numbering (Stage 2 = ARW primitive "IN PROGRESS (info leak needed)") | — | **Numbering is ours, not theirs.** "5/8" overstates if read against RESEARCH_MAP; cite the README table rows, not the fraction |

## Vtable-offset resolution status

Three different "vtable offsets" are conflated in the TODO/README discussion.
Only the first is settled, and it is settled locally, not by #47:

**(a) `CSSFontFaceClient::fontStateChanged` slot — era-dual, locally resolved.**
Upstream post-2024 headers (virtual `ref()`/`deref()` from
`AbstractRefCountedAndCanMakeWeakPtr`) put it at **vtable+0x28** (slot 5);
the PS5 Safari-17.0 fork (pre-2024 CRTP, non-virtual ref/deref) puts it at
**vtable+0x18** (slot 3). Local evidence: V65 single-slot poison at +0x18
produced the controlled 0x41414141 crash [M, quoted in
`WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md` §4]; that doc marks Layout A
"confirmed", Layout B ruled out. The surviving caveat in `README.md` law 10
("neither stamp alone is a measurement") is about *transplanting* the number
to upstream-header readers, not about the PS5 fork. **External #47 resolves
none of this:** the pinned external tree contains no +0x18/+0x28 discussion
at all (`struct-layouts.md` has no CSSFontFaceClient layout; code search for
"vtable offset" = 0 hits), and #47 itself is deleted (410 above).

**(b) Live `CanvasRenderingContext2D` vtable / WebProcess vtable RVA on
14.10 — open.** Local README.md:278 states the live offset is unknown and
the 13.00 offset is ruled out, citing external #47. The external canvas doc
only records "+0 vtable; NO vtable dispatch in lineWidth path" and lists
hijack as a future step. With #47 deleted, **the "13.00 ruled out" claim and
any candidate 14.10 value are currently unverifiable from the cited source**
— status: blocked-on-deleted-source, maintainer question Q1 below.

**(c) VP anchor arithmetic — local, no external counterpart.**
`VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md`: VP − text_base = `0x724DB28` [M],
VP − text_top = `0x324DB28` [M capture], rig hardcode `0xC6A1B28` [I]
never beaconed. The external `VP_DEAD_END_INVESTIGATION.md` "VP" is
ValueProfile — a different subject sharing an acronym. Nothing external
confirms or contradicts the anchor taxonomy.

## APNG (V674) replication hypothesis and exact probe requirements

### What the external claim actually specifies: almost nothing

At the pinned commit the *entire* technical content of V674 is: "APNG
animated PNG overread leaks 1651 heap pointers from adjacent allocations via
canvas getImageData" (canvas doc) / "1651 heap pointers leaked via animated
PNG processing overread on device" (RESEARCH_MAP). `gh search code` for
`1651` and `APNG` hits only those docs + `details/progress.json` — **no V674
probe file, no chunk list, no frame/IHDR dimensions, no heap groom, no beacon
log exists in the tree.** This is not an inference: external issues #64
("the probe isn't in the repo … Would you consider publishing the V674 probe
… and/or confirming whether anything in the 14.00→14.10 diff touches the
APNG/PNG decoder?") and #75 Q(a) ("canvas size vs frame size, required PNG
chunks, getImageData dimensions?") asked for exactly these essentials, and
issue #70 asked for repeatability/pointer-class/dated-evidence. No maintainer
answer appears in any of the three threads.

### What local probes already excluded [M]

- **API-level** (v674): oversized `getImageData`, `createImageData`, canvas
  resize residue — all zero-filled/clamped.
- **Decoder-level conforming-short data** (v674b phases A–G: `ptrs=0`
  throughout; p657 variants A–F: fcTL larger than fdAT 200×1/48×1, IHDR
  larger than IDAT, frame-2 without fdAT, fcTL offset OOB, tEXt padding —
  decoder shows frame 1 on frame-2 failure or transparent padding, zero
  residue; p595 VA–VE: only planted pixel colours returned).
- p595c (written, truncated-IDAT/interlace/palette arms T1–T8) has **no
  result row in `details/INDEX.md`** — treat as probe-written, outcome
  unlocated, not as a negative.

### The concrete hypothesis (split into two testable arms)

The TODO/WEBKIT_INFO_LEAK_STRATEGY P2 hypothesis — *APNG + Canvas-UAF combo:
decoder writes into the UAFed/aliased context, displaced bytes read back
through the alias* — is a **local [I] hypothesis, not an external claim**
(external docs list APNG as an independent chain step). A deciding probe
must test it as a separate arm from the standalone-decoder arm:

**Arm 1 — standalone decoder overread, done properly.** p657/v674b tested
short-but-conforming streams loaded via `<img>` Blob URL → `drawImage` →
`getImageData`, with correct CRCs and IEND present, and no pointer-bearing
heap groom. A replication must differ in at least these recorded dimensions:

1. **Malformation class:** nonconforming truncation — DEFLATE stream cut
   mid-row (no final block), bad/missing Adler-32, wrong/missing CRC on
   fdAT/IDAT, missing IEND — each as an isolated arm (current negatives all
   used `chunk()` helpers emitting correct CRCs). TODO.md:23 already flags
   this gap; p595c T1/T3/T5 are the nearest written arms.
2. **Heap groom with a detector:** before decode, allocate and free
   pointer-bearing objects so the decoder's frame buffer reuses a chunk
   whose previous contents are *known qwords*; scan readback for those
   qwords (or heap-band values `0x1000…`), not merely "non-zero bytes"
   (p595's own red/green fills make non-zero meaningless). Include a
   no-groom negative control and a valid-APNG baseline, both required
   `ptrs=0`.
3. **Frame-advance path:** APNG frames >0 may never decode in an off-DOM
   `Image` drawn once. Arms: img attached/visible in DOM, draw at t=0 and
   after rAF/timeout ticks, `createImageBitmap(blob)` path separately
   (external `progress.json` lists `create_image_bitmap: true`), and
   canvas larger than the fcTL rect with `getImageData` taken at both
   frame dims and canvas dims (issue #75's unanswered question).
4. **Type/interlace matrix:** interlace=1 (p595c T5), 16-bit and
   palette/tRNS mismatches (p595c T6–T8, p595b) as separate one-crash-per-page
   arms, beaconing LOADED/ERR + pointer-count per arm.

**Arm 2 — APNG × Canvas-UAF combo (local hypothesis).** Trigger
CVE-2026-43720 (either spelling, row 2 above), confirm same-type alias,
then decode the malformed APNG *onto the aliased canvas* (and, in a second
arm, draw the decoded frame into it), reading back both `getImageData` and
the stale wrapper's numeric fields. Controls: UAF+valid APNG, no-UAF+
malformed APNG. Leak-only-in-combo ⇒ decoder-write-into-alias mechanism;
leak-in-both ⇒ standalone decoder bug; leak-in-neither ⇒ V674 claim joins
the dead list at the tested malformation classes.

**Pre-registered success criterion:** ≥2 fresh-boot beacons containing
absolute qword values in a heap/code band that (i) match the groom pattern
or repeat across boots modulo slide, and (ii) are absent in both controls.
Anything less stays [R]-unreplicated, however suggestive the pixels.

## Contradictions with committed [M] evidence

**C1 — MetadataTable p146 "proof" (external docs vs corrected false positive).**
`metadatatable-overflow.md` (device table: "All 14 strings corrupted,
.length=81400") and `VP_DEAD_END_INVESTIGATION.md` ("p146 already proved it
on device … conclusive") both rest on the 81400 readings. Local Finding 1/2
[M]: the worker chunk literal was 814 chars ×100 = the strings' real
length; V480 with verified 100,000-char strings observed 0/14 changed
lengths. The correction exists in the external repo itself
(`findings/analysis/false-positive-81400.md`, pinned at ea1beed per
`WEBKIT_FINDINGS.md:94`) — so the pinned external bug docs are stale against
their own repo's analysis. Local README.md:535 ("confirmed on two 14.10
consoles") should be read through Finding 1, not vice versa.

**C2 — V674 "1651 heap pointers / ASLR Defeat CONFIRMED" vs everything else.**
Same external commit: README/STRATEGY/CHANGELOG say CONFIRMED;
`CONFIRMED_VULNS.md` §1 says blocker INFO LEAK with 10 paths exhausted;
`DEAD_ENDS.md` says no path produces a raw heap pointer; `progress.json`
says `info_leak: in_progress`, `current_blocker: info_leak_aslr_defeat`.
Local [M] negatives (v674b/p595/p657, §APNG above) and external issue #75's
14.00 `SPRAY-NO-PTRS` align with the blocker side. Issue #70 (open) asks the
maintainers to reconcile — unanswered. **Grade: V674 = [R] contested;
local working position = not replicated.**

**C3 — CSSFontFace "DoS-only" (external tree) vs local + external issue #72.**
External tree (Oct 25) freezes the Timer-RELEASE_ASSERT verdict; local
p563/p564 [M] show the read side leaking heap pointers, and external issue
#72 (Nov 19) reports free→reclaim→leak→forge→survive plus self-address on a
second retail console. The external tree is simply older than its issue
thread here — cite #72/[R] + local [M], not `CONFIRMED_VULNS.md` §2.

**C4 — Crash-oracle attribution.** README grades Crash Oracle CONFIRMED;
issue #67's audits (cobrajet302gt + MotoSquid, external repo) show V652 can
label a caught JS exception (−888) as `HIT ***MAPPED***`, V655 persists `M`
*before* the critical read, and no V65x beacon log is public — so no
first-HIT region is attributable from public artifacts. The beacon channel
(`V652-READ lw=…`, V655 TGT/HIT/DATA sequence) may still be regradable
offline if raw logs surface. Local #75 bench (dies on first target) is
consistent with "unattributed", not with "unmapped".

**C5 — State-buffer → AB → lineDash-forge chain (external steps 4–7).**
External README presents this as the planned path (correctly DESIGNED), but
its intermediate steps are contradicted where tested: issue #64 — AB
reclaim wipes stale bytes (zero-init) and the ctx dtor nulls
`m_stateStack.m_buffer`, so AB reclaim is forge-only, never leak;
issue #75 — v599 state-buffer path dies at first read on 14.00 (munmap?);
local p658 — 400 ABs across 25 size classes, zero marker matches after
`save()×64` realloc-windowing. The chain's first two steps remain
undesigned-against-evidence, not merely unimplemented.

**C6 — m_stateStack header offsets inside the external repo.**
Canvas doc: "m_size (u32) at AB+120"; V650 code: m_size at +124, m_capacity
implicitly +120. Issue #67 settles the pair as capacity+120/size+124 [R,
device-derived in-thread]. External doc text should not be quoted for
offsets where its own probes disagree.

## Open questions for the maintainer

1. **Issue #47:** who deleted it, is the content archived anywhere, and what
   exactly did it claim about the live 14.10 vtable offset / the ruled-out
   13.00 offset? (Local README:278 currently cites a dead source.)
2. **V674:** publish the probe or its essentials — chunk-level malformation,
   fcTL vs IHDR vs canvas dimensions, groom, decode entry (`<img>` vs
   `createImageBitmap`), and one raw beacon log showing the 1651 pointers
   (issue #70's ask, still open). Was it standard PS5, PS5 Pro, or both?
3. **Which external statement of the info-leak status is current** —
   README "ASLR Defeat CONFIRMED" or CONFIRMED_VULNS/DEAD_ENDS "blocker:
   INFO LEAK, 10/10 dead"? If both, what address class does V674 disclose
   that the chain still cannot use?
4. **V65x raw beacon logs** (capture-server side): do `V652-READ` /
   `V655-TGT|HIT|DATA` lines from the original runs survive anywhere?
   Per issue #67 they, not localStorage M/H rows, decide attribution.
5. **v599 state-buffer reclaim:** was the freed ~6400B buffer ever observed
   mapped and AB-reclaimable on the original bench, or does the chain's
   step 6 rest on the same munmap behaviour issues #64/#75 report?
6. **FontFace:** will `CONFIRMED_VULNS.md`/`progress.json` be updated to
   reflect issue #72 + local p563/p564, or is the tree intentionally frozen
   at 2026-10-25 (92780e1f)?

## Bottom line

The two repos **agree on the bug and the alias primitive** (rows 1–5: same
re-entrancy, same 768B same-type reclaim at idx ~9, same typed R/W scope,
same DAZ wall) and **agree that arbitrary R/W and code exec are not yet
demonstrated**. They **disagree — and the external repo disagrees with
itself — on the info leak**: V674's 1651 pointers are asserted in the
external README-line docs and simultaneously negated by the same commit's
blocker docs, with no probe or log published, while every local replication
attempt (v674b, p595, p657, and issue #75's 14.00 runs) returns zero
pointers. The era-dual FontFace slot (+0x18 PS5 fork) is settled by local
V65 [M], not by external #47, which is deleted and resolves nothing
recoverable; the Canvas live-vtable offset that #47 was cited for remains
open and now effectively uncited. The deciding experiment is the two-arm
APNG probe specified above — standalone nonconforming-truncation with a
pointer-pattern groom, and the APNG×UAF combo arm — neither of which the
published negatives yet cover.
