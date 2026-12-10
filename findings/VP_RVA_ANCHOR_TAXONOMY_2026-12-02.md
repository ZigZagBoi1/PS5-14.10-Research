# VP→base anchor taxonomy for 14.10: the three candidates are two anchors plus one unverified assumption

Date: 2026-12-02
Type: offline arithmetic reconciliation of committed evidence (no console run,
no new capture). Grades: the cross-firmware/anchor analysis is **S**; existing
ledger grades are quoted unchanged with their attribution.

## The three distances that coexist on 14.10

| Distance | Value | Meaning | Grade / attribution |
|---|---:|---|---|
| VP − text_base | `0x724DB28` | start of executable .text | **[M]** — p809v25e37 4/4 `.rodata` cross-checks + p811 (`details/p809v25e37_try17_rodata_backwalk.md`, `details/p811_addrof_read_results.md`); p807's original claim was regraded [I] (zero base/scan beacons) and re-measured |
| VP − text_top | `0x324DB28` | first execute-only page below VP (bottom of the readable rodata span) | [M capture, ng643 bench 2026-11-30, issue #337] — kill boundary beaconed; readable side not bracketed |
| VP − BASE (rig hardcode) | `0xC6A1B28` | assumed image base in `probes/phase13_webkit/data-gather/probe-modules.html` | [I] assumption — never beaconed; no capture supports it |

All three satisfy the canon: `d & 0x3fff == 0x1B28` (VP page offset stable
across every committed boot, 14.10 and 14.00).

## The two 14.10 anchors agree: their difference is the .text size

```
0x724DB28 − 0x324DB28 = 0x4000000 = 67,108,864 bytes = 64.00 MiB (exactly)
```

Offline cross-check against the build estimate
(`findings/WEBKIT_TEXT_SIZE_BUILD_ESTIMATE_2026-11-12.md`): the Build-wc
two-component anchor (libJavaScriptCore `.text` 11,913,906 B + WebCore
`.text` 55,710,067 B) totals **67,623,973 bytes = 64.52 MiB** — a skew of
**515,109 bytes (0.76 %)**, with the estimate high, in the inflate direction
that doc already declares (GTK feature-set skew, link-order sensitivity).
Two independently produced numbers — one from on-device anchor arithmetic,
one from an offline source build — agreeing to under one percent is the
strongest corroboration either has received.

So the 14.10 picture is internally consistent:

- text_base = VP − `0x724DB28` (rodata-offset reads verified relative to it)
- text_top = text_base + `0x4000000` = VP − `0x324DB28` (ng643's kill page)
- rodata span above text_top at VP = `0x324DB28` = 52.7 MB decimal

ng643's capture is therefore **not a third conflicting base candidate**; it is
the text-top anchor, consistent with the [M] text-base anchor. The row's label
"WebProcess base = VP − 0x324DB28" conflates text top with module base — the
arithmetic in the row is right, the name is not.

## What `0xC6A1B28` can and cannot be

It cannot be text_base (contradicts the [M] rodata reads at
`VP − 0x724DB28 + offset`) and cannot be text_top (that is `0x324DB28`). Two
live hypotheses remain:

| Hypothesis | image base | Consequence |
|---|---|---|
| A: `.text` at image offset 0 | VP − `0x724DB28` | pre-text content = 0; 88.4 MB decimal of image sits **after** VP (`.data.rel.ro`/`.data`/`.bss`) |
| B: non-zero pre-text span | VP − `0xC6A1B28` | pre-text content = `0x5454000` = 88,424,448 B = 84.27 MiB (headers + non-exec segments) |

Hypothesis B's total (`0xC6A1B28` = 208.28 MB decimal) is within 0.6 % of the
p973 [I] image-size estimate (~207 MB), which is suggestive but not evidence —
that figure is a build estimate, not a measurement. The rodata string reads
verified by p809v25e37 are consistent with **both** hypotheses: under A they
sit at image offsets ≈ 117–120 MB, under B at ≈ 205 MB. Only a magic-bearing
read discriminates:

1. `read(VP − 0x724DB28)` — hypothesis A: ELF magic at the image base
   (readable, as the 14.10 magic scans assumed); hypothesis B: this is
   text_base → execute-only → kill.
2. `read(VP − 0xC6A1B28)` — hypothesis B: ELF magic; hypothesis A: 88.4 MB
   below the image → outside the module → kill or garbage.
3. Bracket the text-top readable side: `read(VP − 0x324DB28 + 0x1000)`
   readable (rodata) vs the already-beaconed kill at `VP − 0x324DB28`.

The p817 magic-gated scanner is built for exactly this and is offline-validated
(ledger row 2026-11-16, grade I: "needs on-console run for M-grade RVA");
cobrajet302gt's pending magic-bearing fresh-boot captures (PRs #243/#244) are
the delivery path. One fresh boot that beacons all three probes resolves the
image-base question permanently.

## 14.00 contrast (open, do not force the layout)

p818 [M, 16 KB precision] measures VP − first-exec = `0x7F00B28` (133.2 MB
decimal) on 14.00, against 52.7 MB on 14.10. If first-exec is text_top on both
firmwares, the rodata span above text differs ~2.5× between builds — possible,
but unverified; the 14.00 scan may also have hit an earlier non-exec obstacle
inside a rodata gap. Additionally the 14.00 image base is execute-only (p818),
so no magic read is possible there and the 14.00 image-base question has no
read-based discriminator at all. Both points stay open.

## Consequences for the ledger

- `findings/EXPLOITATION_STATUS.md` framing "text base is NOT solved" needs
  narrowing: the **text-base distance** is [M]; what is unsolved is the
  **image base** under hypotheses A/B and the absolute per-boot base mapping.
  This doc does not edit that file; it records the correction.
- The data-gather rig's `BASE=VP-0xC6A1B28` hardcode should be treated as an
  unverified assumption of unknown anchor (it matches neither [M] anchor), and
  `parse_beacons.py`'s fail-closed behavior (no absolute base from relative
  deltas) remains correct.
- Issue #305 checklist claim 7 ("VP extraction at base + 0x724DB28") can be
  annotated: the distance is [M] as the text-base anchor per p809v25e37/p811;
  the open piece is which image-base hypothesis it sits under.
