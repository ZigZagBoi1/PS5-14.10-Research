# P693 walk fingerprint — offline audit of committed beacons

Date: 2026-11-29
Type: offline evidence audit (no console, no probe execution, no network)
Tool: `tools/audit_p693_walk.py`
Tests: `tools/test_audit_p693_walk.py`

## Question

Issue #295 (open ask 3) asks whether the FontFace Client slot-0 RVA
`VP - S0 = 0x1710B78`, measured on a second retail 14.10 bench, agrees with
other 14.10 vtable dumps. The same ask also requests `VP-0x10 == -32`
(offset-to-top). The external issue #305 discussion [R] asks each bench to
classify its own text ASLR state before hardcoding code gadgets. The slot-0
half and the ASLR classification can be answered from evidence already
committed to this repository, without a console on 14.00-14.10; the
offset-to-top half cannot.

## Inputs

`tools/browser_runner/beacon_logs/` holds the P692/P693 capture sessions. A
complete walk session emits three beacons:

```
P693-WALK-IM=0x...,FO=0x...,VP=0x...
P693-WALK-VT=<144 hex chars = nine little-endian u64 slots S0..S8>
P693-BASE-0x...
```

The tool reads **only `*.log` files**; the `capture-*.jsonl` files in the same
directory mirror the same sessions and are excluded to avoid double counting.
Each `BASE` is paired with the nearest preceding non-zero `VP`/`VT` in the
same log, the slots are decoded, and the pair is graded. A `BASE` without a
preceding walk is counted and ignored. A `VT` left without a `BASE` at end of
log, a `WALK-ok=false` beacon, or a zero `VP` is reported and fails closed.

## Results on the committed captures [M over captures]

19 complete walks were found; all 19 were valid and fingerprinted:

| Check | Result |
|---|---|
| Paired walks / valid / fingerprinted | 19 / 19 / 19 |
| Distinct `VP - S0` | `0x1710B78` only |
| Distinct `VP - BASE` | `0xC6A1B28` only |
| `VP - S0` delta also seen on second retail bench (#295) | yes |
| Distinct bases | 19 of 19 |
| Base alignment | all 0x4000-aligned |
| Base span | `0x3DB64000` (~988 MB) |
| Hits at candidate fixed base `0x800000000` | 0 of 19 |
| ASLR class of *this capture set* | `SLIDING` |

All eight VP-relative deltas match the reference fingerprint in
`findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md` on every boot [M]:

| Slot | Observed `VP - slot` | Reference |
|---|---:|---:|
| S0 | `0x1710B78` | `0x1710B78` |
| S1 | `0x1710B48` | `0x1710B48` |
| S2 | `0x324C3D8` | `0x324C3D8` |
| S3 | `0x1710478` | `0x1710478` |
| S4 | `0x324C3D8` | `0x324C3D8` |
| S5 | `0x324C3D8` | `0x324C3D8` |
| S6 | `0x1ABA728` | `0x1ABA728` |
| S7 | `0x1710318` | `0x1710318` |

The structural checks also hold on 19/19: `S1 == S0 + 0x30` (deleting
destructor pair), `S2 == S4 == S5` (ICF-folded empty `Client::` bodies), and
`S8 == 0` (past-end slot).

## What this does and does not establish

1. **The slot-0 half of issue #295 ask 3 is answered for this corpus [M].**
   `VP - S0 = 0x1710B78` on every captured walk here, matching the independent
   second bench. The *other* half of that ask — `VP-0x10 == -32` offset-to-top
   and the typeinfo word — is **not answered**: no beacon in this corpus
   contains `[VP-0x10]` or `[VP-8]`. This is confirmation of a *relative*
   layout fingerprint, not a new absolute RVA measurement. Generalizing to all
   14.10 units remains [I] and needs per-unit walks.
2. **`VP - BASE = 0xC6A1B28` is a self-consistency check only [S].**
   `probe-modules.html` computes `BASE = VP - 0xC6A1B28` before beaconing it,
   so recovering exactly that constant from the two beacons proves the probe
   arithmetic and capture pairing, not that `0xC6A1B28` is the true RVA.
   Issue #295 measured `0x724DB28` live on another unit; this corpus has 0/19
   at that value. Absolute RVA stays unresolved, as pinned by
   `findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md`.
3. **ASLR class is scoped to these captures [M].** This bench's 19 base draws
   are all distinct, all 0x4000-aligned, and none is `0x800000000`. The
   external #305 discussion [R] describes a sliding-base law on another bench
   and a fixed-load unit elsewhere; those external observations are context,
   not inputs to this audit. The `0x800000000` default in the tool is a
   candidate taken from that external discussion [R], and no verdict depends
   on it — distinctness drives `SLIDING`. The tool never emits a firmware-wide
   ASLR verdict.
4. No RIP control, kernel read/write, exploitability, or on-device result is
   claimed. Every grade above is about captured text or published source,
   not about a console run performed for this audit.

## Fail-closed behavior

A truncated or non-hex `VT` dump, a zero in S0-S7, a nonzero S8, a missing/zero
`VP` or `BASE`, a `WALK-ok=false` beacon, a `VT` with no following `BASE`, or
any non-matching slot delta is reported rather than counted as a match. The
ASLR class is computed only from fingerprinted walks. Exit status is 0 only
when at least one walk is paired, every paired walk is valid *and*
fingerprinted, and no dangling `VT` is present; 1 for an audit failure, 2 for
an invalid command line.

## Offline verification

```bash
python tools/audit_p693_walk.py                 # text report over committed logs
python tools/audit_p693_walk.py --json          # machine-readable report
python -m unittest tools.test_audit_p693_walk -v
python tools/verify_offline.py
```

The 17 regression tests cover the real corpus plus synthetic malformed,
wrong-delta, mixed-fingerprint, zero-VP, failed-walk, dangling-VT,
missing-field, fixed-base, sliding-base and unaligned-base cases. The module
is registered in `tools/verify_offline.py` and pinned in
`tests/test_offline_verification.py`. Measured 2026-11-29:
`python tools/verify_offline.py` — 475 tests, OK (skipped=7);
`python -m unittest tools.test_audit_p693_walk tests.test_offline_verification`
— 22 tests, OK. No console, loader endpoint, credentials, or third-party
packages are needed.
