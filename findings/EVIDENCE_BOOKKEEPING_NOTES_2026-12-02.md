# Evidence bookkeeping notes (2026-12-02, verified against the committed tree)

Corrections/clarifications found during an offline audit. **Append-only; nothing
edited in place.** All references re-checked with `grep`/`git show` on this tree.

## Two grading systems — don't mix them

1. **Document evidence grades** (`CONTRIBUTING.md`, `findings/RESEARCH_EVIDENCE.md`):
   - `[M]` — Measured on device (beacon log, capture file)
   - `[I]` — Inferred (arithmetic, source analysis, interpretation of `[M]` data)
   - `[S]` — Source-derived (from published firmware source or WebKit code)
   - `[R]` — Referenced (from an external data source, not measured in this run)
2. **Run-ledger grades** (`details/INDEX.md` header + `tools/state.py row --grade M|S|I|V|D`):
   `M`, `S`, `I`, `V`, `D`. **`V` means the probe died or never reached the
   handler — not a dead end** and must not be cited as one. **`?` marks a
   capture that has been indexed but not yet read and graded**; it is *not*
   appendable via `state.py row`. A `[M]`-styled doc claim is separate from a
   ledger `M` row.

## `details/INDEX.md` rules (from its own header)

- **Append-only, one line per console run; never edit history.** Append with
  `python tools/state.py row <probe> [--claim][--result][--grade M|S|I|V|D][--capture]`.
- **A row without a capture path is not evidence.**
- Search before writing a probe: `grep -n <sysno> details/INDEX.md`.

## Verified examples (not asserting new findings; pointing at existing evidence)

- **`sosend` / SO_SNDBUF 93a2 — `child_wrote=57005` is a sentinel, not a result.**
  `findings/FREEBSD_CVE_TRIAGE_14_10.md:107` grades the race **`RACED [M], logical
  overflow only`**. Capture `details/phase23_newvuln/93a2_sndbuf_race_prefill_20261028_211825.txt`
  shows `***ANOMALY***`, `fill=65536`, `sndbuf=1`, `err=0`, `child_wrote=57005`,
  30/30 iterations, `93a2 COMPLETE`. `57005 = 0xDEAD`; probe
  `probes/phase23_newvuln/93a2_sndbuf_race_prefill.lua` writes `uint64(0xDEAD)`
  sentinels (lines ~136, ~203) into `result`/`child_result` — `child_wrote` is
  the **uninitialized sentinel, not the child `write()` return value**. The
  ledger row for 93a2 is grade **`?`** (`details/INDEX.md`), i.e. indexed but
  not (yet) read/graded as `M`, vs `findings/...` `[M]`. No capture-free re-grade.
- **`sb_cc` check is probe-side, not in-kernel re-measured.** `sosend` drops
  `SOCKBUF_LOCK`, `sb_cc` can pass `sb_hiwat`. 93a3
  (`details/phase23_newvuln/93a3_sndbuf_race_verify_20261028_212138.txt`)
  contains only header + `pid` + `[A] VERIFY — sb_cc > sb_hiwat after shrink`;
  **no measured `sb_cc` value and no `93a3 COMPLETE`.** 93a4
  (`details/phase23_newvuln/93a4_sndbuf_simple_*.txt`) likewise has **no
  `93a4 COMPLETE`**; `findings/FREEBSD_CVE_TRIAGE_14_10.md:107` states
  "93a3/93a4 verify captures never completed". No separate in-kernel `sb_cc`
  re-measurement exists in `details/phase23_newvuln/`.
- **Referenced raw log may be missing.** `details/p809v25e37_try17_rodata_backwalk.md:6`
  points at `beacon_logs/beacons_4e841472-cb97-4c0b-88cb-fb9126621586.log`;
  **no `beacons_4e841472*` file exists** in `details/beacon_logs/`,
  `tools/browser_runner/beacon_logs/`, or anywhere in the repo. The measured
  claims inside `p809v25e37` (`## RODATA-VERIFY (Grade M — 4/4 passed)`,
  `RVA_VP=0x724DB28` upgraded `[I]→[M]`, `BASE (VP - RVA_VP) 0x808e80000`,
  `0x4001750` common stub) stand on the committed `.md`; raw beacon log is not
  available for independent re-check. **Do not cite the missing log as
  evidence.**
- **Ledger `?` row without capture-content check.** `details/INDEX.md` says
  `?` = indexed, not graded; e.g. 93a2 row is `?` while
  `findings/FREEBSD_CVE_TRIAGE_14_10.md` grades it `[M]`-`RACED`. Cross-check the
  capture before promoting.
- **Firmware scope.** `findings/KERNEL_INDEXED_LOAD_CENSUS_14_10.md` is a **13.60**
  image census (see its scope note; separate PR); filename `_14_10` ≠ 14.10
  evidence. `findings/sysent-names-13.60.csv` is 13.60. `[M]` claims are per
  firmware; never label 13.20 captures as 14.10.

## Nothing changed in `details/`

This note adds **no** `details/` edits; `details/INDEX.md` and raw captures are
append-only / unmodified. `python3 tools/verify_offline.py` → `OK (skipped=8)`.
