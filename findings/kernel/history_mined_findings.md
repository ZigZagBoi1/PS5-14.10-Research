# Patterns mined from the durable run history

**Source:** `logs/history/events.jsonl` (9,916 beacons backfilled from the old
beacon logs + live events). Query tool: `scripts/history.py`. Date: 2026-12-01.
This file holds findings that only become visible ACROSS many runs.

## Calibration-index drift is ±1, biased −1 (430 drift fires analysed)
Delta = got − want, tallied over every `*_INDEX_DRIFT` verdict in the corpus:

| delta | count |  | delta | count |
|------:|------:|--|------:|------:|
| **−1** | **206** | | +1 | 61 |
| −7 | 47 | | +3 | 8 |
| −3 | 20 | | +2 | 6 |
| −15 | 16 | | −8 | 14 |
| −14 | 7 | | −4 | 8 |
| (deltas ≥ 73: ~26 — a DIFFERENT beacon w/ "got=/want=", not cal drift; filter out) | | | | |

**Takeaways:**
- The heap layout lands within ±1 of target on the large majority of fires
  (267 of ~430 are ±1), centered just below 0 (got = want − 1 dominates at 206×).
- Both verdict variants (`CAL_INDEX_DRIFT`, `DIRECT_DASH_INDEX_DRIFT`) cluster at ±1.
- A single fire looks like random "drift by one"; the corpus shows it is a stable,
  mild, slightly-negative-biased distribution — NOT random noise.

**Actionable question (needs on-console confirmation, do NOT change blind):**
- A ±1 drift is currently scored INCONCLUSIVE. If the exploit can still land the
  overlap with a 1-cell offset, widening the accept tolerance to ±1 (or nudging
  `early_string_index`/`early_dash_index` by −1 from the measured center) could
  convert a large fraction of INCONCLUSIVE fires into successes. The −1 bias
  suggests the calibration constant may be 1 too high. BUT the INCONCLUSIVE guard
  exists for a reason (a wrong-cell overlap can read/write the wrong object), so
  verify against a few live fires (now auto-logged) before trusting it.
- Re-run the tally any time with: `python scripts/history.py --grep "got="`.

## How to mine more
- `python scripts/history.py` — overview + recent runs (KPTR hits flagged).
- `python scripts/history.py --runs` — every run, chronological.
- `python scripts/history.py --tag VERDICT` — verdict/PID progression.
- `python scripts/history.py --grep <text>` — substring across tag+data.
- Backfilled runs are marked `[bf]` and carry `"src"` (origin log) + `"backfill":true`.
