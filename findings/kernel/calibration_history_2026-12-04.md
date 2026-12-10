# Recorded spray/calibration baseline

Date: 2026-12-04. Derived from the append-only `zig-userland/logs/history/events.jsonl` with `python scripts/compare_calibration.py`. Each recorded `BOOT` starts an observed attempt; a numeric `VERDICT` before the next `BOOT` counts as a PID verdict. These are historical beacon associations, not controlled A/B tests. Different source revisions, reboots, and missing beacons can bias the rates.

| Pair count | Face count | Early string/dash | BOOT attempts | PID verdicts | Explicit failures | No verdict | Observed PID rate |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1700 | 2000 | 1509/1509 | 182 | 73 | 55 | 54 | 40.1% |
| 1700 | 2000 | 1510/1509 | 17 | 7 | 4 | 6 | 41.2% |
| 1700 | 2000 | 1509/1510 | 64 | 16 | 48 | 0 | 25.0% |
| 1700 | 2000 | 1510/1510 | 75 | 10 | 63 | 2 | 13.3% |

The current 14.00 source uses 1700 pairs, 2000 faces, and 1510/1509. The log does **not** justify changing it to 1509/1509 solely because the latter has more successes; the observed rates are similar, and the current pair has only 17 recorded BOOT attempts. The 14.10 source uses 1550 pairs and 1200 faces and has no matching historical row in this data set, so its live behavior is unknown.

For the next console session, record the exact firmware and source snapshot, keep geometry/calibration fixed for an initial batch of attempts, and run `python scripts/compare_calibration.py --since YYYY-MM-DD`. Compare failure stages as well as PID rate. A dialog labeled OOM is not proof of memory exhaustion; use last beacons and console symptoms to classify it.
