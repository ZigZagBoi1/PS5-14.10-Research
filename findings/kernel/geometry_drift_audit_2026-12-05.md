# 14.00 geometry-drift and OOM triage

Date: 2026-12-05. This audit is read-only with respect to the active WebKit and POC files because another agent is editing them concurrently. It records the source and history observed around runs 1590–1601; a console dialog alone does not identify the faulting instruction.

## Transient source change and current state

At 08:38 the inspected `arw.js` still scheduled `run_calibration` with `setTimeout(..., 25)` after WINNER detection. Its `GEOM_SNAP` relaxation allowed `plan.cal_index` and `derived.cal_index` to differ by up to two while retaining the original `plan`, then called `run_preplaced_graph(idx, plan)` with the newly measured `idx`. That function selects `carrier_contexts[idx+4/+5]` and `spray_strings[idx+5]`, but the 12 `stage_strings` and `plan.payloads` were already built for `plan.cal_index` during the thenable job. A mismatched `idx`/plan therefore lacked the placement invariant the later CSS read assumes. The other agent reverted this relaxation at 08:40:21; the currently inspected source again takes the strict `EARLY_PLAN_GEOMETRY_DRIFT` verdict and retains the 25 ms timer. No live source was changed by this audit.

The prior 07:50:41 startup snapshot `arw.js` SHA16 `9456e1d67bb5b185` used a strict `EARLY_PLAN_GEOMETRY_DRIFT` verdict. The source inspected at 08:38 differed only in the `GEOM_SNAP` relaxation. Run 1590 reached `SPLIT_TARGET`, `PIVOT_POST`, and PID 139 at 08:14. Run 1599 recorded an explicit geometry-drift verdict and one `GEOM_SNAP`; run 1600 had multiple BOOT attempts but no PID. The active `arw.js` was modified again at 08:35, after run 1600, so that run cannot prove the effect of the currently inspected source. The 25 ms delay was not isolated in a controlled A/B and is not established as the cause.

## Why the handoff's “minimal payload” was not minimal

At 08:38:55 the live `payload.js` named `DIAG v4` still included `ipmimgr_call` create and `connect(0x400, client_id=0)` before UDP exfil. Thus any new code-exec attempt using it would not isolate IPMI from the OOM symptom. `kernel-exploits/staged_control_no_ipmi_2026-12-05.js` is a separate, offline-checked control containing only notifications, getuid, UDP result send, and close. It is not deployed while another agent edits the live files.

## A controlled next comparison

1. Stop rapid reloads and record the exact current live source hashes. The host's startup snapshot predates several edits, so later runs need a fresh host snapshot before they are compared.
2. Run the truly IPMI-free control once from a fresh WebProcess. If it reaches a PID, final notification, and 64-byte UDP result, the OOM symptom is not inevitable in that state. If it still fails before `PIVOT_POST`, inspect the last ARW tag; IPMI cannot be the cause because it was not called.
3. If timing changes are investigated, compare only one change at a time with the strict geometry gate retained and a source-bound run. Do not skip placement validation and proceed into the CSS oracle on a mismatched plan.

This audit does not prove that heap drift, a native fault, or actual free-memory exhaustion caused the PS5 dialog. It identifies a real source invariant violation and a missing control run that currently prevent that distinction.
