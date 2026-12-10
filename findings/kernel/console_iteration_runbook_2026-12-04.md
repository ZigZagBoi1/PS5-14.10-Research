# Console iteration runbook (14.00/14.10)

> **Infrastructure guide; active probe details below are superseded by the latest `STATUS.md` and current source.** Live 14.00 testing changed `payload.js`, `arw.js`, calibration, and `boot.js` after this guide was written. The earlier auxv `sendto=-1` results were followed by a successful direct read using corrected 64-bit address math; the supplied dump report found userland frames, not a kernel pointer. Restart the host after the present test session before relying on startup source hashes.

Date: 2026-12-04. Use this for host/logging workflow instead of the older `console_test_plan_14.00.md`. Local LAN only. The initial page loads `core`, firmware offsets/calibration, `arw`, `boot`, `rop`, `call`, `arena`, and `userland`; `boot.js` loads `poc/payload.js` for the POC batch and may load `kernel.js` after the PID verdict. The dynamic kernel module's `native_call` probes failed post-pivot in live tests. No kernel R/W or Debug Settings patch is console-validated.

The earlier four-call syscall/result mapping is retained in `active_probe_manifest_2026-12-04.md` as history; inspect current `payload.js` for the active batch.
The active `vm.phys_segs` pointer interpretation and corrected 14.22 RVA are in `vm_phys_segs_audit_1422_2026-12-04.md`.
Recorded spray/calibration baselines and their limits are in `calibration_history_2026-12-04.md`.

## Before the console test

1. Record the console's exact firmware version and the intended LAN URL. Do not infer 14.00 offsets from the 14.22 ELF.
2. From `F:\zigexploit\zig-userland`, run `python scripts/preflight.py` for a direct URL or `python scripts/preflight.py --mode guide` for User's Guide. It checks 19 JavaScript files, the active POC call list, Python parsing, snapshot coverage, history format, selected bind IP, and brief HTTPS/DNS port binds. Read the printed IP and URL; use `--ip` if auto-detection chose the wrong interface. After host/history changes, run `python -m unittest scripts.test_history scripts.test_host_smoke scripts.test_dns_smoke -v`. The smoke tests serve HTTPS and DNS on loopback with temporary history/config files.
3. Start the local host with `python host.py --log --port 8443` for a direct LAN URL. For a User's Guide DNS redirect, use `python host.py --log --port 443 --dns` and point the PS5 DNS at this PC's LAN IP. HTTPS and DNS bind to the selected LAN IP; pass `--ip 192.168.x.x` if auto-detection chose a different interface. DNS redirect on port 8443 does not make User's Guide use that HTTPS port. The host banner states which route is active. The `server_start` event records hashes and snapshots of the active JavaScript, both firmware offset/calibration files, and dormant `kernel.js` for provenance. Keep the terminal open.
4. Note the last run before opening the PS5 page: `python scripts/history.py --last-runs 5`. This avoids mixing new evidence with old backfilled runs.

The history before 2026-12-04 contains reused run numbers from host restarts. The host now starts above the largest ID already present; use new IDs for precise per-run comparisons. Older `--run N` output can still include several historical attempts.

Preflight and the loopback smoke tests cannot prove that the PS5 can reach the LAN service, that its browser accepts the local certificate, that the console uses the configured DNS, or that the exploit works. Confirm those from the host terminal and the first `page_load`/`BOOT` events.

## During one run

- Record whether the PS5 shows a userland notification, a PID verdict, an OOM dialog, a page reload, a frozen page, or a system restart. A notification proves only the relevant userland path reached that point.
- Attach the screen observation to the attempt: for example, `python scripts/record_observation.py --latest --firmware 14.00 --symptom notification --symptom oom_dialog --notes "dialog after toast"`. This appends to `logs/history/observations.jsonl` and `triage_run.py --latest` displays it beside the beacons. `--latest` refuses runs older than 60 minutes; use `--run N` explicitly to annotate older evidence.
- Do not classify an OOM dialog as memory exhaustion without phase evidence; older runs used the same dialog for native faults.
- After each attempt, run `python scripts/triage_run.py --latest` for the latest attempt, its requested firmware, last beacon, verdict, and preceding source snapshot. The host records `page_load` and firmware asset requests even if JavaScript never emits `BOOT`. Use `python scripts/history.py --last-runs 5` to see run IDs and `python scripts/history.py --run N` for all raw events under an ID. The triage command separates repeated `BOOT` beacons and old ID collisions.
- If there is a `VERDICT` PID and no later kernel observation, classify the run as userland code-exec only. If the last tag is `GROOM_FREE`, the console served older code: that pre-trigger cleanup was removed on 2026-12-04, so compare the server snapshot/hash before changing geometry.

## Fast classification

| Evidence | First interpretation | Next action |
|---|---|---|
| `page_load` but no `BOOT` | Page reached the host; auth, script load, or browser execution failed before the first beacon | Check `auth_required`, firmware request, host terminal, and script errors. |
| No `page_load` or `BOOT` | Page did not reach this host or logging failed | Check LAN URL/DNS, TLS/certificate, and host terminal. |
| `BOOT` but no `MIX_DONE` | Early spray/setup | Compare `pairs`, `faceSpray`, calibration, and snapshot hashes. |
| `MIX_DONE` but no `SCAN_ENTER` | Winner/calibration/trigger stage | Read last tag and `VERDICT` error; keep counts fixed while isolating. |
| `SCAN_ENTER` then silent reload/dialog | Native trigger fault or memory pressure | Identify exact last tag; do not assume OOM. |
| PID `VERDICT` | Userland code execution confirmed | Inspect POC batch result tags; kernel R/W remains separate. |
| Kernel pointer-looking bytes | Possible leak only | Verify repeatability, canonical range, and same-build anchor. |
| A read succeeds | Candidate kernel read | Test a known value on the same build; write remains unproven. |
| A controlled write/readback succeeds | Candidate kernel write | Verify reversibility and stability before any debug flag work. |

## Change discipline

- Change one variable per test: geometry, calibration, POC probe batch, or beacon behavior. The snapshot hash identifies what actually ran.
- To compare a new set of attempts with the historical geometry, run `python scripts/compare_calibration.py --since YYYY-MM-DD`. Its PID rate counts recorded `BOOT` beacons and can be biased by missing logs or different code revisions; inspect the failure stage before changing a count.
- Restart `host.py` after every source edit and before the next console run. Snapshots are taken at server start; a long-running server can serve changed files without producing a new snapshot.
- Preserve `logs/history/events.jsonl`. It is append-only evidence; do not truncate it.
- Shut the host down normally after testing so it flushes queued beacon events. A forced process kill can still lose the last buffered events.
- Avoid adding the dormant multi-phase `kernel.js` chain to `main.js`; its `native_call` path failed after the POC pivot and previously caused heap drift.
- Keep destructive race attempts and Debug Settings flag writes out of the first diagnostic run. The 14.22 static audits identify candidates, not validated primitives on this firmware.

## Relevant offline audits

- `kernel-exploits/h5_free_reuse_audit_1422_2026-12-04.md`
- `kernel-exploits/assembly_followup_1422_2026-12-04.md`
- `kernel-exploits/offline_followup_1422_2026-12-04.md`
- `kernel-exploits/rw_candidates_1422_2026-12-04.md`
