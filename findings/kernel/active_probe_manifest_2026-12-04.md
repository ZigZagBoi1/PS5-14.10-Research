# Active POC batch manifest

> **Historical snapshot, superseded by live 2026-12-04 testing.** The current `payload.js` is a UDP/auxv probe with 300-face/800-pair geometry; it is not the four-call `vm.phys_segs` batch below. Inspect current source and the latest `STATUS.md` section before another run. The user reports both auxv-page `sendto` calls returned `-1`; do not treat that page as a validated KASLR source.

Date: 2026-12-04. Source of truth: `zig-userland/document/en/ps5/src/poc/payload.js`, called by `boot.js` after userland stage setup. This manifest names only calls currently in the live batch. A return value must be interpreted with its output buffer and the console's exact firmware.

| Result | Call | Label / output | What it establishes |
|---|---|---|---|
| `r0` | `getpid` from `boot.js` | PID `VERDICT` | Userland ROP/syscall batch executed. Not kernel R/W. |
| `r1` | PS5 notification function | No probe label | Visible toast if reached. It is not proof of kernel privilege. |
| `r2` | `__sysctl` name-to-OID for `vm.phys_segs` | `phys_segs_name2oid`, buffer `phys_segs_mib` | Whether the name resolves and what MIB bytes the kernel returned. |
| `r3` | `__sysctl` read using the returned MIB | `phys_segs_read`, buffer `phys_segs` | Possible ASCII information disclosure. The printed pointer's target is runtime-defined; no kernel-base subtraction is verified. See `vm_phys_segs_audit_1422_2026-12-04.md`. |
| `r4` | `thr_new(NULL, 0)` | `thr_new` | Error-path reachability only. A failing NULL argument does **not** prove a runnable child thread can be created. |

The active batch contains no IPMI race, AIO race, DCE ioctl, kernel write, or Debug Settings patch. `kernel.js` is not loaded. The DCE ring and case-10 calls were removed because they used hardcoded fd `5`, while historical `/dev/dce` opens returned fd 9, 17, 20, or 21 depending on allocation order. An open-only probe would leave an fd behind across repeated WebProcess attempts. Reintroduce a DCE dependent call only after the ROP batch can consume the actual `open` return value and close that exact fd.

## Reading a result

1. Confirm the run's `BOOT` beacon and snapshot hashes with `python scripts/triage_run.py --latest`.
   The host also records the requested firmware asset server-side; a request is evidence of the selected code path, not proof that the browser executed it.
2. For `r2` and `r3`, inspect both the return beacon (`POC`) and matching `KP_BUF` data. A failed `r2` invalidates assumptions about `r3`.
3. Treat `r4` as a gate on the syscall's error behavior, not as a thread-creation demonstration.
4. A missing `rN` or an `X` means the batch did not produce a normal result in that slot; inspect `PC_PRE`, `SETTER_RETURN`, and `PIVOT_POST` before inferring syscall policy.

The historical 14.22 kernel image is static evidence. Any 14.00/14.10 result must be tied to the live console's firmware and the exact served source snapshot.
