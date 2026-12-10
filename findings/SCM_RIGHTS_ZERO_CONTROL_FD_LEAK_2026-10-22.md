# SCM_RIGHTS receive with zero control length: descriptor leak

## Observed on PS5 14.10

The saved 151c/151d/151e runs indicate that `recvmsg` with a zero-length ancillary-data buffer consumes an `SCM_RIGHTS` message while leaving a newly installed descriptor in the receiving process. The application receives no descriptor number through the control buffer. A later allocation advances past those descriptors.

The strongest evidence is 151e section A: after three sends of distinct shared-memory objects, descriptors 27, 28, and 29 remained mappable and returned three distinct markers (`0xAAAA0001`, `0xAAAA0002`, `0xAAAA0003`). Section B wrote through one of those descriptors and observed the value through a normally opened handle to the same object. This supports live, process-accessible descriptors, rather than a count-only inference.

Evidence: `results/phase22_cve_hunt/151c_scmrights_close_race_20261022_060555.txt`, `151d_fd_leak_verify_20261022_060807.txt`, and `151e_fd_leak_exploit_20261022_061701.txt`; source: `probes/phase22_cve_hunt/151c_scmrights_close_race.lua` through `151e_fd_leak_exploit.lua`.

## Scope and limitations

- This is a descriptor/resource leak within the receiving process. The captures do not demonstrate a kernel pointer disclosure, kernel memory read/write, privilege escalation, or a use-after-free.
- 151e section A is the most reliable demonstration. 151d's output contains binary contamination and reports an unexpected descriptor count. 151e sections C and E derive a presumed leaked descriptor from the next pipe allocation; their printed descriptor numbers are wrong. Section D also has an off-by-one descriptor calculation. Do not use those sections as lifecycle proof.
- The retained descriptors behave like valid references. Closing the original or unlinking the shared-memory name does not by itself imply a dangling kernel object.
- The host transcript says some findings were pushed to the public `origin` before this review. Moving future work to staging cannot retract previously published Git objects.

## Practical impact and next verification

Repeated receives may consume the process descriptor limit and retain kernel file/socket or shared-memory resources until the descriptors are discovered and closed or the process exits. That is the concrete impact to measure. A bounded retest should compare zero-length control receives with ordinary receives, check the returned `msg_flags` and `msg_controllen`, identify the exact installed descriptors by enumeration, and verify that closing them restores the next-free descriptor. Run it in an isolated process, with a small fixed number of rounds and cleanup on every exit path. Then inspect the matching 14.10 receive path to determine whether the behavior is a kernel defect or an intentional platform-specific contract.

Current conclusion: **resource exhaustion candidate, validated descriptor retention; exploitability beyond that remains unproven.**
