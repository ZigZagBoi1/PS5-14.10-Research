# Why a known kernel base has not produced kernel R/W

Date: 2026-12-05. Scope: current 14.00 WebKit batch at `F:\zigexploit` and publicly documented 14.10 research. A kernel image base is an address calculation, not a permission change or a memory-corruption primitive. The 14.10 fault-code oracle is a measured mapped/not-mapped signal, not a kernel read or write, and has not been reproduced in this 14.00 WebKit process.

## Evidence gates

| Gate | Current evidence | What is still missing |
|---|---|---|
| Userland code execution | Multiple 14.00 PID verdicts and native syscall batches in `logs/history/events.jsonl`. | Nothing for this gate. |
| Per-boot kernel image base | [Fault-code oracle](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/FAULT_CODE_ORACLE_14_10.md) reports image presence/base on 14.10 Lua-loader boots. | A measured 14.00 base in the current WebKit session if absolute kernel offsets are needed. The oracle cannot read contents. |
| Kernel corruption | H5 disconnect/connect stale-pointer window exists in the 14.22 decompilation (`h5_free_reuse_audit_1422_2026-12-04.md`). | No live 14.00 H5 race win, overlapping request, or harmless corruption indicator. The current batch is sequential and contains no worker race. |
| Kernel read | No 14.00 readback of a known kernel value. `ConnectRequest+0x68` is the client connection-state pointer; reading it is not shown to be exposed to userland. | A controlled disclosure or dereference whose output is observable from the sandbox. A heap pointer alone does not locate a kernel text base without an independently identified anchor. |
| Kernel write | No controlled 14.00 kernel write/readback. | A stable write primitive and a benign same-build verification target. |

The local 14.22 H5 audit narrows the static candidate: a reused request must satisfy linked-bit and list-neighbor checks, and a second free is not established. Its dedicated UMA zone does not prove an IPv6 buffer can reclaim the request. The earlier statement that H5 *already* yields a heap leak, KASLR, and R/W is a plan, not an observed result.

## Public technique check

- [User's 14.10 repo](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/EXPLOITATION_STATUS.md) explicitly says the image base is known while kernel read is missing. Its [progress ledger](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/progress.json) scores demonstrated kernel R/W at zero. The fault oracle's own write-up says kernel-address loads fault and leave the output sentinel unchanged.
- Its [AIO gate audit](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/AIO_GATE_14_10.md) reports the proposed AIO TOCTOU window disabled by a boot tunable on 14.10; reusing the old Relapse sequence is not an established shortcut.
- Its [CVE R/W assessment](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/CVE_KERNEL_RW_ASSESSMENT_2026-11-10.md) found removed features, unavailable prerequisites, zone isolation, or existing locks for known upstream routes. This is a bounded audit, not proof that no novel bug exists.
- Public working chains are firmware-specific: [IPv6](https://github.com/cryptogenic/ps5-ipv6-kernel-exploit) lists 3.00–4.51; [UMTX](https://github.com/PS5Dev/PS5-UMTX-Jailbreak) lists 1.xx–5.50; [Relapse](https://github.com/Haoose/ps5/blob/main/ps5/relapse/README.md) lists 7.00–13.60. [Byepervisor Reborn](https://github.com/PS5Dev/Byepervisor-Reborn) requires an existing kernel exploit/ELF loader and does not provide a public 14.00 entry path.

## Current H5 probe reality

The current `poc/payload.js` has ten calls: notification; IPMI create/connect/disconnect/destroy; UDP socket; result and IPMI buffer sends; close; final notification. Arena write bounds and all 19 JS syntax checks pass. This is a **sequential probe**, not the H5 race.

**The current syscall-622 argument layout is wrong.** In the 14.22 dispatcher (`M:\PS5\V14.22\kernel_analysis\decomp_sony\sys622_ipmimgr_call.c`), the six syscall arguments are command, client ID, 4-byte result pointer, command-block pointer, command-block length, and a final argument. The dispatcher copies the command block from argument 4 and writes the result to argument 3. The current create call `[2, ipmi_in, 0x40, ipmi_out, 0x40, 0]` instead puts `0x40` in the result-pointer slot and passes the zeroed `ipmi_out` as the command block. The 14.22 create handler (`decomp_ipmi/ipmicmd_808fdaf0.c`) expects command-block fields `+0x08` = name pointer and `+0x10` = pointer to a 0x150-byte config; both are zero here, so its `copyinstr` cannot obtain a client name. Later calls pass userland pointers in the client-ID slot rather than a returned ID. The UDP `ipmi_out` dump is of a buffer the dispatcher treated as input. Exact 14.00 details may differ, but this 14.22 ABI check is enough to reject the current 10-call batch as a meaningful H5 reachability test. The offline arena check only validates stage write bounds, not syscall semantics.

`scripts/check_poc.js` now checks the 14.22 syscall-622 pointer positions. It **fails the current payload intentionally** at call 1 with the expected ABI diagnostic. Thus preflight should not be used to green-light another H5 console run until the payload is corrected and revalidated.

An inactive replacement is staged at `kernel-exploits/staged_ipmi_abi_probe.js`. It supplies a valid name pointer and result pointer in the 14.22 argument positions, with an intentionally NULL config pointer so the create handler returns before allocating a client. It sends the result slots over UDP and closes its socket. `node --check` and the arena/ABI-aware `check_poc.js` both pass this staged six-call plan. It has **not** run on a 14.00 console and does not test H5, create a client, or establish R/W. The live `payload.js` was left unchanged while multiple hosts and an OOM test session were active.

In run 1552, PID 1156 was accompanied by `POC_ERR write outside stage arena`; the ROP builder fell back to getpid, so that run did not test the intended H5 calls. The current payload no longer contains the offending direct stage write and passes the offline arena check, but has no captured live IPMI results yet. Runs 1553–1560 mostly stopped before the pivot or with `STAGE_STOP|ERRNO_GOT` / `STRERROR_GOT`. From 00:20 onward, 24 recorded BOOT attempts at 300/800 yielded one PID, seven explicit failures, and sixteen silent stops. The user reports repeated OOM dialogs. These observations do not justify asking for more rapid reloads to “win” the H5 race.

At the time of this audit, multiple local host processes were present, and the most recent `server_start` snapshot (00:34:26) held payload SHA16 `52e616aacedfd94a` while the current `payload.js` SHA16 was `0bbdc40e62084686`. The current file changed after startup. Restart with one intended host after the present session and snapshot the exact test payload before attributing a console result to source.

## Next validation gate

Pause repeated reloads while the OOM condition persists. Correct and offline-check the syscall-622 ABI before asking for another hardware test; the current 10-call payload cannot validate H5. Preserve current source and logs, then use one fresh WebProcess session with one host instance and matching source snapshot to obtain actual return values and output bytes for a **non-racing, resource-safe** IPMI operation. Only if those calls are reachable should thread/concurrency and same-zone overlap be built and tested. Demonstrate controlled kernel read and controlled kernel write separately before treating the debug flag patch as executable. Do not infer R/W from a PID verdict, a notification, a known image base, or a static race diagram.
