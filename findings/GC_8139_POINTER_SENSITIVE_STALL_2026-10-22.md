# `/dev/gc` `0xC0108139` pointer-sensitive stall

## Isolated observation on PS5 14.10

After a fresh loader health response (`ALIVE`, PID `0x351`), probe 289b opened `/dev/gc`, put a mapped user address in the first qword of an otherwise zeroed 16-byte ioctl structure, verified the stored qword, and made one `0xC0108139` call. It printed both `BEFORE` and `AFTER`, returned `0`, and completed in 30 ms.

Probe 289c used the same one-call structure with address `1` in the first qword. It printed `BEFORE` but no `AFTER` within the eight-second idle limit. A following Lua health request connected to port 9026 but received no bytes. This isolates the earlier 289a stall to the invalid-address case for this command and structure. The 289c capture is a timeout, not evidence of a kernel panic or a completed syscall.

Sources: `probes/phase17_new_vectors/289b_gc_8139_zero_mapped.lua` and `289c_gc_8139_zero_invalid.lua`. Raw captures and transport metadata: `results/phase17_new_vectors/289b_gc_8139_zero_mapped_20261022_071148.*` and `289c_gc_8139_zero_invalid_20261022_071204.*`.

## Interpretation and limits

The first qword changes the driver's observable behavior, so the earlier broad claim that `/dev/gc` ignores the buffer contents is false for this command and input. The field might be an embedded address, a scalar handle or identifier, or an input to a wait path. The mapped value's success and value `1`'s stall do **not** by themselves prove pointer dereference. The capture does not distinguish a read, write, lock wait, or fault-handling defect. No data was read from kernel memory, no kernel memory was changed, and no kernel pointer was returned.

The Chiaki-ng MCP visually matched `loader_ready` after a relaunch, but a subsequent framed Lua health request still timed out. One failure capture from the MCP was uniform black while `match_checkpoints` continued to report `loader_ready`; do not treat that visual match as proof of a working Lua worker. The console's current execution state requires a fresh successful Lua health response before another probe.

The next controlled experiment is to vary mapped target-page contents while keeping the command and 16-byte argument fixed, with one ioctl per loader process and a marker before and after the call. If content affects return/output, inspect only the specific changed bytes; if not, test pointer validity with other mapped protections or lengths. Keep each run bounded and verify loader health separately.

Probe 289d prepares the mapped-content comparison with two bounded calls and before/after markers. It has not been run; the loader accepted connections but returned zero bytes after repeated MCP recovery attempts. Resume only after a framed Lua health response succeeds.

After a five-minute cooldown and another MCP `relaunch_game` that visually reached `loader_ready`, the framed Lua health request was reset by the loader with zero response bytes. The MCP checkpoint describes the visible screen; it cannot establish live Lua execution. No further ioctl probe was sent. A fresh successful health response is still the gate for 289d.
