# `/dev/gc` embedded-address differential: partial run

Probe 289a compared the same zero-filled ioctl structure with `buffer[0]` set to a mapped user page and then to address `1`. It recorded return values and output bytes after the first qword. The seven commands from `0x40088137` through `0xC0108120` returned `0` for both addresses and had identical output beyond the address field. That is no evidence of an embedded read on these inputs.

The capture stops before the next line for `0xC0108139`. This probe prints a line only after **both** calls for each command, so the capture cannot tell whether the mapped or invalid address call failed to return. `send_probe.py` reported `IDLE_TIMEOUT` after eight seconds, not a completed response. A subsequent minimal health request connected to port 9026 but received zero bytes and also timed out. The loader worker was therefore unavailable at that check; the cause and console state are unverified.

The source and raw capture are `probes/phase17_new_vectors/289a_gc_embedded_read_differential.lua` and `results/phase17_new_vectors/289a_gc_embedded_read_differential_20261022_070336.txt` (with JSON transport metadata). Prior 283a/288a runs returned from `0xC0108139` with other argument contents. Do not infer that `0xC0108139` dereferenced address `1`, or that the pointer itself caused the stall. The probe also changed the rest of the input from earlier `0xAA` tests to zeros.

Before assigning causality, restore and verify a responsive loader, then isolate `0xC0108139` with a marker before each call, one input at a time. Keep the mapped/invalid address comparison and the surrounding struct bytes controlled separately. The current run does not establish kernel read/write.
