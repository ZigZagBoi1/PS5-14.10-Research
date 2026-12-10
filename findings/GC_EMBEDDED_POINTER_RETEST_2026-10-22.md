# Corrected `/dev/gc` embedded-pointer test

Probe 283a did not test the claim in `docs/DEVICE_IOCTL_14_10.md`. It read the first eight **contents** bytes of `page2` and wrote them into the ioctl argument. Those bytes were zero, as its saved output shows (`page2=0x0000000000000000`). The earlier conclusion that the driver did not follow an embedded address was therefore unsupported.

Probe 288a writes `uint64(target)` into the first qword of the argument, reads that qword back to verify the exact address, and watches the target page. On the 14.10 console the target was `0x31153af60`; twelve commands with argument sizes of at least eight bytes returned `0`, and none changed the target page. The run completed and the loader returned its full response. Source and capture are in `probes/phase17_new_vectors/288a_gc_embedded_pointer_retest.lua` and `results/phase17_new_vectors/288a_gc_embedded_pointer_retest_20261022_070138.txt`.

This establishes only that these commands did not **write** to the page named by the first qword under this input. They may read that address, use another offset, or require a valid structured request to enter another path. It is not evidence of a kernel read/write primitive, and the broad “nothing follows the pointer” statement in the existing device note should be read with this correction.
