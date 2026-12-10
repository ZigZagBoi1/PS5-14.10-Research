# PS5 14.00 Debug Settings target offsets: published source and static cross-check

Date: 2026-12-05. This is an offset audit, not a kernel write or proof that the menu is enabled on the user's console.

## Primary-source table

The [ps5-payload-dev SDK `crt/kernel.c` at commit `a7685ce8e97c`](https://github.com/ps5-payload-dev/sdk/blob/a7685ce8e97c/crt/kernel.c) has shared `0x14000000` and `0x14100000` cases. It sets `TEXT_BASE = DATA_BASE - 0x0CE0000` and `SECURITY_FLAGS = DATA_BASE + 0x0DA4064`, then derives `TARGETID = SECURITY_FLAGS + 0x09`, `QA_FLAGS = SECURITY_FLAGS + 0x24`, and `UTOKEN_FLAGS = SECURITY_FLAGS + 0x8C`. Its current `master` also groups 14.20–14.23 with those offsets; that is published SDK data, not a live verification here.

| Symbol | From SDK data base | Computed from text base | Evidence grade |
|---|---:|---:|---|
| security flags | `+0x0DA4064` | `+0x1A84064` | Published 14.00/14.10 candidate |
| target ID | `+0x0DA406D` | `+0x1A8406D` | Published 14.00/14.10 candidate |
| QA flags | `+0x0DA4088` | `+0x1A84088` | Published 14.00/14.10 candidate |
| utoken flags | `+0x0DA40F0` | `+0x1A840F0` | Published 14.00/14.10 candidate |

The 14.22 ELF independently supports this offset family: `sysctl_machdep_rcmgr_debug_menu` at `0xffffffff80eb8930` reads byte `0xffffffff81c94064` (14.22 text base `0xffffffff80210000` + `0x1A84064`) and copies 16 bytes from `0xffffffff81c94088` (text base + `0x1A84088`). It checks a bit in the copied data. The related PSM/mini handlers read the same flag region. This static agreement strengthens the SDK table but does not authenticate the user's running 14.00 image or supply a kernel write primitive.

**Bit semantics are not settled across the sources.** The [user's 14.10 chain](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/DEBUG_SETTINGS_CHAIN_14_10.md) describes QA byte `+0` bit 0 for menu visibility. The 14.22 `rcmgr_debug_menu` handler tests security-flags byte bit 2 and QA byte `+2` bit 0. These may be separate conditions, firmware differences, or a documentation error. The 14.22 handler cannot prove which minimal bytes make the 14.00 ShellUI show the menu.

The [user's 14.10 Debug Settings chain](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/DEBUG_SETTINGS_CHAIN_14_10.md) describes target-ID and QA-flag changes after obtaining kernel R/W. It explicitly lists kernel read and kernel write as missing prerequisites. The SDK's `kernel_set_qaflags` likewise calls a kernel-memory write helper; it is not an ordinary sandboxed sysctl.

The SDK's newer-firmware `kernel_iommu_copyin` is **not an independent entry primitive**. In [`crt/kernel_iommu.c`](https://github.com/ps5-payload-dev/sdk/blob/master/crt/kernel_iommu.c), `iommu_init` first uses `kernel_copyout` to read an IOMMU softc pointer, command submission uses `kernel_copyout` for queue state and `kernel_copyin` to write queue memory/MMIO, and the final helper translates kernel VA through `kernel_proc_getpaddr`. The SDK's `__kernel_init` also requires exploit-supplied R/W socket/pipe handles and a kernel pipe address. Calling the helper from the current WebContent sandbox cannot bootstrap its own prerequisites.

## Activation gate

Before any live flag change, the chain must establish a per-boot 14.00 kernel base and a controlled kernel read/write primitive, read the original flag bytes from the candidate address, and verify the pointer/layout against an independent same-build landmark. A successful userland ROP call, KASLR presence oracle, `debug_init(560)` return 0, or read-only `rcmgr` sysctl does not pass this gate. No flag write was attempted in this audit.

The dormant `src/native/kernel.js` function `kernel_post_jailbreak()` is **not ready to activate as written**: it falls back to 14.22 offsets for 14.00, overwrites 32-bit words in the QA region rather than preserving original bytes, and emits a success notification without readback or Settings UI confirmation. Treat that notification text as a code path, not evidence of an enabled menu. Keep this function inactive until the runtime primitive and bit semantics are validated.
