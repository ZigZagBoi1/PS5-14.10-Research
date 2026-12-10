# Debug Settings direct-route audit (14.22 static, 14.00 runtime limits)

Date: 2026-12-05. Goal: identify a way to show the real retail PS5 Debug Settings menu without first establishing kernel R/W. This audit used `M:\PS5\V14.22\PS5_kernel_1422.elf`, local 14.00 console results, and public source. The 14.22 addresses below are **not** verified 14.00 offsets.

## Direct routes checked

| Route | Evidence | Result |
|---|---|---|
| `debug_init(560)` | 14.22 `sys_debug_init` at `0xffffffff806fed90` stores its argument once at `0xffffffff83783a5c`; local xref audit found no menu reader. Live 14.00 arg=1 returned 0 but no menu appeared. | A successful return is not menu enablement. |
| `set_chicken_switches(643)` | 14.22 code ORs bits into the caller's `proc+0xa34`. `agent_callees_pass11.md` traces both consumers to direct-memory multi-mapping policy, not rcmgr or QA flags. Live 14.00 masks were accepted without a menu. | Process-local mapping policy; no demonstrated menu effect. |
| `machdep.rcmgr_debug_menu` sysctl | 14.22 handler `0xffffffff80eb8930` checks `ucred` caps0 bit 62 (`0xffffffff80811680`) or `ucred+0x6f` bit 0 (`0xffffffff80811d00`), reads rcmgr byte `0xffffffff81c94064` bit 2 and data at `0xffffffff81c94088` byte `+2` bit 0, computes a local 0/1, then calls `sysctl_handle_int`. There is **no store back** to either rcmgr address. Related `_for_psm` and `_mini` handlers use the same read-only local-value pattern. Live 14.00 guessed machdep writes returned -1. | A status reader, not a setter. Even a successful read would not enable the flag. |
| etaHEN/ShellUI menu replacement | [etaHEN Toolbox source](https://github.com/etaHEN/etaHEN/blob/main/Source%20Code/shellui/assets/etaHEN_toolbox.xml) shows a UI asset replacement on supported jailbroken systems. | No WebContent-only route to alter retail ShellUI was demonstrated here. |

The user's [14.10 Debug Settings chain](https://github.com/ZigZagBoi1/PS5-14.10-Research/blob/master/docs/DEBUG_SETTINGS_CHAIN_14_10.md) likewise makes kernel read/write a prerequisite for target-ID and QA-flag writes. A later primary-source check found that the [SDK's 14.00 and 14.10 cases](https://github.com/ps5-payload-dev/sdk/blob/a7685ce8e97c/crt/kernel.c) publish the same offset family; see `debug_settings_1400_offset_audit_2026-12-05.md`. This narrows the address question but still requires same-build runtime validation and kernel write access. The community [PS5 Debug Settings reference](https://www.psdevwiki.com/ps5/Debug_Settings) describes retail access as exploit-dependent and notes that menu entries may still be limited after enablement.

## Current gate

No verified userland syscall or read-only sysctl path enables the real menu on this 14.00 retail console. The required next capability is a controlled, independently verified kernel write (and a correct 14.00 target address), or another separately validated privileged route. A known KASLR base, accepted `debug_init`, notification toast, or writable GPU direct-memory pool does not supply that capability. The ongoing OOM/geometry failures also prevent meaningful tests of a new kernel primitive until the userland chain reaches a stable verdict again.
