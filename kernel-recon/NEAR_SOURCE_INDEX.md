# NEAR_SOURCE_INDEX.md

Navigation index for the PS5 14.22 kernel decompilation corpus.

Part of the open kernel near-source reconstruction notes (14.22 static analysis).

## Fact grades

- [M] measured on a retail console (committed live anchor)
- [R] reported / external
- [I] inferred from static analysis or decompilation

CRITICAL SCOPE NOTE: every decomp file in this corpus is from the 14.22 kernel ELF. The 14.00 kernel is STILL ENCRYPTED (entropy 8.0, no ELF), so there is NO native 14.00 decompilation. Any 14.00 offset is a CARRYOVER from 14.22 plus live-console anchors, never a measured 14.00 binary diff. Treat every 14.00 offset as [I] unless a live 14.00 anchor validates it. This index is a map of 14.22 source; read it as 14.22-measured and 14.00-assumed.

## Corpus at a glance

- Total functions in the 14.22 map: 26,424 (the 14.22 function map, 26,425 lines incl. header) [M, static]
- Named functions: 8,319 (`symbols_named_14.22.csv`, 8,320 lines incl. header; 8,319 non-empty names) [M, static]
- Decompiled C files: 1,649 .c files measured across the 18 decomp_* subdirectories below (count run with `find ... -name "*.c" | wc -l`). The project-level "~1,654" figure is the same corpus plus a handful of non-.c notes files (symbols_pass9.txt, symbols_reach.txt, PSLINK_DRIVER.c manifests, etc.). Use 1,649 as the hard .c count.
- Coverage: 1,649 of 26,424 functions is ~6.2%. This is NOT a full kernel decompilation. Coverage is deliberately concentrated on the sandbox-reachable attack surface (IPMI, AIO, Sony syscalls, ioctl handlers, USB/PSLINK, reachability shims) and the jailbreak endgame primitives. The other ~94% of functions are named-only or map-only.
- 14.22 ELF layout (from task spec / ELF program headers): first PT_LOAD vaddr (text) 0xffffffff80210000, size 0xce0000; .data segment 0xffffffff80ef0000. [M, static] Many decomp filenames carry the low bits of the function's full 14.22 virtual address as a hex suffix (e.g. conn_alloc_request_f0b0.c is `conn_alloc_request @ 0xffffffff8059f0b0`, i.e. the `f0b0` is the low 16 bits of the VA, NOT an offset from the text base); that suffix is the lookup key back into the symbol table (`symbols_named_14.22.csv`).

## (1) Subsystem table

All paths are under the repo path `details/kernel-decomp/`. File counts are measured .c counts.

| Subdir | Subsystem / what it holds | .c files |
|---|---|---|
| `decomp/` | Core baseline + jailbreak endgame primitives: copyin/copyout/bcopy/bzero/malloc/free, ip6 option path (ip6_setpktopt, ip6_pcbopt, ip6_ctloutput, ip6_clearpktopts), jail/cred (jailed, p_cansee, pfind, procinit, set_rootvnode), mutex (mtx_lock_flags/unlock_flags), and the hypervisor surface (hv_iommu_*, hv_nptxo_*, hv_set_npt_tmr_holing, hv_startup_mp). | 49 |
| `decomp_callees_p11/` | Callees pulled in during analysis pass 11 (dmem_5d5580 and related leaf/helper functions reached from pass-11 roots). | 64 |
| `decomp_idtable/` | id-table management internals. | 16 |
| `decomp_idusers/` | Callers/users of the id-table objects. | 6 |
| `decomp_ioctl/` | ioctl handler set, batch 1: device ioctl dispatch incl. ioctl__dce (dce lifetime), ioctl__a53io, ioctl__a53mm, cloudsd_* (cloudsd_eae890, cloudsd_copyout_eaeb30). | 144 |
| `decomp_ioctl_new/` | ioctl handlers, batch 2 (largest ioctl set): incl. av_control_dce560 and the wider device-control surface. | 286 |
| `decomp_ioctl_p3/` | ioctl handlers, batch 3 (pass 3 sweep). | 116 |
| `decomp_ipmi/` | IPMI client/server core. Home of the H5 double-free lead: conn_alloc_request_f0b0, conn_wait_f760, conn_remove_request_74b640, conn_finish_fa70, plus conn_find_server_f430, conn_link_request_f670, conn_ec40, conn_f4a0. | 130 |
| `decomp_ipmi_new/` | IPMI, second pass (additional handlers and helpers not in the first IPMI batch). | 75 |
| `decomp_pslink/` | PSLINK USB CDC driver core: pslinkCdc_attach, pslinkCdc_cb_* callbacks, PSLINK_DRIVER manifest. | 30 |
| `decomp_pslink_all/` | PSLINK full sweep (largest single subdir): complete pslink driver surface. | 340 |
| `decomp_reach/` | Sandbox reachability shims: the syscall entry path (amd64_syscall, cpu_fetch_syscall_args), hook_* trampolines, mdbg_* (601), ipmi_destroyClient_c7eae0, regget, proc_sdkver, sysctl_libkernel_text_segment. Start here to prove a path is callable from the WebKit sandbox. | 23 |
| `decomp_sony/` | Sony custom syscalls (sys5xx..sys7xx). Includes sys557_namedobj_create / sys558_namedobj_delete (spray lead), sys669_aio_submit_cmd (AIO lead), regmgr_call (532), jitshm (533/534), dl_get_* (535/536), evf (538). | 205 |
| `decomp_sweep/` | Broad address sweep: sysctl handlers (sw_c17ca0_sysctl_kern_proc_apphostoverlaypath, sw_c71dc0_sysctl_kern_hostname) and pslink COBS/adapter helpers. | 50 |
| `decomp_syscalls_new/` | New-syscall analysis batch: aio_copyout_5bc830, aio_queue_5bc880, cred_* (475510/475518/811f80), opmc_hw_*, vq_copyout/vq_fill, budget_check, pget_like. | 14 |
| `decomp_syscalls_p10a/` | Syscall analysis pass 10a (dyn_5558e0 and related). | 39 |
| `decomp_syscalls_p10b/` | Syscall analysis pass 10b. | 17 |
| `decomp_usbhid/` | USB HID controller input path: hidAppControllerOnInputReport, hidAppController_sub_*, hidControllerGetBatteryState, hid_de3db0. | 45 |

Measured total: 1,649 .c files.

## (2) Where the bugs live

All verified present in the corpus (checked with `find`). Paths under the repo path `details/kernel-decomp/`.

### IPMI H5 double-free (PRIMARY lead)

The disconnect-vs-connect race on the ConnectRequest object. Read these four in order:

- `decomp_ipmi/conn_alloc_request_f0b0.c` - allocates the ConnectRequest (the object that gets double-freed / type-confused).
- `decomp_ipmi/conn_wait_f760.c` - the blocking wait. Note [I]: its sleep flags are 0x3000 (not PCATCH), so SIGALRM cannot interrupt it; signal-based H5 does not work, concurrency must come from a real second thread or a hijacked Worker.
- `decomp_ipmi/conn_remove_request_74b640.c` - the removal/teardown path that races the waiter.
- `decomp_ipmi/conn_finish_fa70.c` - request completion/free.

Supporting IPMI context in the same dir: `conn_find_server_f430.c`, `conn_link_request_f670.c`, `conn_ec40.c`, `conn_f4a0.c`. Reachability of the IPMI client teardown from the sandbox: `decomp_reach/ipmi_destroyClient_c7eae0.c`. Second-pass IPMI handlers: `decomp_ipmi_new/`.
Analysis write-up: `findings/kernel/ipmi_h5_exploitation_plan.md`.

### AIO entry refcount race (FALLBACK lead)

- `decomp_sony/sys669_aio_submit_cmd.c` - the submit path (error-path teardown race, generation wrap).
- `decomp_syscalls_new/aio_copyout_5bc830.c` - the copyout helper (candidate controlled-fault point).
- Related: `decomp_syscalls_new/aio_queue_5bc880.c`.
Note: aio_get_data (665) is a dead stub per project findings; do not plan arb R/W through it. Relapse's aio_multi_wait race is patched on 14.00 [R].

### sysctl OID kind-flip (kernel R/W technique)

- `decomp/sys_sysctl.c` - the sysctl dispatch; this is where the oid_kind byte read/write check lives (flip read-only -> writable).
- Concrete handler examples to practice against: `decomp_sweep/sw_c17ca0_sysctl_kern_proc_apphostoverlaypath.c`, `decomp_sweep/sw_c71dc0_sysctl_kern_hostname.c`.
- Sandbox text-leak sysctl: `decomp_reach/sysctl_libkernel_text_segment.c`.
Analysis write-up: `findings/kernel/sysctl_oid_krw_technique.md`.

### namedobj 557/558 spray

- `decomp_sony/sys557_namedobj_create.c` - allocation primitive for heap grooming / reclaim.
- `decomp_sony/sys558_namedobj_delete.c` - matching free.

### dce lifetime

- `decomp_ioctl/ioctl__dce.c` - the dce ioctl dispatch (open/close lifetime, the dce_close/dce_open paths).
- `decomp_ioctl_new/av_control_dce560.c` - the AV-control dce entry.

### Jailbreak endgame primitives (not a bug, the finish)

- `decomp/set_rootvnode.c`, `decomp/jailed.c`, `decomp/p_cansee.c`, `decomp/pfind.c`, `decomp/procinit.c` - cred/jail/proc walk primitives for the ucred patch and rootvnode escape.
Analysis write-ups: `findings/kernel/jailbreak_endgame.md`, `findings/kernel/verified_offsets_14.22.md`.

### KASLR / concurrency (context, read alongside)

- KASLR: `findings/kernel/kaslr_defeat_strategy.md`, `findings/kernel/af_route_leak_status.md`. Live 14.00 anchors (kbase=0xffffffffdb000000, retStatic, AF_ROUTE slide) are in `findings/state/STATUS.md` and `findings/state/DISCOVERIES.md` [M on console / [I] as 14.00 carryover from 14.22].
- Concurrency: `findings/kernel/concurrency_options_ranked.md`, `findings/kernel/worker_hijack_plan.md`. Worker-hijack entry path shims: `decomp_reach/`.

## (3) How to navigate

The symbol table is the front door; the decomp dirs are the back.

1. START at the symbol table: `symbols_named_14.22.csv`. Columns: `address,size,name,stock_freebsd,module`. 8,319 named rows. Of these 4,004 are marked stock FreeBSD (`stock_freebsd=yes`); the rest are Sony-custom or renamed. The `module` column clusters by subsystem (top clusters by count: pslink 351, sce 184, pfs 99, acpi 96, dbggc 86, pci 84, gbase 70, vm 64, pcib/a53io 62, icc/ffs 59, dce 51, ipmicmd 49). Use `module` to decide which decomp_* dir to open.
2. Have a name, want the source: the decomp filename is usually `<name>_<hexaddr>.c` where hexaddr is the low bits of the 14.22 virtual address (text base 0xffffffff80210000). Grep the symbol CSV for the name to get the full address, then `find details/kernel-decomp -name "*<hexaddr>*.c"`. Example: symbol `conn_alloc_request` at address ...f0b0 -> `decomp_ipmi/conn_alloc_request_f0b0.c`.
3. Have an address, want the source: `find ... -name "*<last4-6 hexdigits>*.c"`. Addresses are the stable key; names were assigned during analysis and some functions are address-only (sub_*, fn_*, hook_*).
4. Have a syscall number, want the source: Sony syscalls are `decomp_sony/sysNNN_*.c` (e.g. sys669_aio_submit_cmd.c). The full table is in the 14.22 function map.
5. Want to know if a path is reachable from the sandbox: read `decomp_reach/` first (amd64_syscall.c, cpu_fetch_syscall_args.c, the hook_* trampolines). It documents what the WebKit sandbox can actually call.
6. Pivot by module cluster: for a whole subsystem, pick the dir from the table in section (1) rather than grepping; e.g. all IPMI work is `decomp_ipmi/` + `decomp_ipmi_new/`, all PSLINK is `decomp_pslink/` + `decomp_pslink_all/`, all ioctl is the three `decomp_ioctl*` dirs.
7. When the function is NOT decompiled (94% of the map): fall back to the 14.22 function map for address/size/xrefs and the BSim match set for FreeBSD-source similarity matches. Do not assume a 14.00 address; carry the 14.22 address as [I] and validate against a live 14.00 anchor in `findings/state/STATUS.md` / `findings/state/DISCOVERIES.md` before trusting it on-console.

## Coverage honesty

This corpus decompiles ~6.2% of the kernel (1,649 / 26,424 functions), concentrated on IPMI, AIO, Sony syscalls, ioctl handlers, USB/PSLINK, the reachability shims, and the jailbreak endgame. It is a targeted attack-surface map, not a whole-kernel decompilation, and all of it is 14.22. For 14.00, every offset here is an assumption [I] until a live console anchor confirms it.