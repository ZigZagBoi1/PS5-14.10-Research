# WebContent primitive transfer and sandbox boundary, 2026-11-30

All measurements below were taken on a retail PS5, firmware 14.10, from the
WebKit User's Guide lane (no game licence involved), using the public
[galberik-userland](https://github.com/Andrew-dll/galberik-userland) chain as
the code-exec vehicle. The chain itself, its offsets table, and the
FontFace/CSS read engine are Andrew-dll's work and are NOT restated here as
findings. Everything in the table below is original to this bench.

## Verified per-boot WebProcess base arithmetic (p818)

The public chain exposes `wk_client_ap = 0x324DB28` (the vtable pointer's
module-relative address). We verified the constant end-to-end against the
leaked slots on three independent boots:

- `s2 - BASE = 0x1750` (the deepest vtable slot sits at module offset 0x1750,
  i.e. the top of .text, right after the ELF+program headers)
- `s0 - BASE = 0x1B3CFB0`, `s1 - BASE = 0x1B3CFE0` (`s1 = s0 + 0x30` on every
  boot measured, matching the slot ordering in the vtable)
- `BASE = VP - 0x324DB28` is page-aligned on every boot
- the header page at BASE is not R-readable (reads of it kill the frame),
  consistent with the module's first page being exec-only

Capture: `results/phase13_webkit/p818_base_constant_20261130.txt`

## WebContent process class: calibration (first-ever from the browser)

Measured via in-plan syscall execution (chain's `syscall_wrapper`), one frame
per group, captured under `results/phase13_webkit/`:

| call | result |
|---|---|
| `getuid` / `geteuid` | 1 |
| `socket(AF_INET, SOCK_STREAM)` | fd 5, **raw TCP sockets permitted** |
| `socket(AF_INET, SOCK_DGRAM)` | fd 8, raw UDP permitted |
| `sysctl(kern.ostype)` | 0 (sysctl reachable from WebContent) |
| sys 585 | 1 (nosys, same as the game process) |
| PMC family 563-566 pid-path (563(88), 564(88), 566(88,...)) | -1 (closed, identical to the game bench) |
| 566 selector-0 / 567(tid,0) | 0 / -1 (selector-0 works; tid 0 invalid for 567) |
| `sysctl(kern.proc.all)` | -1 (blocked) |

Captures: `webcontent_calibration_20261130.txt`, `webcontent_pmc_pidpath_20261130.txt`

## Child threads from WebContent (p819/p820) - never shown before

`thr_create` (sys 430) invoked via the chain's ROP, with the 156d-era context
layout, spawns a thread that executes a store gadget and parks:

- `CHILD marker=0xdeadbeefcafe|tid=0x18ed0|EXECUTED` - the child ran
- p820: child loops `getpid` through `syscall_wrapper`; parent sleeps
  in-plan; `CHILD ret=0x88|tid=0x18f62|SYS_LOOP` where 0x88 equals the
  parent's pid - both threads issuing syscalls concurrently, first time
  from the browser lane
- p821 (blocked-reader race): `socketpair`, child blocks in `read(fd5)`,
  parent `close(fd5)` under the blocked reader - clean EOF wake, no
  corruption; the close-under-blocked-reader shape is dead on 14.10
- p822 (AIO multi-wait, the Lapse shape): 669 submitA + 663 mode-0 count-2
  control + 669 submitB - both waits ret -1, no arming bit, delete reports
  0x80020010 (in-flight). Cross-checks the game-bench verdict: deterministic
  mode-0 count>=2 UAF is guarded on 14.10, now confirmed from WebContent.

Captures: `galberik_child_thread_20261130.txt`, `galberik_child_sysloop_20261130.txt`,
`galberik_race_close_20261130.txt`, `galberik_aio_mode0_20261130.txt`

## Sandbox boundary from WebContent (p823-p827) - first measurements

- **AF_INET connect to loopback: blocked at the syscall layer.** Every
  `connect(127.0.0.1:port)` returns -1 with `errno 47 (EAFNOSUPPORT)` - the
  family is refused before any routing decision.
- **UDP `sendto` to loopback: fabricated EFAULT.** errno 14 with a good
  buffer - and the discriminator run (good buffer vs address-1 buffer) shows
  `good=14|bad=14`: the sandbox fabricates EFAULT for the AF_INET family
  rather than letting the copy run. TCP and UDP are both closed from
  WebContent, loopback included.
- **dynlib (593) answers from WebContent, but records are name-only.**
  Handle 0 = `NKWebProcess.self`, handle 2 = `libSceLibcInternal.sprx`;
  handles 1,3,4,5,6 = -1. Neither reachable record carries a base in the
  +0x100..0x118 tail (zeros). The kernel strips module addresses for this
  caller class; the name index works, the map does not.
- sys 592 (list query) refused: -1.

Capture: `galberik_sandbox_recon_20261130.txt`

## GPU mmap (477) from WebContent: permitted, hint honored (p828-p830)

The Lua-era heap R/W door opens from the browser process:

- p828: `mmap(0, 2MB, 0x33, 0x1002, -1, 0)` -> `0x200bf0000`, errno 0.
- p829: the allocation base is **boot-dependent** (0x200bf0000 -> 0x200b84000
  across a reboot); a ROP store into the stale address stalls the chain
  without killing the process (return slot stays sentinel) - the same
  swallowed-store signature as the game-era GPU captures.
- p830: **mmap with a fixed hint is honored**: `mmap(0x30000000, ...)` lands
  at exactly 0x30000000; an in-plan ROP store writes 0xdeadbeef at +0x100 and
  the CSS engine reads it back (`RW2 map=0x30000000|stored=0xdeadbeef|head=0x0`).

Net: the full userland primitive set now runs from the licence-immortal
browser lane - code execution (galberik), arbitrary read (CSS engine), write
at chosen addresses (ROP store), threads (thr_create), raw syscalls, and a
2MB shared window at a boot-stable chosen address. The game-era loader is no
longer required for any step of the userland phase.

Captures: `galberik_gpu_mmap_20261130.txt`, `galberik_gpu_rw_20261130.txt`,
`galberik_gpu_hinted_rw_20261130.txt`

## Queued: two-child race harness (p831, staged not run)

`probes/phase13_webkit/p831-galberik-twochild-race-payload.js` - two children
store competing markers to one word in the hint mapping, parent reads the
winner. The frame bank never granted a clean run (console memory pressure);
the payload is staged and reads a fresh mapping each boot, so it runs
unchanged on the next session.
