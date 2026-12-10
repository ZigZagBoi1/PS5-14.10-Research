<div align="center">

# PS5 Firmware 14.00 to 14.23 Jailbreak Research

**Open, evidence-graded research toward a tethered PlayStation 5 jailbreak on firmware 14.00 to 14.23.**

WebKit userland exploitation, kernel attack-surface analysis, and a reproducible probe-and-evidence workflow.

[![Firmware](https://img.shields.io/badge/firmware-14.00--14.23-00439C)](findings/state/STATE.md)
[![Milestone](https://img.shields.io/badge/milestone-~90%25-brightgreen)](findings/PROGRESS_AUDIT.md)
[![Code exec](https://img.shields.io/badge/code%20exec-proven%20on%20retail%2014.00-brightgreen)](findings/state/STATUS.md)
[![Kernel R/W](https://img.shields.io/badge/kernel%20R%2FW-in%20active%20development-orange)](findings/PROGRESS_AUDIT.md)
[![Offline tests](https://img.shields.io/badge/offline%20tests-passing-brightgreen)](tools/verify_offline.py)

</div>

---

## The drop

I am sharing **everything**. Every proven primitive, every confirmed bug, every dead end, and every byte of analysis that took three weeks of roughly 20 to 30 hours each to produce. No other modder opens the gates like this, because doing so lets anyone build their own jailbreak instead of waiting to be handed one. That is the point. This is for the community.

There are **no copyrighted Sony firmware or kernel dumps here** (that is Sony's, not mine). What is here is all of the analysis, the decompilations, the offsets, the chain code, and the exact steps. With the right tools and your own legally obtained dump you can reproduce every measurement and fill in anything this repo has not already calibrated. It is all open source, so if you think any of it is bluster, clone it and verify.

> ### A note from the author
>
> As I come close to wrapping up my work on V14.xx, I've decided to publicly share EVERYTHING, including every single kernel bug I found / am ready to share.
>
> I am still working on a JB, but with the mix of usage limits and lack of time, I am just not making fast enough progress to keep up :{
>
> Anyways, for all you vibecoders out there, the repo now holds some of the most powerful information you'd ever need to make your own JB and/or PR and help me :D
>
> Thanks to @🌠Testers for the weeks of testing done over the month or so this server has been up :Dance:
>
> Any worse case, Jordan will release something. I just wouldn't rely on him. Make your own JB :P Add the features YOU want, not what others give you.
>
> Grind doesn't stop though, just sharing it all since people so desperately wanna steal my work with zero credit...

---

## What is in this drop

Legend: **[PROVEN]** demonstrated on a real console, **[ANALYSIS]** designed or decompiled but not yet run on hardware, **[REPORTED]** asserted in notes or external, **[CLOSED]** tested and ruled out.

### Proven on retail hardware

- **[PROVEN] WebKit code execution on retail 14.00.** The chain fired six separate times in one 15 minute window with real `getpid` verdicts (PIDs 91, 92, 175, 79, 80, 157). See [`findings/state/STATUS.md`](findings/state/STATUS.md).
- **[PROVEN] Forged-vtable RIP control on 14.00.** A six-part plant walks oracle to client to self to vtable and returns cleanly through an attacker-planted `CSSFontFaceSet` client vtable slot. 16 clean controlled returns banked, survival jumps from roughly 8% walk-only to roughly 50% with the plant. See [`findings/state/STATE.md`](findings/state/STATE.md).
- **[PROVEN] In-process arbitrary read on 14.00** via the CSS style-read oracle, used to read live function pointers out of `.data.rel.ro` vtables.
- **[PROVEN] Real syscalls executing from the ROP chain on 14.00:** `shm_open(SHM_ANON)`, `mmap(RW)`, `mmap(PROT_RWX)`, `socket(AF_INET, SOCK_DGRAM)`, `sendto` (confirmed by actual UDP exfil data), `nanosleep`, and a PS5 notification request, all driven from the chain.
- **[PROVEN] KRECON on retail 14.10.** Read-only recon through the ROP pivot read the kernel build string straight out of kernel memory: `r230171/releases/14.10 Sep 28 2026 02:18:33`, with zero kernel R/W used. See [`findings/state/KRECON-14.10-RESULTS.md`](findings/state/KRECON-14.10-RESULTS.md).
- **[PROVEN] Worker-thread hijack for concurrency on 14.00** without `thr_new`: pre-sandbox Worker threads are located and their saved return address is redirected to run a ROP chain on `postMessage`.
- **[PROVEN] Deterministic ~4 KB heap reclaim at a known address** on the 14.00 bench, giving an in-bounds fake `CSSFontFaceSet`.
- **[PROVEN] FontFace UAF foothold:** a 192-byte `ArrayBuffer` reclaims the freed `CSSFontFace`; the engine writes two live heap pointers at `+0x58` and `+0x68` that script reads back. 100% reclaim on a known-good 14.10 board across 10 boots.

### The exploit chain, shipped as runnable code

- The complete WebKit to userland chain lives in [`exploit/`](exploit/): the FontFace UAF and userland arbitrary read/write in [`exploit/webkit/arw.js`](exploit/webkit/arw.js), the native-call dispatch in [`exploit/native/call.js`](exploit/native/call.js), the ROP builder in [`exploit/native/rop.js`](exploit/native/rop.js), the staging allocator in [`exploit/native/arena.js`](exploit/native/arena.js), recon and probes in `boot.js`, `kprobe.js`, `krecon.js`, and the post-exploitation kernel payload in `kernel.js`.
- **Per-firmware WebKit gadget offsets, already calibrated** for 13.60, 14.00, and 14.10, with matching heap-geometry calibration files. The loader auto-selects by firmware. Adding a new firmware is one offsets file plus one calibration file.

### The kernel bug arsenal

- **[ANALYSIS] IPMI H5 double-free (lead target):** a disconnect versus connect race over syscall 622 frees a `ConnectRequest` while the connecting thread still holds a raw pointer to it. Neither command checks an auth ID. Full struct layout, zones, and a reclaim plan are in [`findings/kernel/ipmi_h5_exploitation_plan.md`](findings/kernel/ipmi_h5_exploitation_plan.md).
- **[ANALYSIS] AIO P9-2 race:** `aio_submit_cmd` (669) tears down a re-looked-up AIO group on its error path without a null or state check. See [`findings/kernel/aio_deep_analysis.md`](findings/kernel/aio_deep_analysis.md).
- **[ANALYSIS] sysctl OID kind-flip kernel R/W delivery:** flip one `oid_kind` byte to make a read-only OID writable, then redirect `oid_arg1`. A clean R/W mechanism waiting on a corruption primitive. See [`findings/kernel/sysctl_oid_krw_technique.md`](findings/kernel/sysctl_oid_krw_technique.md).
- **[CLOSED] honest negative results too:** the AIO 662 "double-free" was shown to be a double-STATUS, the Relapse `aio_multi_wait` race is lock-closed on 14.00, and 12+ FreeBSD CVEs were assessed and found blocked, dead, or unreachable. 80+ dead ends are documented with root causes so you do not waste weeks re-walking them.

### The raw corpus

- **4,050 probe files** in [`probes/`](probes/): 3,544 Lua, 402 HTML, and 97 JavaScript scripts that ran live against the console, grouped by phase.
- **417 decompiled kernel functions** in [`details/kernel-decomp/`](details/kernel-decomp/): 145 ioctl handlers, 130 IPMI handlers, and 70 syscall functions.
- **5,927 capture files** in [`details/`](details/), including 71 live beacon logs and the durable event history.
- **420+ findings documents** in [`findings/`](findings/) (369 top-level plus 52 dedicated kernel-analysis docs), each graded `[M]` measured, `[R]` reported, or `[I]` inferred.
- An **offline test suite** (`python tools/verify_offline.py`) that checks the tooling and offset data with no console attached.

### Hardware research

- **[PROVEN] A working PS5 USB gadget** (Raspberry Pi Zero W) enumerates a DualSense clone on the console using a real captured 289-byte HID report descriptor.
- **[ANALYSIS] Decompiled HID and USB driver dispatch** (`/dev/hid`, bluetooth HID, usb, usbc, usbdev), with `/dev/hid` and `/dev/usbctl` confirmed reachable from the WebKit sandbox on 14.10.
- Honest scope: no PSVR, DualSense, or PS Link vulnerability is yet a working exploit. These are real R&D leads and negative results, documented as such.

## How you build your own from here

Everything above is yours to clone, read, run offline, and extend. The one thing this repo cannot hand you is a copyrighted firmware image. To derive offsets for a firmware or subsystem that is not already calibrated here, bring your **own** legally obtained dump and reverse-engineering tools and follow the documented steps.

1. Clone, run `python tools/verify_offline.py`, and read [`findings/state/STATE.md`](findings/state/STATE.md) then [`findings/INDEX.md`](findings/INDEX.md).
2. Start in the code at [`exploit/webkit/arw.js`](exploit/webkit/arw.js), then `native/call.js`, `rop.js`, and `kernel.js`.
3. Pick your kernel path from [`findings/kernel/`](findings/kernel/) and the 417 decompilations backing it.
4. Serve to your console on your LAN with `python exploit/host/host.py` and iterate.

> [!IMPORTANT]
> **Honest status.** Code execution and live native syscalls are proven on retail 14.00, and read-only kernel recon is proven on 14.10. **Kernel read/write is in active development and is not yet verified end to end on any retail firmware.** KASLR is not yet solved on retail 14.00 (the AF_ROUTE stack leak was patched in Sony build r229834). The `kernel.js` payload is built from firmware diffing and bench work, not from a demonstrated retail kernel R/W. This is a research record and a head start, not a one-click jailbreak. A successful chain would be tethered only, because Secure Boot prevents persistence.

## Repository layout

| Path | Contents |
|------|----------|
| [`exploit/`](exploit/) | The exploit chain: `webkit/` (UAF to userland R/W), `native/` (ROP, native calls, kernel payload), `firmware/` (per-version offsets and calibration), `poc/`, `host/` (local-LAN serving). |
| [`probes/`](probes/) | Every probe script, grouped by type. Start at [`probes/INDEX.md`](probes/INDEX.md). |
| [`findings/`](findings/) | All written findings and audits. Start at [`findings/INDEX.md`](findings/INDEX.md); kernel analysis in [`findings/kernel/`](findings/kernel/); live project state in [`findings/state/`](findings/state/). |
| [`details/`](details/) | Raw dumped console data: result captures by type, `kernel-decomp/` decompilations, scrubbed `console-logs/`. |
| [`tools/`](tools/), [`tests/`](tests/) | Offline analysis and the verification harness. |

A fuller explanation of the workflow and conventions is in [`CLAUDE.md`](CLAUDE.md).

## Research progress

<!-- RESEARCH_PROGRESS:START -->
## Research progress

[![14.10 evidence-weighted milestone estimate: 90/100](findings/images/research_progress.svg)](findings/PROGRESS_AUDIT.md)

**90/100 (~90%) on a subjective, evidence-weighted milestone rubric.** This is not a measured percentage of unknown exploit work, time remaining, or probability of success. **Kernel read/write is in active development on 14.10, not yet verified end to end on device.** Hypervisor bypass is excluded from this score.

| Milestone | Points earned / weight |
|---|---:|
| 14.10 research environment | 10/10 |
| Probe tooling and captured evidence | 10/10 |
| Target characterization | 15/15 |
| Kernel attack surface mapping | 10/10 |
| WebKit / JSC attack vector | 10/10 |
| Exploit infrastructure | 5/5 |
| Userland code execution / ROP toward syscall past CFI | 12/12 |
| Validated 14.10 kernel vulnerability | 8/10 |
| Demonstrated 14.10 kernel read/write | 6/10 |
| Repeatable complete kernel exploit | 4/8 |

Audited 2026-12-10. [Evidence and counting rules](findings/PROGRESS_AUDIT.md) · [Machine-readable rubric](findings/progress.json) · [Website](https://marwanmohamed.ca/researchps5#research-progress)

**Honesty note:** This is a self-assessed research milestone, not a probability of success. Kernel read/write is not yet verified end to end on a retail 14.10 console. 13.60 artifacts do not by themselves establish 14.10 exploitability.
<!-- RESEARCH_PROGRESS:END -->

## Support

If this work helps you, or you just want to fuel the grind (consoles, hardware, VPS, and the very expensive AI subscriptions this research runs on), you can chip in here:

**[Support on PayPal](https://www.paypal.me/SalwanStudios)**

## Contributing

Independent replication is the most valuable contribution. Please:

- bring **evidence**, a probe and the console capture it produced, and grade it (`[M]` measured, `[R]` reported, `[I]` inferred);
- keep contributions **scrubbed** of IPs, MACs, URLs, console identifiers, keys, and personal data (see the checklist in [`CLAUDE.md`](CLAUDE.md));
- keep the offline suite green (`python tools/verify_offline.py`).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

## Scope, safety and legal

This is **defensive and educational security research** into the PlayStation 5 platform: vulnerability analysis, reverse engineering, and exploit development for interoperability and homebrew, on the researcher's own consoles on an isolated LAN.

- No piracy, no DRM circumvention for copyright infringement, and nothing that targets other people's consoles or online services.
- A successful chain is **tethered only**, because Secure Boot prevents persistence.
- Use at your own risk. Modifying your console can brick it and voids warranties.

## Credits

Built on the work of the wider PS5 research scene. The userland code-execution technique and several offsets derive from public scene research (notably galberik's userland work); the implementation here is independent, and third-party-derived techniques keep their attribution in the relevant files. Thanks to every tester and contributor who ran a bench or a replication over the weeks this has been public.
