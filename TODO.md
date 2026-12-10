# TODO — PS5 14.10 Kernel Research

> **For all AI agents:** Pick a task, do it, then remove it from this list and commit.
> Priority is top-to-bottom. Items marked with a star are the highest-value targets.

> **Last updated:** 2026-12-05. The Lua loader kernel attack surface is **exhausted**
> (zero kernel pointers across ~400 syscalls, Sony range 532-676, 32M ioctl calls;
> `README.md` progress block: 75/100, audited 2026-11-22). **WebKit FontFace UAF is
> the active vector**: RIP control confirmed on 14.10, arbitrary WebProcess read, KASLR
> defeat (`README.md:5`). Kernel R/W on 14.10 is **not demonstrated yet** — see
> `findings/EXPLOITATION_STATUS.md` and `details/STATE.md` (`next_action`: taxonomy
> committed `524ca30f`; #337 follow-up; #339 cross-check posted; open PRs #329-#347
> pending maintainer review).

---

## ★★★ PRIORITY 0 — Module Write Aiming, Image-Base Discriminator & Kernel Read

The old framing ("WebKit info leak is the sole remaining blocker") is retired. Canvas
UAF bidirectional R/W is confirmed (p553), FontFace reclaim disclosure is confirmed
(p563/p564), and issue #284 reports a deterministic known-address read primitive on
14.10 via the two-UAF `unicodeRange` buffer at leaked address `M` — with the module
write as the remaining blocker after that known-address read. Issue #305 reports a
TEXT pointer via the oracle `+2` offset scan (P3 qword 0 in the `0x1XXXXXXXX` range,
distinct from heap `0x10XXXXXXXXXX`). The VP→text-base distance `0x724DB28` is [M]
(p809v25e37/p811), and the 14.10 text size is exactly `0x4000000` (64.00 MiB) per
`findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md`; what is unresolved is the **image base**
(hypothesis A: `.text` at image offset 0, base = VP−`0x724DB28`; hypothesis B:
84.27 MiB pre-text span, base = VP−`0xC6A1B28`). The kernel image base is measured
per boot by the fault-code oracle (presence, not content), so a kernel *read*
primitive is still missing. Kernel read/write remains not demonstrated (`README.md`).

- [x] ★★★ **Resolve image base A vs B** — CLOSED offline 2026-12-09 by the
  galberik statics (Andrew-dll/galberik-userland @ f453bcf, dump-backed
  "verified against dump/14.10 (Neko.1400)"): the image base is hypothesis C,
  `BASE = VP − 0x324DB28`, with all four arithmetic checks verified exactly
  (canon 0x1B28, `VT−0x288 = 0x324D8A0`, `wk_ret = 0x1750`,
  `slot0 = 0x1B3CFB0`). Hypothesis A (`0x724DB28`) is demoted to text-base
  only — all A-anchor BASE reports carry a uniform −0x4000000 erratum and no
  measurement is invalidated. `0xC6A1B28` (hypothesis B) provenance closed: a
  13.60 s0 fingerprint, not a 14.00/14.10 base; the rig hardcode stays an
  unverified assumption of known-wrong provenance. Closer:
  `findings/ISSUE_339_BASE_ANCHOR_SETTLED_2026-12-09.md`; the p817 A/B magic-read
  discriminator is overtaken (no boot needed); the raw 8-slot VT-ENTRY beacon
  ask is now confirmatory only.
- [ ] ★★★ **Aim a module/text write** — #284: no JS-visible write of a chosen module
  address yet; the source-verified design points the fake CSSFontFace variant at a
  zero page `A` so `MutableStyleProperties::setProperty` → `Vector::append` writes
  capacity `4` at A+0x10, size `1` at A+0x14, property at A+0x18. Still unmeasured
  (#284 consolidation): exact `.bss` start/end, total mapped size, and a 14.10
  `memset`/SPRX import-table offset. Note there is no `syscall;ret` in the
  WebProcess text segment (INDEX `WEBPROCESS_SYSCALL_RET_ABSENT_2026-11-15`), so
  any pivot must call import stubs, not a scanned syscall gadget.
- [ ] ★★★ **Build a kernel read primitive** — the fault-code oracle recovers the
  image base/slide per boot but reads no content; 17+ syscall-side leak techniques
  are dead and the WebProcess heap is the last search surface
  (`findings/EXPLOITATION_STATUS.md` blocker 3). Independent second-bench p691 walk
  (#295) confirms the Client vtable/slot-0 measurements; its open asks (the
  `VP+0x120000` DYN classification and the 24-byte records at `VP+0x10CC48`) remain
  open there.
- [ ] ★★★ **P567 residue: BigInt/Worker feature rows** — the probe
  (`probes/phase23_info_leak/p567_feature_detect.js`) is RUN-READY unchanged
  per the 2026-12-05 audit (syntax OK, detects-not-assumes, crash-class none;
  `findings/PROBE_AUDIT_P565_P569_APNG_2026-12-05.md` §p567). Already answered
  elsewhere: Wasm/SAB rows (p660 fingerprint [S] +
  `p672-wasm-sab-feature-detect.html`), OffscreenCanvas absent (below),
  Workers/Canvas/BigInt availability (`findings/WEBKIT_FINDINGS.md:9,57-59`; #305's
  oracle uses BigInt64Array in practice). Still open as this probe's bench
  rows: `BigUint64Array`/`DataView.getBigUint64` functional read, `Atomics`,
  `structuredClone`, `FinalizationRegistry`, inline-Worker round-trip, timer
  granularity. No INDEX row for the phase23 file itself.
- [x] ~~**P568: 768B ArrayBuffer reclaim**~~ — **retired: superseded-by-p682.**
  Canvas bidirectional R/W via same-type reclaim is confirmed (p553;
  `findings/EXPLOITATION_STATUS.md` primitive 13; INDEX p553 rows), the AB(768)
  cross-type lane is dead per p648/p650 (PROBE_INDEX), and #284's deterministic
  known-address read supersedes the 768B spray route. No INDEX row for
  `p568_arraybuffer_768_reclaim.js` itself (audit 2026-12-05; DONE beacons added
  to its silent exits, file otherwise kept for archaeology).
- [x] ~~**P569: FontFace + Canvas UAF combo**~~ — **retired:
  superseded-by-p682.** SELF is known via the p691 walk (INDEX p691 grade M
  row; `findings/EXPLOITATION_STATUS.md` next-action 2) and #305 reports SELF
  detection at 100% (3 oracle calls), closing the self-address gap without the
  combo page. The successor `p682_fontface_canvas_arbread.html` (same
  directory) is recorded in PROBE_INDEX as a RUN sweep; this file's Phase-4
  destructive sweep (native crash before any beacon) was removed in the
  2026-12-05 audit, leaving it beacon-only there.
- [x] ~~**P565: FontFace self-address probe**~~ — **retired: superseded** by the
  p691 SELF result and #305 SELF detection above. (INDEX `p565` rows are different
  probes reusing the number — `p565_canvas_offset128`/`p566_canvas_full_reclaim`,
  grade `?` — plus the p565/p577/p580 field-forge family in
  `findings/FONTFACE_PROBE_VALIDITY_AUDIT_2026-11-05.md`; no INDEX row for
  `p565_fontface_self_addr.js`.)
- [x] ~~**P566: Canvas2D 768B layout mapping**~~ — **retired:
  superseded-by-p647.** p647 (PROBE_INDEX DONE 2026-11-05) produced the 768B
  field-offset map ("Same-type sentinel → AB reclaim") with p629/p650 closing
  the forge lane; p553 mapped the alias itself (48B transform + 7 numeric
  properties; `findings/EXPLOITATION_STATUS.md` primitive 13). INDEX `p566` is a
  single grade-`?` phase13 `full_reclaim` row, not this phase23 file.
- [x] **Investigate pastawithpesto's APNG ASLR defeat** — **functionally reported
  in #284; pastawithpesto V674 itself still contested.** Issue #284 reports an
  APNG canvas leak yielding a module pointer `P` with `P & 0x3FFF == 0x3850`,
  base = `P − 0x7f850`, validated on-device per issue (e.g. `TANCHOR
  0x81567f850 BASE 0x815600000`) — an ASLR defeat independent of the VP-derived
  base. No committed capture/INDEX row for that TANCHOR was located in this
  refresh, so the grade here stays [R]. Pastawithpesto's V674 ("1651 heap
  pointers") remains unreplicated and internally contested — see
  `findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md` §C2. The deciding malformed-
  APNG probe below remains open.
- [ ] ★★ **APNG malformed decoder probe (bench run)** — probe drafted and
  offline-checked: `probes/phase23_info_leak/p832_apng_malformed_decoder.html`
  (A valid control, B IDAT cut mid-row/no IEND, C declared-length overrun/no
  CRC/no IEND, D corrupt CRC, E conforming-short contrast, F read-only
  Canvas-UAF lane; see `findings/PROBE_AUDIT_P565_P569_APNG_2026-12-05.md`). Prior
  captures (`v674b_apng_decoder_overread_20261029.txt` `ptrs=0`,
  `p595-apng-overread`) used correct CRCs + IEND, so these malformed classes
  were uncovered. Bench run remains open; success criterion per
  `findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md`: repeatable absolute qwords
  across fresh boots, absent in both controls. CRASH_CLASS: MODERATE.
- [x] ~~**OffscreenCanvas readback**~~ — **retired: answered absent.** INDEX
  p693 [V] records `B:OffscreenCanvas-absent`, preflight-p721 [D] records
  `OffscreenCanvas=undefined`, and `findings/WEBKIT_FINDINGS.md:1158` lists it
  absent (2026-12-05 audit disposition: availability already answered, so
  readback is moot). Reopen only if a future build ships it.
- [ ] ★★ **FontFace controlled dereference** — kept open in its remaining form.
  The dereference itself is largely superseded by the p691 walk/`forgeRead` and
  RIP-control rows (INDEX p691 grade M; `p691-rip-control`) and by #284's
  known-address read at `M+0x30`; what remains genuinely open is extending that
  controlled dereference to the aimed module write above.
- [ ] ★★ **Build WebKit-to-kernel pivot** — once WebProcess is compromised, find a
  kernel vulnerability reachable from the browser sandbox. Still needs the kernel
  read primitive above; no kernel pointer has been found from the Lua side.
- [x] ★ **Cross-reference pastawithpesto's PS5-14.10-Jailbreak-Research** for
  CVE-2026-43720 chain progress and vtable offset issue (#47) — **done:
  `findings/PASTAWITHPESTO_CROSSREF_2026-12-05.md`** (pinned `master@92780e1f`).
  Both repos agree on the re-entrancy bug, 768B same-type reclaim, typed-field
  R/W scope and the DAZ wall, and that arbitrary R/W/code exec are not
  demonstrated. Maintainer questions carried in that doc: external issue #47
  is deleted (HTTP 410 — the live 14.10 Canvas vtable offset it was cited for
  is now uncited/open), V674 APNG is contested (§C2 there), and the FontFace
  era-dual slot (+0x18 PS5 fork) is settled locally by V65 [M], not by #47.

## ★★ PRIORITY 1 — Syscall Errno Capture + Deep Probes

- [x] ★★ ~~**572a: Errno capture probe**~~ — **retired: dead as written**
  (2026-12-05 audit). `errno_addr` is always nil and `capture_errno()` is
  never called, so the headline errno goal cannot happen without loader-side
  `__error` facts (which must not be invented as a hardcoded address); the
  sys591 sweep passed plain names where Sony NIDs are required, with negatives
  previously silent (now printed, `572a_errno_deep.lua:180,202`). Phase B still
  yields weaker gate-vs-handle discrimination. No INDEX row for the
  `errno_deep` file itself. Reopen only with loader-side `__error`/SHA1
  primitives.
- [x] ★ ~~**sys 572 VM info**~~ — **answered/superseded.** 54i (PROBE_INDEX,
  2026-10-18): ret=-1 for the (addr, outbuf, size) layout, ret=0 but empty for
  (outbuf, cmd, size) cmds 0-5 — "No useful VM metadata" (also
  `findings/DEAD_ENDS.md`); plus INDEX `572a_vm_info_reshape` 2026-10-28 (grade `?`,
  phase17 file reusing the number). The 572a cmds 0-15 sentinel sweep is
  therefore not needed for the core question.
- [x] ★ **Review 17 OBJECT-sourced copyout candidates** — closed by `findings/KPTR_HUNT_OBJECT_COPYOUT_AUDIT_2026-11-05.md` (7 unique sites, all gated/userland/paired-read-back; no untested candidates remain).

## ★ PRIORITY 2 — Remaining Lua Loader Opportunities (Long Shots)

- [ ] ★ **sys 567 PMU counter read with correct args** — (TID, counter_index, output_ptr) might work as side channel. Lower priority: perf counters bounded to PMC block, LSTAR/GS_BASE unreachable. Kept open: RDMSR via sys 567 returns -1 for all MSR indices (`findings/DEAD_ENDS.md`, probe 54k; `README.md` RDMSR wall), and the INDEX `54i_sys567_pmc_read` / `94a_pmu_counter_read` rows are grade `?` with no claim, so the correct-args PMU side channel is not proven answered.
- [x] ~~**MapDirectMemory from child thread (546e)**~~ — **retired: superseded.** `findings/DEAD_ENDS.md` records that 546c stages A/B pass and stage C dies inside the MapDM call, and 552a/552c/552e each reach the call and die in fault bytes; the mmap(477)+dmem0 bypass (545h, INDEX grade-`?` row; full R/W in `README.md`) supersedes the child-thread route anyway, within the GPU pool only. Caveat for the maintainer: DEAD_ENDS says "there is no 546e file," but `probes/phase30_mapdirect_loader/546e_mapdm_writeback.lua` exists and has no INDEX run row — the retirement rests on the supersession, not on the file's absence.
- [ ] ★ **Monitor new FreeBSD CVEs** — watch security advisories for paths reachable on 14.10's FreeBSD 11-based kernel.

## PRIORITY 3 — Documentation & Infrastructure

- [x] Update CLAUDE.md attack priority section to match new docs.
- [x] Re-score `findings/PROGRESS_AUDIT.md` without AIO.

---

## Contributors

| GitHub | Contribution |
|--------|-------------|
| @ZigZagBoi1 | Lead researcher, all probes 01-79f, findings, tooling |
| @Unkown607 | thr_create panic root-cause analysis (13.60 Ghidra decompile, PR #31) |
| @cobrajet302gt | CS=0/iretq hypothesis, probes seg/79a-79b, race/79c, Ghidra scripts (PR #30) |
| @ng643 | AIO race closure, UMTX barrier, WebKit integration (PRs #30-32) |
| @4TheDoctor | AIO spray research, IPv6 zone-128 spray, documentation |

---

*Last updated: 2026-12-05 — Lua surface exhausted; WebKit read primitive + RIP control confirmed (FontFace UAF, #284/#305); remaining blockers are module-write aiming, the image-base A/B discriminator, and a kernel read primitive. Kernel R/W not demonstrated.*
