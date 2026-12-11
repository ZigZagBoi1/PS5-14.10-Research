# POC 03 - On-device userland RIP control via forged-vtable dispatch (PS5 14.10)

## Summary

On retail PS5 firmware 14.10, a use-after-free on WebKit's `CSSFontFace` is reclaimed
by an attacker-controlled buffer and a forged vtable is dispatched through the
WebContent (WebProcess) renderer, redirecting the instruction pointer to an
attacker-chosen value. The pointer walk that feeds the redirect has been reproduced
on a second retail 14.10 board; the controlled redirect itself is a collaborator-bench
result whose raw capture is not committed here (graded [R] below). This is userland
RIP control only; it is not kernel read/write and not a full exploit chain.

## What it proves

- The `CSSFontFace` UAF triggers and the freed 192-byte object is reclaimed by a
  sprayed `ArrayBuffer` on benches that have the reclaim window. [M]
- A forged vtable reached through the reclaimed object causes a controlled
  instruction-pointer redirect inside WebContent (the `fontStateChanged` virtual
  call at vtable slot `+0x18` fires on an attacker-supplied address). [R]
- The per-boot leak-and-walk that supplies the real `WebProcess` vtable pointer
  (`SELF → L1 → FO → VP`) runs end to end, with the resulting slot deltas invariant
  across boots and reproduced on a second retail 14.10 board. [M] locally / [R] for
  the second board.

## What this does NOT prove

Per `findings/PROGRESS_AUDIT.md`, the following are **not** demonstrated and are not
claimed here:

- No kernel read. No kernel write. No controlled kernel memory corruption.
  (`PROGRESS_AUDIT.md` "Demonstrated 14.10 kernel read/write" = 0/10.)
- No full exploit chain end to end; no repeatable fresh-session run, no success/
  failure denominator, no recovery record. ("Repeatable complete kernel exploit"
  carries only in-progress credit.)
- RIP control is not yet upgraded to arbitrary code execution: landing the redirect
  on a useful absolute virtual address is blocked on the **text-base landing
  mechanism** (the absolute per-boot WebProcess `.text` base is not solved; only the
  vtable RVA relative to it is measured). See `findings/EXPLOITATION_STATUS.md`.
- The RIP-control-with-`0x41414141` result (V65) is attributed to a collaborator's
  bench; its raw capture is not committed in this repo, so it is graded [R] here even
  though `findings/PROGRESS_AUDIT.md` credits the milestone.

## Method & tools

- Target: retail PS5, firmware 14.10, WebKit 605.1.15 / Safari 17.0 fork, reached
  through the User's Guide / WebContent lane (no game licence).
- Vulnerability: `CSSFontFace::setStatus()` → `iterateClients()` iterates
  `m_clients` (a `WeakHashSet`) with no `contains()` guard and makes a virtual call
  (`fontStateChanged`) on each client after the object is freed. All three upstream
  FontFace UAF fixes are absent from this WebKit build.
- Primitive construction: free the `CSSFontFace`, reclaim its 192-byte slot with a
  sprayed `ArrayBuffer`, forge the `WeakHashSet` → `WeakPtrImpl` → fake client →
  fake vtable chain so the virtual dispatch lands on a chosen address.
- Per-boot addressing: a 4-read walk leaks the live `WebProcess` vtable pointer
  (`VP`) and derives the vtable RVA, measured against the leaked slot deltas.
- Capture: HTTP beacons from the probe HTML, logged server-side with timestamps and
  a per-session UID.

## Steps to reproduce

1. Serve the probe to a reclaim-capable 14.10 bench (reclaim is per-boot; a boot that
   reclaims does so reproducibly - see the console-specific warning below).
2. Create a `FontFace`, add it, register the load promise (`void A.loaded`), then
   free it inside a `then` getter and immediately spray 192-byte `ArrayBuffer`s to
   reclaim the slot. (Sequence in `findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md`
   §8.)
3. Forge the chain in the reclaiming buffer per the canonical geometry in
   `findings/V88_FORGE_GEOMETRY_RECONCILIATION.md` §3 (refcount `2` at `+0x00`,
   `+0x58` → impl, `+0x68` preserved/`0`).
4. Run the per-boot walk (`p691`) to leak `VP` and compute the live vtable RVA.
5. Fill the forged vtable slot(s); observe the controlled RIP redirect (slot `+0x18`
   fires) via the crash/beacon output.

## Evidence

- `findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md` - source-level chain; Layout A
  confirmed on-device, `fontStateChanged` at vtable `+0x18` (slot 3), V65 single-slot
  poison producing controlled crash with `0x41414141`; 5-dereference walk from
  reclaimed buffer to RIP. [R] (collaborator bench; raw capture not committed here)
- `findings/V88_FORGE_GEOMETRY_RECONCILIATION.md` - canonical single-lane forge
  geometry reconciled against on-device measurements (`+0x58`/`+0x68` are live heap
  pointers; `WeakPtrImpl.m_ptr` at `+0x10` on the 14.10 checking build). [M]
- `findings/FONTFACE_RECLAIM_LEAK_14_10.md` - on-device reclaim and the `+0x58`/
  `+0x68` live-pointer disclosure the geometry rests on. [M]
- `details/phase13_webkit/p691_walk_forge_fixed_20261109_235425.txt` /
  `.log` - the per-boot `SELF → L1 → FO → VP` walk capture. [M]
- `details/phase13_webkit/p818_base_constant_20261130.txt` and
  `findings/WEBCONTENT_PRIMITIVE_TRANSFER_2026-11-30.md` - per-boot
  `BASE = VP − 0x324DB28` page-aligned across three boots; header page not readable
  (exec-only first page). [M]
- `findings/ISSUE_295_1410_P691_WALK_CROSSCHECK_2026-12-05.md` - second-retail-board
  p691 walk reproduction; slot-delta family and offset-to-top `−32` agree with
  committed 14.10/14.00 evidence. [R] (second board; body capture `df9aa1c9` not
  committed, so not merged to local [M])
- `findings/P691_RIP2_SLOT_PORTABILITY_FIX_2026-11-25.md` - slot-fill harness fix;
  default safe slot vs explicit per-slot `0x41414141` poison. [M] (offline tooling)
- `findings/EXPLOITATION_STATUS.md` - states the open blocker is the absolute
  per-boot text base (RVA measured [M]; base pending magic-bearing fresh-boot
  captures). [M]/[I]
- `findings/PROGRESS_AUDIT.md` - scores "Userland code execution / ROP toward syscall
  past CFI" and records that kernel R/W and a complete chain are unproven. [I]
  (editorial audit)

## Scope & limits

- 14.10 only. 14.00 uses a different `WeakPtrImpl` layout (`m_ptr` at `+0x08`,
  Release/NDEBUG) per `findings/FONTFACE_WEAKHASHSET_LAYOUT_1400.md`; do not transfer
  the 14.10 forge geometry to 14.00.
- Reclaim is console/boot-specific: some 14.10 benches never reclaim the freed
  `CSSFontFace` (0/9 observed on one board); forge experiments require a
  reclaim-capable boot.
- The `VP−s0 = 0x1710B78` figure is a VP-relative delta, not a module RVA (see the
  wording correction in `ISSUE_295_...`).
- RIP control establishes the WebContent dispatch path only. Turning it into code
  execution, and from there into any kernel interaction, is not done.
