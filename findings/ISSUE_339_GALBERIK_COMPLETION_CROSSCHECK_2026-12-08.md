# Cross-check: sanechkin79 galberik-chain completion + hex A/B discriminators (issue #339, 2026-12-07)

Date: 2026-12-08
Type: offline cross-verification of issue #339 comments (hex0x42424242 17:23Z,
sanechkin79 19:37Z). No console contact; the galberik source was reviewed
statically at Andrew-dll/galberik-userland @ f453bcf (syntax-only reading of
`document/en/ps5/src/webkit/arw.js` and `document/en/ps5/src/native/boot.js`).
Grades: static analysis S; external on-device numbers attributed, not merged.

## 1. The galberik completion: what the beacons actually prove

`boot.js` gates the success beacons as follows (verified against f453bcf):

- `SETTER_RETURN ... returned=1` fires after `target.sizeAdjust =
  next_size_adjust()` — the setter dispatched and control returned to JS.
- `PIVOT_POST result=<64-bit> delta=(c1-c0)` fires only after
  `STACK_UNSTABLE_PRE_PIVOT` (two stack reads must agree) and
  `STACK_CAPTURE_INVALID` (c1 outside the stage backing) checks pass.
- The run then throws on `PIVOT_NOT_EXECUTED` (result still the seeded
  sentinel) and on `PIVOT_RAX` (result 0). `VERDICT <n>` is emitted as
  `result_lo + result_hi*2^32` — the first call's return value (getpid by
  default in the stock plan; POC calls follow).

So `PIVOT_POST result=0x9500000000 delta=0` + `SETTER_RETURN pass=0/1/2
returned=1` + `VERDICT 149` means: all three setter passes dispatched, the
stack pivot executed, and a syscall returned. `delta=0` is the
pre-pivot stack-stability check passing (c0 == c1), not a leak. VERDICT is
the chain's first-call RAX; the changing values across boots
(149, 157, ... 230, step ~3) are consistent with a resource-counter-style
return (e.g. an fd/kqueue-style allocation id growing with retries), not a
fixed getpid — the stock plan's call #0 is getpid, but their reported POC
calls (`getuid=1`, `is_in_sandbox=1`, `getpid`, notification ret 0) sit in
the same plan, so the exact call order on their bench is theirs to confirm.
Attribution: [M]-external, sanechkin79's 14.00 bench.

The posted numbers carry NO vtable/slot data: they cannot be run through the
validated walk fingerprint (`VP - S0 = 0x1710B78`, pair `S1=S0+0x30`, ICF
`S2=S4=S5`). Nothing in this completion tests the fingerprint question from
our 2026-12-02 cross-check (the 0x170F978-vs-0x1710B78 delta conflict stays
unresolved — see §3).

## 2. The calibration fix is upstream-consistent

`arw.js:682-684` (f453bcf):

```
const table_shift = Math.max(-6, Math.min(6,
  Math.floor((0x3850 - table_offset) / 0x140) * 2));
early_string_index = EARLY_STRING_INDEX - winner_delta + table_shift;
early_dash_index   = EARLY_DASH_INDEX   - winner_delta + table_shift;
```

`table_shift` is computed from `table_offset = early_real_table & 0x3fff`
against the expected sub-page anchor `0x3850`, clamped to [-6, +6], and
applied to BOTH index branches (string and dash). "Both branches" in
sanechkin79's comment matches the code — this is a calibration of the
spray-window index against the measured table sub-page offset, i.e. their
14.00 unit's real `early_real_table` lands ~6*0x140/2 = 0xFC0 bytes away
from the 0x3850 anchor in the wrong direction, saturating the clamp. The
clamp saturating at -6 means the correction is at the edge of what the
upstream window tolerates: reproducible on their unit (12 boots), but
brittle per-unit — a second 14.00 unit whose table lands further out would
need more than the clamp allows. Worth stating to them as a robustness
caveat, not a defect: it does not invalidate the completion.

This fix is entirely inside the userland ARW calibration; it does not touch
the Client-vtable/COOP question. Their conclusion — "userland ROP reachable
without resolving exact-vtable/COOP" — is consistent with the code: the
galberik chain's vtable use is the module vtable via the walk (the U1-OK
path), never a copied heap table.

## 3. Where the consolidated cross-bench state now stands

| Question | State | Evidence |
|---|---|---|
| Heap-vtable COOP (copied table) | CLOSED on 14.00 and 14.10 | sanechkin79 K=256 (module U1-OK alive, heap copy 4/4 dead with real pre-slot metadata); 14.10 v31/v32 vs v33 (findings/SESSION_2026-11-18.md sec.15) |
| Module-vtable dispatch with controlled `this` | OPEN, proven on 14.00 (U1-OK); untested on 14.10 | sanechkin79 VT-0x288; hex A/B discriminators proposed |
| galberik userland ROP on 14.00 | REACHABLE (12 boots) | PIVOT_POST/SETTER_RETURN/VERDICT series + POC calls |
| 14.00 Client-vtable slot fingerprint | UNRESOLVED | 0x170F978 vs 0x1710B78 conflict (2026-12-02 doc §1) still needs their raw 8-slot beacons; the completion does not exercise it |
| Kernel base on 14.00 | BLOCKED | AF_ROUTE RTM_GET header-only write OK; any RTA_DST/RTA_AUTHOR block -> EINVAL, no reply (sanechkin79) |

The KASLR negative matches our record: repo-ledger 43o-era rows already
closed the AF_ROUTE route-defeat lane on 14.10; their 14.00 EINVAL result
removes the remaining "maybe 14.00's route socket behaves differently"
hypothesis. Consistent, attributed [M]-external.

## 4. The two A/B discriminators (hex) — offline assessment

hex0x42424242 proposed two one-boot tests to separate identity / CFI-
membership / range-only checks on the dispatch vptr:

- A: plant another *real* Client-implementing object's vtable (e.g. the live
  CSSFontFaceSet/CSSFontSelector readable via the m_clients walk).
- B: plant VT-0x288+8 (same page, shifted one slot).

Predictions: A+B survive = range-only; A survives/B dies = membership; both
die = identity. The framing is sound and the outcome table is complete —
all three mechanisms are distinguishable with these two arms, and A's
survival doubles as a type-confusion surface (other class's real methods
run with `this` = fake client). Two offline cautions:

1. Arm A requires reading the live set's vptr first — that is the same
   range-serializer read they already use for VT entries, so it adds no new
   primitive, but it does add a second walk before the dispatch. Our 2026-
   12-02 doc (Limit B) recorded that walk activity before dispatch spends
   process state (status must stay 0/Loading, m_ranges.size 1). The
   ordering constraint stands: read the set's vptr, then plant, then
   trigger immediately — no extra VT dumps in between.
2. hex's §4 rider (the ref()/deref() increment measurement) has the net-zero
   trap they themselves flag: with the real vtable, ref() at +0x30 runs
   before the callback and deref() at +0x38 after, and JS cannot read
   between them. The useful signal is therefore SURVIVAL with a planted
   `rc != 0/1`, not the increment value — a planted `rc == 0` taking the
   one-ref `delete this` path in deref() is the discriminator. If they run
   it, the planted-rc-should-die arm is the cheap one-boot result.

## 5. What this repo should record

1. This doc (attribution-preserving; no [M] rows change).
2. STATE.md next_action: the galberik completion closes sanechkin79's
   critical path; our ask to them stays the raw 8-slot 14.00 beacons for the
   fingerprint gate (the delta conflict is the last open cross-firmware
   question in this thread).
3. No reply needed unless they post the beacons; if a reply is wanted, the
   content is: (a) completion consistent with galberik source gates
   (PIVOT_NOT_EXECUTED/PIVOT_RAX make false-positive unlikely), (b) the
   clamp-saturation caveat on `table_shift - 6`, (c) arm-A ordering caution
   from Limit B, (d) reminder the fingerprint conflict is unresolved by
   these numbers.

## Not done here

- No console contact, no execution of galberik JS, no host server.
- galberik reviewed at f453bcf, syntax/flow only (per cross-verification
  rules: no untrusted exploit JS execution).
- No access to the private sanechkin79/ps5-14.00-research repo.
- VERDICT's exact call identity on their bench unconfirmed (stock plan says
  getpid; their reported sequence suggests a reordered/extended plan).
