# galberik-userland cross-verification

**Date:** 2026-11-29

**Tracking issue:** #334

**Method:** static comparison only; no exploit JavaScript, host server, payload, firmware download, or console run

## Pinned sources

| Source | Pin | Role |
|---|---|---|
| `Andrew-dll/galberik-userland` | [`3fa81784038cde01a241e3de909d74da77b2a0e7`](https://github.com/Andrew-dll/galberik-userland/tree/3fa81784038cde01a241e3de909d74da77b2a0e7) | External implementation and claims |
| `jsrkamal2002/PS5-14.10-Research` | [`f66baea9`](https://github.com/jsrkamal2002/PS5-14.10-Research/tree/f66baea9) | Local measured evidence and source analysis |

Evidence grades follow `CONTRIBUTING.md`: **[M]** measured on device, **[I]** inferred, **[S]** source-derived, **[R]** referenced from an external source.

## Bottom line

The external design agrees with our measured FontFace UAF, 192-byte reclaim, CSS-serialization read, and real-module-vtable requirements. It is **not** a locally corroborated 14.10 end-to-end chain. Exact 14.10 calibration, the packed self-read, callback geometry, and returning `getpid`/notification ROP remain external attestations or source-level inference.

Two 14.10 addresses are numerically corroborated after converting the external executable-LOAD-relative coordinates to our image-relative coordinates. Copying that WebKit table to 14.00 conflicts with our measured 14.00 boundary geometry.

An external 14.00 console datapoint (sanechkin79, [external issue #4](https://github.com/Andrew-dll/galberik-userland/issues/4)) now covers 14.00 calibration and the native chain on that unit; 14.10 remains unverified and the binary-identity/boundary conflict is unresolved.

A later external follow-up reports that the 14.00 binary hash, build ID, and `PT_LOAD` map cannot be recovered from that unit's userland: the module's first page is execute-only. The boundary conflict therefore stays unresolved, and the artifact ask now falls to a 14.00 image in our own corpus or a kernel-side read on a unit where XOM can be bypassed.

## Agreements with local evidence

| External claim or design | Local evidence | Grade |
|---|---|---|
| `FontFaceSet::load()` keeps non-owning `CSSFontFace` references across synchronous then-getter reentrancy; fix changes `reference_wrapper` to `Ref` | `findings/UPSTREAM_FONTFACE_UAF_ANALYSIS_2026-10-31.md:24-49` | [S] + [R] |
| 192-byte `ArrayBuffer` reclaim; reclaimed face selected using engine-written `+0x58` / `+0x68` pointers | `findings/FONTFACE_RECLAIM_LEAK_14_10.md:44-61`; `details/p816v2_diagnostic_results.md:8-24` | [M] + [R] |
| JS-created face plus CSS-rule face, `face.loaded`, `FontFace.prototype.then` getter, rule removal, forced layout, in-getter spray | `probes/phase13_webkit/p563-fontface-reclaim-leak.html:29-60` | [M] + [R] |
| Forged CSS property graph redirects serialization to an attacker-chosen address; CSS escapes decode back to bytes | `probes/phase13_webkit/p691-walk-forge-fixed.html:151-176,383-438`; `details/phase13_webkit/p691_walk_forge_fixed_20261109_235425.txt:40-68,174-191` | [M] + [R] |
| Callback plant must use a real module-resident vtable; heap-resident counterfeit vtables failed locally | `findings/SESSION_2026-11-18.md:290-302` | [M] + [R] |
| `getpid` syscall `0x14` and four-argument `sceKernelSendNotificationRequest` shape | `findings/KERNEL_INDEXED_LOAD_CENSUS_14_10.md:52`; `tools/pup14/network/sdk_main.c:15-21` | [S] + [R] |

These agreements validate the research direction, not the external chain's exact offsets, heap calibration, or end-to-end execution.

## Offset-origin normalization

The external `wk_*` values are consumed relative to an executable-LOAD base. Our p809/p811 values are image-relative. The difference is `0x4000000` for the two anchors that can be compared directly:

| Anchor | External text-relative | Add bias | Local image-relative | Result |
|---|---:|---:|---:|---|
| FontFace Client VP (`wk_client_ap`) | `0x324DB28` | `0x4000000` | `0x724DB28` | numeric match |
| Common stub (`wk_ret`) | `0x1750` | `0x4000000` | `0x4001750` | numeric match |

Local evidence:

- `details/p809v25e37_try17_rodata_backwalk.md:41,72,85-99,112` upgrades `RVA_VP = 0x724DB28` to [M] after four `.rodata` cross-checks and records the common stub at `0x4001750`.
- `details/p811_addrof_read_results.md:28-32` independently reports the primary and secondary FontFace vtables at `BASE+0x724DAC0` and `BASE+0x724DB28`.

The external `wk_client_ap` is the **FontFace secondary `CSSFontFace::Client` address point**, not the `CSSFontFaceSet` vtable. The older `CSSFontFaceSet` label in p818 is stale; see `findings/WEBKIT_VTABLE_RVA_SOURCE_ANALYSIS_2026-11-12.md:75-96,126-138`.

Only these two addresses are numerically corroborated against local evidence. The remaining pivot/capture gadgets, pop/store gadgets, GOT slots, fake-client vtable, and libkernel values lack local byte or symbol confirmation.

## 14.00 compatibility conflict

The external 14.00 table copies `wk_client_ap=0x324DB28` and the other WebKit RVAs from 14.10. Its README states that the 14.00 and 14.10 NKWebKit LOAD segments are byte-identical.

Our 14.00 boundary scan measured:

- VP-to-first-XO-page distance `0x7F00000` across 16 ASLR slides [M].
- VP page offset `0xB28` across the same slides [M].
- All eight VP-relative vtable-slot deltas match 14.10 [M].

Source: `details/p818_fw1400_rva_20261118.md:13-17,87-129`.

The external base formula is:

```text
module = VP - wk_client_ap
```

With `wk_client_ap=0x324DB28`, the computed module base is `VP-0x324DB28`. The measured first XO page is `VP-0x7F00000`. Because `0x324DB28 < 0x7F00000`, the computed base lies **above** the measured XO boundary, not at the executable segment base.

This conflicts with the measured boundary geometry. It does not depend on resolving p818's image-offset ambiguity: the absolute 14.00 RVA remains [I], but the VP-to-boundary distance is [M].

A separate local result strengthens the scope limit:

- A 14.10 base-relative import-GOT RVA faulted on 14.00 [M].
- Only the narrow VP-relative vtable-slot transfer is corroborated.

Source: `details/p973_fw1400_got_transfer_20261118.md:27-37`.

### External 14.00 console datapoint (2026-11-29)

After this cross-check was drafted, sanechkin79 reported a retail 14.00 run of the same pinned external commit in [Andrew-dll/galberik-userland#4](https://github.com/Andrew-dll/galberik-userland/issues/4): User's Guide WebView, `host.py` on 443, `manuals.playstation.net` DNS override. This is an **external [M] console result attributed to sanechkin79**, not a local measurement; we ran no console and executed none of the external JavaScript.

- Stock 14.00 calibration drifted (`INCONCLUSIVE_CAL_INDEX_DRIFT`); the same-unit sweep converged with `early_string_index=1510` / `early_dash_index=1511` (got `1517`, want `1517`).
- Beacons: `PACKED_SELF_READ ... markerRead=28000063000000000000000000000000|packedRestored=1|faceCleanup=1`; `ROUNDTRIP_GATE ...|exact=1`; `READER ...|restored=1|xomSkipped=1`; `PIVOT_POST ...|delta=0`; `SETTER_RETURN pass=2`; `VERDICT 88` plus the on-console notification. The full beacon log is attached to the external issue.

Scope of this datapoint:

- It closes the open ask for raw 14.00 `READER`, `ROUNDTRIP_GATE`, `PIVOT_POST`, `POC`, and `VERDICT` beacons and gives external [M] support for 14.00 calibration, packed self-read, callback geometry, and a returning native chain **on that unit/build**.
- It says nothing about 14.10. The 14.10 status below is unchanged.
- It does not supply the 14.00 NKWebKit/WebProcess SHA-256, build ID, or PT_LOAD map. The shared 14.00/14.10 table is still [R] and the boundary conflict above is unresolved.
- In the pinned code, `module` is derived as `client_address_point - wk_client_ap` (`document/en/ps5/src/native/boot.js:177-183`), while `ap`, `capture`, and `pivot` are computed as `module + wk_*` (`boot.js:214-217`). Their deltas from the logged module are definitions, not independent confirmation of those RVAs. `slot2` is read from the vtable at `ap` and compared with `module + wk_function_slot2` (`boot.js:218-222`), so `ROUNDTRIP_GATE exact=1` does constrain the relative 14.00 vtable geometry.
- Applying our [M] `0x7F00000` boundary rule to the logged `module=0x8065d4000` with `wk_client_ap=0x324DB28` gives `VP=0x809821b28` and a first-XO page of `0x801921000`; the logged module is `0x4CB3000` above that page. This is arithmetic **[I]** over external addresses, not a local measurement; it sharpens the binary-identity ask below rather than resolving it.

### Follow-up: binary identity blocked on that 14.00 unit (2026-11-29)

Later comments on PR #335 explain why the requested identity fields could not be produced from that unit's userland. These are **external [M] observations attributed to sanechkin79** from live 14.00 runs; we ran no console and executed none of the external JavaScript.

- An ARW read at `module+0x3352240` (`wk_errno_got`) succeeded (`0x0809a3f890` = libkernel+`0xF890`), so the read primitive and module base were good; reads at `module+0` (8 and 0x40 bytes) and `module+0x1000` killed the renderer.
- After the native chain, `mprotect(module, 0x1000, PROT_READ)` and `mprotect(module, 0x1000, PROT_READ|PROT_EXEC)` both returned `-1`: the execute-only first page cannot be lifted from that sandbox.
- The lab has no 14.00 PUP/image (only 13.60), the WebProcess jail denies `/system`, and the loader keeps no readable module file open: `fstat` accepted only fd 4 (once also fd 5), `read(4, ...)` returned `-1` (directory-like), while an `open("/dev/urandom")` control read succeeded.
- A live `MODHDR`/`MODLOAD`/`MODNOTE`/`MODBUILDID` probe was implemented but produced zero successful beacons: runs either failed calibration geometry or hit the WebView memory ceiling at the pivot (roughly 3-6 full runs per power cycle).

Four ASLR boots on the same 14.00 unit gave stable module-relative geometry (external [M], attributed):

| `module` | `ap` = `module+0x3145AB0` | `slot2` = `module+0x7E0B60` | `capture` = `module+0x2AB81FB` | `exact` |
|---:|---:|---:|---:|---:|
| `0x8065D4000` | `0x809719AB0` | `0x806DB4B60` | `0x80908C1FB` | 1 |
| `0x81E9B8000` | `0x821AFDAB0` | `0x81F198B60` | `0x8214701FB` | 1 |
| `0x823490000` | `0x8265D5AB0` | `0x823C70B60` | `0x825F481FB` | 1 |
| `0x809CAC000` | `0x80CDF1AB0` | `0x80A48CB60` | `0x80C7641FB` | 1 |

`VP = module + 0x324DB28` has page offset `0xB28` on every boot, matching our measured 14.00 slides. Because `ap`, `capture`, and `pivot` are derived from `module` in the pinned `boot.js`, this is relative-geometry evidence only, not independent confirmation of the absolute RVAs; `exact=1` does constrain the vtable slot read. The external author explicitly declined to adjudicate the `0x4CB3000` gap without a `PT_LOAD` map.

A separate external calibration observation reports that on that unit the runtime index is predicted without the shipped `±6` clamp or `winner_delta` term as `idx = BASE + round((0x3850 - (table & 0x3fff)) * 2 / 0x140)`, said to match six observed layouts (`tableOff` `0x33F0` -> 1517, `0x36C0` -> 1512 (dash), `0x26D0` -> 1538, `0x2770` -> 1537, `0x0880` -> 1586, `0x0330` -> 1595). This is an external **[R]** observation from those runs: it was not checked against our 14.10 corpus, and it does not change the 14.10 status below.

### Required reconciliation

The identity artifact cannot be supplied from that external 14.00 userland (XOM first page, no image/PUP, no readable loader fd, and the live header probe is blocked by layout failures and WebView OOM). Without that artifact, the shared 14.00/14.10 table remains [R] and conflicts with our [M] boundary result. The concrete next step is therefore an image from our own corpus (14.00 NKWebKit/WebProcess SHA-256, build ID, and `PT_LOAD` map, with a check whether external “NKWebKit” is the same binary we measured) or a kernel-side read on a unit where XOM can be bypassed. The logged module still sits `0x4CB3000` above the first-XO page computed from our boundary distance; that remains arithmetic **[I]** over external addresses, not an independently resolved contradiction.

## 14.10 status and unresolved values

The external README says 14.10 still requires device calibration and that `calibrated: true` must be set only after a clean `VERDICT <pid>` plus notification. The pinned code nevertheless sets:

- `document/en/ps5/src/firmware/offsets/14.10.js:6`: `calibrated: true`
- `document/en/ps5/src/firmware/calibration/14.10.js:4`: `calibrated: true`

No 14.10 `VERDICT`, `PIVOT_POST`, notification capture, server log, binary hash, build ID, or PT_LOAD map is committed. Treat the 14.10 native-chain status as **[R] externally attested / [I] source-inferred**, not [M].

Additional unresolved values:

| Value | External | Local comparison | Status |
|---|---:|---|---|
| `lk_errno` | `libkernel+0x2E00` | live 14.10 note identifies `__error` at `+0x2E10` | unresolved; could be alias, interior entry, or build difference |
| `wk_function_ap` | `0x3145AB0` | no local symbol/byte match | unverified |
| `wk_fake_client_vtable` | `0x324D8A0` | no local symbol/byte match | unverified |
| pivot/capture and pop/store gadgets | external table | no local byte confirmation | unverified |
| `wk_errno_got` / `wk_strerror_got` | `0x3352240` / `0x3352260` | no local matching slots | unverified |

Local `__error` source: `findings/CONSOLE_FINDINGS_DEM9N101_2026-10-25.md:63-73`.

The external upstream attribution (`db05eacaeb0c` / cherry-pick `37857d26`) also needs reconciliation with our recorded bug-312202 fix `5f0480f771ba` on a different branch; see `findings/UPSTREAM_FONTFACE_UAF_ANALYSIS_2026-10-31.md:14-20,125-132`.

## Build-scoped `WeakPtrImpl` layout

Our corpus contains two measured layouts. They must not be collapsed into one universal forge rule.

| Firmware/build | `m_ptr` offset | Evidence | Grade |
|---|---:|---|---|
| 14.10 checking/security-assertions build | `+0x10` | `findings/WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md:26-46`; `findings/V88_FORGE_GEOMETRY_RECONCILIATION.md:43-55` | [M] + [S] |
| 14.00 Release/NDEBUG build | `+0x08` | `findings/FONTFACE_WEAKHASHSET_LAYOUT_1400.md:20-35`; `details/p659_fw1400_weakhashset_decode_20261117.txt` | [M] + [S] |

The external callback graph stores the client pointer at fake-impl `+0x08`. That is compatible with the measured 14.00 NDEBUG shape, but it is not validated for the 14.10 checking-build shape. A 14.10 claim needs a matching capture or binary/build evidence.

## External static defects relevant to evaluation

These are source-level findings from the pinned external commit, not console results.

| Severity | Finding | External location |
|---|---|---|
| High | False/missing calibration only logs; native exploitation continues | `document/en/ps5/src/main.js:75-91` |
| High | Timed-out run can later resume into native execution | `document/en/ps5/src/webkit/arw.js:1494-1497`; `document/en/ps5/src/native/boot.js:281-283` |
| High | `getpid` returning `-1` is accepted as a successful PID | `document/en/ps5/src/native/boot.js:400-419` |
| High | POC/notification exceptions are discarded before a pass verdict | `document/en/ps5/src/native/boot.js:374-389` |
| High | Committed TLS certificate has no SAN or `manuals.playstation.net` identity | `certs/localhost.pem`; `host.py:88-126` |
| High | LAN host exposes repository root and accepts unbounded blocking POST bodies | `host.py:32-37,57` |
| Medium | Module-info size is written at `info+0x160`, outside the allocation, instead of `info+0` | `document/en/ps5/src/userland.js:115-128` |
| Medium | AAAA fallback returns an A response | `scripts/fakedns.py:605-608` |

Our primary browser runner already addresses the corresponding host classes with allowlisted static routes, traversal-safe resolution, SAN generation, body limits, deadlines, and socket timeouts; see `tools/browser_runner/serve.py:39-42,220-246,374-379,451-506`. No host rewrite is proposed here.

## Regression checks

`tools/test_galberik_crosscheck.py` pins the arithmetic and documentation scope:

1. `0x324DB28 + 0x4000000 = 0x724DB28`.
2. `0x1750 + 0x4000000 = 0x4001750`.
3. The copied 14.00 `wk_client_ap` places the computed module above the measured `0x7F00000` XO boundary.
4. The p818 absolute RVA remains explicitly [I], while the boundary distance remains [M].
5. The two `WeakPtrImpl` layouts are documented as build-scoped.
6. External 14.10 execution claims are not presented as local measurements.
7. The 14.00 console datapoint is attributed to its external author and kept out of the 14.10 status.
8. The 14.00 binary identity ask is recorded as unobtainable from that userland (XOM first page, no image, blocked header probe).
9. The four-boot geometry table is attributed external relative-geometry evidence, not independent confirmation of absolute RVAs.

## Open asks

- 14.00 NKWebKit/WebProcess hashes, build IDs, and PT_LOAD maps from an image in our own corpus, or a kernel-side read on a unit where XOM can be bypassed; the external 14.00 userland cannot supply them (execute-only first page, no image/PUP, no readable loader fd). 14.10 equivalents remain open.
- Raw 14.00 `READER`, `ROUNDTRIP_GATE`, `PIVOT_POST`, `POC`, and `VERDICT` beacons: received externally at issue #4; still need the host log and equivalent 14.10 captures.
- Reconciliation of `lk_errno=0x2E00` with local `+0x2E10`.
- Confirmation of the upstream bug-312202 fix commit mapping.
- A 14.10 capture for the packed self-read and callback graph before either is treated as measured.

Until a 14.00 image from our own corpus (or a kernel-side read) and a 14.10 capture arrive, the core UAF/read design is credible, the 14.00 run is externally measured [M], but the shared 14.00 offsets and validated 14.10 native-chain status remain unverified locally.
