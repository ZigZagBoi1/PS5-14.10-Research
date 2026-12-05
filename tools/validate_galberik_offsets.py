#!/usr/bin/env python3
"""Offline validator for the galberik-userland offset normalization.

Checks the arithmetic invariants that PR #335 / issue #334 rely on:
  * the 14.10 external client address point normalizes to the measured VP
    by the fixed 0x4000000 text-to-image bias;
  * the copied 14.00 module lands above the measured first execute-only page;
  * the four 14.00 boots keep the same relative geometry (ap/slot2/capture);
  * the 16 p818 slides keep VP page offset 0xB28 and the 0x7F00000 distance.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TEXT_TO_IMAGE_BIAS = 0x4000000
EXTERNAL_1410_CLIENT_AP = 0x324DB28
EXTERNAL_1410_RET = 0x1750
LOCAL_1410_CLIENT_VP = 0x724DB28
LOCAL_1410_COMMON_STUB = 0x4001750
FW1400_VP_TO_XO_DISTANCE = 0x7F00000

FOUR_BOOT_ROWS = (
    (0x8065D4000, 0x809719AB0, 0x806DB4B60, 0x80908C1FB),
    (0x81E9B8000, 0x821AFDAB0, 0x81F198B60, 0x8214701FB),
    (0x823490000, 0x8265D5AB0, 0x823C70B60, 0x825F481FB),
    (0x809CAC000, 0x80CDF1AB0, 0x80A48CB60, 0x80C7641FB),
)

AP_DELTA = 0x3145AB0
SLOT2_DELTA = 0x7E0B60
CAPTURE_DELTA = 0x2AB81FB


def normalize_client_ap(external: int = EXTERNAL_1410_CLIENT_AP,
                        bias: int = TEXT_TO_IMAGE_BIAS) -> int:
    return external + bias


def normalize_ret(external: int = EXTERNAL_1410_RET,
                  bias: int = TEXT_TO_IMAGE_BIAS) -> int:
    return external + bias


def module_above_first_xo(vp: int = 0x811F01B28,
                          client_ap: int = EXTERNAL_1410_CLIENT_AP,
                          distance: int = FW1400_VP_TO_XO_DISTANCE) -> bool:
    module = vp - client_ap
    first_xo = vp - distance
    return module > first_xo


def check_four_boot_rows(rows=FOUR_BOOT_ROWS) -> list[str]:
    errors: list[str] = []
    for module, ap, slot2, capture in rows:
        if ap - module != AP_DELTA:
            errors.append(f"ap delta mismatch: {ap - module:#x} != {AP_DELTA:#x}")
        if slot2 - module != SLOT2_DELTA:
            errors.append(f"slot2 delta mismatch: {slot2 - module:#x} != {SLOT2_DELTA:#x}")
        if capture - module != CAPTURE_DELTA:
            errors.append(f"capture delta mismatch: {capture - module:#x} != {CAPTURE_DELTA:#x}")
    if len(rows) != 4:
        errors.append(f"expected 4 boot rows, got {len(rows)}")
    return errors


def check_p818_slides(path: Path | None = None) -> list[str]:
    if path is None:
        path = ROOT / "results" / "p818_fw1400_rva_20261118.md"
    text = path.read_text(encoding="utf-8")
    rows = re.findall(r"^\| \d+ \| `(0x[0-9a-f]+)` \| `(0x[0-9a-f]+)` \|", text, re.MULTILINE)
    errors: list[str] = []
    if len(rows) != 16:
        errors.append(f"expected 16 p818 slides, got {len(rows)}")
    for vp_hex, xo_hex in rows:
        vp = int(vp_hex, 16)
        first_xo = int(xo_hex, 16)
        if vp & 0xFFF != 0xB28:
            errors.append(f"VP page offset not 0xB28: {vp:#x}")
        if (vp & ~0xFFF) - first_xo != FW1400_VP_TO_XO_DISTANCE:
            errors.append(f"VP-to-XO distance not 0x7F00000: {(vp & ~0xFFF) - first_xo:#x}")
    return errors


def main() -> int:
    errors: list[str] = []
    if normalize_client_ap() != LOCAL_1410_CLIENT_VP:
        errors.append("14.10 client address point does not normalize to measured VP")
    if normalize_ret() != LOCAL_1410_COMMON_STUB:
        errors.append("14.10 ret does not normalize to measured common stub")
    if not module_above_first_xo():
        errors.append("copied 14.00 module is not above the measured first XO page")
    errors.extend(check_four_boot_rows())
    errors.extend(check_p818_slides())
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print("OK: galberik offset invariants hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
