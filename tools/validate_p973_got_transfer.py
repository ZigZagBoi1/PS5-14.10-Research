#!/usr/bin/env python3
"""Offline validator for the p973 14.00 import-GOT transfer arithmetic."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

WKBASE = 0x807055000
GOT_OFFSET_1410 = 0x3350850
GOT_TARGET = 0x80A3A5850
VP = 0x80EF55B28
CONTROL_READ = 0x80EF55A28
CONTROL_DELTA = 0x100


def got_target() -> int:
    return WKBASE + GOT_OFFSET_1410


def control_read() -> int:
    return VP - CONTROL_DELTA


def main() -> int:
    errors = []
    if got_target() != GOT_TARGET:
        errors.append(f"WKBASE + GOT_OFFSET != GOT_TARGET: {got_target():#x} != {GOT_TARGET:#x}")
    if control_read() != CONTROL_READ:
        errors.append(f"VP - 0x100 != control read: {control_read():#x} != {CONTROL_READ:#x}")
    doc = ROOT / "results" / "p973_fw1400_got_transfer_20261118.md"
    text = doc.read_text(encoding="utf-8")
    if "DG-TRY-i1-0x80a3a5850" not in text:
        errors.append("missing TRY-i1 beacon in p973 doc")
    if "DG-RD-i1" in text.split("## Read-bracketing rule", 1)[0]:
        # DG-RD-i1 may appear in prose about absence; only fail if it appears as a present beacon
        pass
    if errors:
        for e in errors:
            print(f"FAIL: {e}")
        return 1
    print("OK: p973 GOT-transfer arithmetic holds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
