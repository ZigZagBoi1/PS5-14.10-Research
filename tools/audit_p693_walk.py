#!/usr/bin/env python3
"""Audit committed P693 walk beacons offline; no console and no probe execution.

The repository keeps hundreds of browser beacon logs under
``tools/browser_runner/beacon_logs/``.  A p691 walk session in those logs emits
three lines that can be checked against each other without a PS5:

    P693-WALK-IM=0x...,FO=0x...,VP=0x...
    P693-WALK-VT=<144 hex chars = nine little-endian u64 vtable slots>
    P693-BASE-0x...          (the probe's VP - 0xC6A1B28 claim)

This tool pairs those lines per log, decodes the eight slots, and checks:

  * the VP-relative slot deltas published in
    ``findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md`` (issue #295's slot-0
    question can therefore be answered from captured evidence, offline);
  * the deleting-destructor pair (S1 == S0 + 0x30) and the ICF fold
    (S2 == S4 == S5);
  * the slide-invariant ``VP - BASE`` against both the probe's assumed RVA
    and the independent live RVA reported in issue #295;
  * per-capture-set base alignment / distinctness, as an ASLR *classification*
    of this capture set only.  It never claims a universal firmware property.

All input is treated as untrusted text.  A malformed, failed, incomplete, or
non-matching walk is reported and fails closed; it is never silently counted
as a match.  Only ``*.log`` files are read; ``capture-*.jsonl`` files in the
same directory mirror the same sessions and are excluded to avoid double
counting.

Usage:
    python tools/audit_p693_walk.py
    python tools/audit_p693_walk.py tools/browser_runner/beacon_logs --json
    python tools/audit_p693_walk.py capture.log --fixed-base 0x800000000

Exit code: 0 only if at least one walk is paired, every paired walk is valid
AND fingerprinted, and no dangling VT walk was seen; 1 for any audit failure;
2 for an invalid command line.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG_DIR = ROOT / "tools" / "browser_runner" / "beacon_logs"

# Source-derived fingerprint (findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md).
# These are VP-relative deltas: slide-invariant, but NOT an absolute RVA.
REF_DELTAS = (
    0x1710B78,  # S0 / fontLoaded
    0x1710B48,  # S1 / deleting destructor  (S0 - 0x30)
    0x324C3D8,  # S2 / empty body (ICF)
    0x1710478,  # S3 / fontStateChanged
    0x324C3D8,  # S4 / empty body (ICF)
    0x324C3D8,  # S5 / empty body (ICF)
    0x1ABA728,  # S6
    0x1710318,  # S7
)
SLOT_COUNT = len(REF_DELTAS) + 1  # S8 is the zero past-end slot in the dump
VT_HEX_LEN = SLOT_COUNT * 16  # nine 64-bit little-endian words
PAGE_ALIGN = 0x4000
PROBE_ASSUMED_VP_RVA = 0xC6A1B28  # hardcoded in data-gather probe-modules.html
ISSUE295_LIVE_VP_RVA = 0x724DB28  # independently measured on another unit

# Beacon messages contain commas ("IM=...,FO=...,VP=..."), so only split on
# whitespace; a comma-split would truncate the message before VP.
BEACON_TOKEN_RE = re.compile(r"P693-\S+")
VP_RE = re.compile(r"(?:^|,)VP=(0x[0-9a-fA-F]+|[0-9]+)")
INT_RE = re.compile(r"^(0x[0-9a-fA-F]+|[0-9]+)$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def parse_int(raw: str) -> int | None:
    if not INT_RE.match(raw):
        return None
    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
    except ValueError:
        return None


def iter_log_paths(inputs: list[str]) -> list[Path]:
    """Expand file/directory arguments into a sorted, deduplicated file list."""
    found: dict[str, Path] = {}
    for raw in inputs or [str(DEFAULT_LOG_DIR)]:
        path = Path(raw)
        if path.is_dir():
            children = [p for p in path.rglob("*.log") if p.is_file()]
        elif path.is_file():
            children = [path]
        else:
            children = []
        for child in children:
            found[str(child.resolve())] = child
    return [found[key] for key in sorted(found)]


def pair_walks(path: Path) -> tuple[list[dict], int, int]:
    """Pair VT/WALK/BASE beacons into boot records, one per BASE line.

    Returns (paired_records, unpaired_base_count, incomplete_walk_count).
    A BASE with no preceding VT in the same log is not a walk capture; it is
    counted and ignored. A VT left without a BASE at end of log is an
    incomplete walk and is counted as such. A failed/zero-VP walk is paired
    with its BASE (if any) and marked invalid, never silently promoted.

    Pairing is by order within one log; the real probe emits WALK/VP, VT,
    then BASE. A stale mispairing is visible as a second VP-BASE value.
    """
    pairs: list[dict] = []
    pending_vt: tuple[str, int] | None = None
    pending_vp: int | None = None
    pending_failed: str | None = None
    unpaired = 0
    incomplete = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for lineno, line in enumerate(handle, 1):
            for token in BEACON_TOKEN_RE.findall(line):
                if token.startswith("P693-WALK-VT="):
                    # The VT line follows the WALK/VP line, so keep the VP.
                    pending_vt = (token[len("P693-WALK-VT="):], lineno)
                elif token.startswith("P693-WALK-ok="):
                    if token[len("P693-WALK-ok="):] != "true":
                        pending_failed = "WALK_NOT_OK"
                elif token.startswith("P693-WALK-"):
                    match = VP_RE.search(token)
                    if match:
                        parsed = parse_int(match.group(1))
                        if parsed is None:
                            pending_failed = "MALFORMED_VP"
                            pending_vp = None
                        elif parsed == 0:
                            pending_failed = "ZERO_VP"
                            pending_vp = None
                        else:
                            # A fresh successful walk supersedes a failed one.
                            pending_vp = parsed
                            pending_failed = None
                elif token.startswith("P693-BASE-"):
                    base = parse_int(token[len("P693-BASE-"):])
                    if pending_vt is None:
                        unpaired += 1
                        continue
                    vt_hex, vt_line = pending_vt
                    pairs.append({
                        "log": path.name,
                        "vt_line": vt_line,
                        "base_line": lineno,
                        "vt_hex": vt_hex,
                        "vp": pending_vp,
                        "base": base,
                        "pre_error": pending_failed,
                    })
                    pending_vt = None
                    pending_vp = None
                    pending_failed = None
        if pending_vt is not None:
            incomplete += 1
    return pairs, unpaired, incomplete


def decode_slots(vt_hex: str) -> tuple[list[int] | None, str | None]:
    if len(vt_hex) != VT_HEX_LEN or not HEX_RE.match(vt_hex):
        return None, f"MALFORMED_VT: expected {VT_HEX_LEN} hex chars, got {len(vt_hex)}"
    raw = bytes.fromhex(vt_hex)
    slots = [
        int.from_bytes(raw[i * 8:(i + 1) * 8], "little")
        for i in range(SLOT_COUNT)
    ]
    if any(slot == 0 for slot in slots[:len(REF_DELTAS)]):
        return None, "ZERO_SLOT: a referenced vtable slot is zero"
    if slots[-1] != 0:
        return None, "PAST_END_SLOT_NOT_ZERO: S8 must be the zero past-end slot"
    return slots, None


def audit_boot(record: dict) -> dict:
    """Validate and grade one paired walk."""
    result = {
        "log": record["log"],
        "vt_line": record["vt_line"],
        "base_line": record["base_line"],
        "vp": record["vp"],
        "base": record["base"],
        "slots": None,
        "deltas": None,
        "vp_minus_base": None,
        "slot0_delta": None,
        "fingerprint_match": False,
        "structural_checks": None,
        "valid": False,
        "errors": [],
    }
    errors: list[str] = []
    if record.get("pre_error"):
        errors.append(record["pre_error"])
    if record["vp"] is None or record["vp"] == 0:
        errors.append("MISSING_VP")
    if record["base"] is None or record["base"] == 0:
        errors.append("MISSING_BASE")
    slots, slot_error = decode_slots(record["vt_hex"])
    if slot_error:
        errors.append(slot_error)
    if errors:
        result["errors"] = errors
        return result

    assert slots is not None
    deltas = [record["vp"] - slot for slot in slots[:len(REF_DELTAS)]]
    checks = {
        "deleting_destructor_pair": slots[1] - slots[0] == 0x30,
        "icf_empty_body_fold": slots[2] == slots[4] == slots[5],
        "past_end_slot_zero": slots[-1] == 0,
        "all_deltas_match_reference": deltas == list(REF_DELTAS),
    }
    result.update({
        "slots": [hex(slot) for slot in slots],
        "deltas": [hex(delta) for delta in deltas],
        "vp_minus_base": hex(record["vp"] - record["base"]),
        "slot0_delta": hex(deltas[0]),
        "structural_checks": checks,
        "fingerprint_match": all(checks.values()),
        "valid": True,
        "errors": [],
    })
    return result


def classify_aslr(boots: list[dict], fixed_base: int) -> tuple[str, dict]:
    """Classify *this capture set* only; never a firmware-wide claim."""
    # Only fingerprinted walks are a sound basis for a layout/ASLR claim.
    bases = [
        boot["base"] for boot in boots
        if boot["valid"] and boot["fingerprint_match"]
    ]
    stats = {
        "basis_boots": len(bases),
        "distinct_bases": len(set(bases)),
        "all_0x4000_aligned": bool(bases) and all(b % PAGE_ALIGN == 0 for b in bases),
        "base_span": hex(max(bases) - min(bases)) if bases else None,
        "fixed_base_hits": sum(1 for b in bases if b == fixed_base),
        "fixed_base_checked": hex(fixed_base),
    }
    if len(bases) < 2:
        verdict = "INSUFFICIENT_DATA"
    elif len(set(bases)) == 1:
        verdict = "FIXED_CANDIDATE"
    elif stats["all_0x4000_aligned"] and len(set(bases)) >= 3 and stats["fixed_base_hits"] == 0:
        verdict = "SLIDING"
    elif stats["fixed_base_hits"] >= 2:
        verdict = "MIXED"
    else:
        verdict = "UNRESOLVED"
    return verdict, stats


def summarize(boots: list[dict], unpaired: int, incomplete: int, fixed_base: int) -> dict:
    valid = [boot for boot in boots if boot["valid"]]
    invalid = [boot for boot in boots if not boot["valid"]]
    verdict, aslr = classify_aslr(boots, fixed_base)
    return {
        "boots_paired": len(boots),
        "boots_valid": len(valid),
        "boots_invalid": len(invalid),
        "incomplete_walks": incomplete,
        "unpaired_base_lines_ignored": unpaired,
        "fingerprinted_boots": sum(1 for b in valid if b["fingerprint_match"]),
        "distinct_slot0_deltas": sorted({b["slot0_delta"] for b in valid}),
        "distinct_vp_minus_base": sorted({b["vp_minus_base"] for b in valid}),
        "vp_minus_base_matches_probe_assumption": sum(
            1 for b in valid
            if b["vp"] - b["base"] == PROBE_ASSUMED_VP_RVA
        ),
        "vp_minus_base_matches_issue295_live": sum(
            1 for b in valid
            if b["vp"] - b["base"] == ISSUE295_LIVE_VP_RVA
        ),
        "aslr_verdict": verdict,
        "aslr_stats": aslr,
        "absolute_base_claim": "unresolved: VP-BASE is the probe's assumption, "
                               "not an independently anchored RVA",
        "boots": boots,
    }


def render_text(report: dict) -> str:
    lines = [
        f"paired walks: {report['boots_paired']}  "
        f"valid: {report['boots_valid']}  invalid: {report['boots_invalid']}  "
        f"fingerprinted: {report['fingerprinted_boots']}",
        f"unpaired BASE lines ignored: {report['unpaired_base_lines_ignored']}  "
        f"incomplete walks (VT with no BASE): {report['incomplete_walks']}",
        f"distinct slot-0 deltas: {', '.join(report['distinct_slot0_deltas']) or 'none'}",
        f"distinct VP-BASE: {', '.join(report['distinct_vp_minus_base']) or 'none'} "
        f"(probe assumption {report['vp_minus_base_matches_probe_assumption']}, "
        f"issue #295 live {report['vp_minus_base_matches_issue295_live']})",
        f"ASLR class (these captures only): {report['aslr_verdict']} "
        f"distinct bases={report['aslr_stats']['distinct_bases']} "
        f"aligned={report['aslr_stats']['all_0x4000_aligned']} "
        f"span={report['aslr_stats']['base_span']} "
        f"fixed-base hits={report['aslr_stats']['fixed_base_hits']}",
        f"absolute base: {report['absolute_base_claim']}",
        "",
        "log:line  base          VP            VP-BASE    S0 delta   fingerprint  errors",
    ]
    for boot in report["boots"]:
        base = hex(boot["base"]) if boot["base"] else "-"
        vp = hex(boot["vp"]) if boot["vp"] else "-"
        errors = ";".join(boot["errors"]) or "-"
        lines.append(
            f"{boot['log']}:{boot['base_line']}  {base:<12} {vp:<12} "
            f"{boot['vp_minus_base'] or '-':<10} {boot['slot0_delta'] or '-':<10} "
            f"{boot['fingerprint_match']!s:<11} {errors}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="*", help="beacon log files or directories")
    parser.add_argument("--json", action="store_true", help="emit one JSON report")
    parser.add_argument(
        "--fixed-base", default=hex(0x800000000),
        help="candidate fixed text base for ASLR classification (default: 0x800000000)",
    )
    args = parser.parse_args(argv)
    fixed_base = parse_int(args.fixed_base)
    if fixed_base is None:
        parser.error(f"invalid --fixed-base value: {args.fixed_base!r}")

    boots: list[dict] = []
    unpaired = 0
    incomplete = 0
    for path in iter_log_paths(args.logs):
        pairs, ignored, dangling = pair_walks(path)
        unpaired += ignored
        incomplete += dangling
        boots.extend(audit_boot(record) for record in pairs)
    report = summarize(boots, unpaired, incomplete, fixed_base)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_text(report))
    return 0 if (
        report["boots_valid"] >= 1
        and report["boots_invalid"] == 0
        and report["incomplete_walks"] == 0
        and report["fingerprinted_boots"] == report["boots_valid"]
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
