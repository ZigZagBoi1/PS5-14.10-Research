"""Offline tests for the P693 walk beacon auditor.

Synthetic fixtures are built from the published VP-relative fingerprint; the
integration test reads only committed beacon logs and never contacts a
console.
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "audit_p693_walk.py"
LOG_DIR = ROOT / "tools" / "browser_runner" / "beacon_logs"

REF_DELTAS = (
    0x1710B78, 0x1710B48, 0x324C3D8, 0x1710478,
    0x324C3D8, 0x324C3D8, 0x1ABA728, 0x1710318,
)
GOOD_VP = 0x841C89B28
GOOD_BASE = 0x8355E8000


def vt_hex(vp=GOOD_VP, deltas=REF_DELTAS, past_end=0):
    slots = [vp - delta for delta in deltas] + [past_end]
    return "".join(slot.to_bytes(8, "little").hex() for slot in slots)


def boot_lines(vp=GOOD_VP, base=GOOD_BASE, vthex=None, index=1):
    if vthex is None:
        vthex = vt_hex(vp)
    return [
        f"[00:00:{index:02d}] BEACON 203.0.113.10: P693-L1-0x100088d0f0",
        f"[00:00:{index:02d}] BEACON 203.0.113.10: P693-WALK-IM=0x1000f59100,FO=0x10002df2c0,VP={hex(vp)}",
        f"[00:00:{index:02d}] BEACON 203.0.113.10: P693-WALK-VT={vthex}",
        f"[00:00:{index:02d}] BEACON 203.0.113.10: P693-BASE-{hex(base)}",
    ]


class P693AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "beacons.log"

    def run_tool(self, lines=None, *args):
        if lines is not None:
            self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            target = str(self.log)
        else:
            target = str(LOG_DIR)
        return subprocess.run(
            [sys.executable, str(TOOL), target, "--json", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def report(self, lines=None, *args):
        result = self.run_tool(lines, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_good_log_is_valid_and_fingerprinted(self):
        report = self.report(boot_lines())
        self.assertEqual(report["boots_paired"], 1)
        self.assertEqual(report["boots_valid"], 1)
        self.assertEqual(report["fingerprinted_boots"], 1)
        self.assertEqual(report["distinct_slot0_deltas"], ["0x1710b78"])
        self.assertEqual(report["distinct_vp_minus_base"], ["0xc6a1b28"])
        self.assertEqual(report["aslr_verdict"], "INSUFFICIENT_DATA")
        self.assertTrue(report["boots"][0]["structural_checks"]["deleting_destructor_pair"])
        self.assertTrue(report["boots"][0]["structural_checks"]["icf_empty_body_fold"])

    def test_malformed_vt_fails_closed(self):
        lines = boot_lines(vthex=vt_hex()[:-2])
        result = self.run_tool(lines)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["boots_valid"], 0)
        self.assertIn("MALFORMED_VT", report["boots"][0]["errors"][0])

    def test_wrong_slot_delta_is_not_fingerprinted(self):
        bad = list(REF_DELTAS)
        bad[3] += 8
        result = self.run_tool(boot_lines(vthex=vt_hex(deltas=bad)))
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["boots_valid"], 1)
        self.assertEqual(report["fingerprinted_boots"], 0)
        self.assertFalse(report["boots"][0]["structural_checks"]["all_deltas_match_reference"])

    def test_zero_referenced_slot_fails_closed(self):
        bad = list(REF_DELTAS)
        bad[1] = GOOD_VP  # makes slot S1 zero
        result = self.run_tool(boot_lines(vthex=vt_hex(deltas=bad)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("ZERO_SLOT", json.loads(result.stdout)["boots"][0]["errors"][0])

    def test_past_end_slot_must_be_zero(self):
        result = self.run_tool(boot_lines(vthex=vt_hex(past_end=1)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("PAST_END_SLOT_NOT_ZERO", json.loads(result.stdout)["boots"][0]["errors"][0])

    def test_missing_vp_fails_closed(self):
        lines = [line.replace(f",VP={hex(GOOD_VP)}", ",VP=0x0") for line in boot_lines()]
        result = self.run_tool(lines)
        self.assertEqual(result.returncode, 1)
        self.assertIn("MISSING_VP", json.loads(result.stdout)["boots"][0]["errors"])

    def test_zero_vp_walk_is_invalid_not_a_stale_pair(self):
        lines = boot_lines(index=1)
        failed = [line.replace(f",VP={hex(GOOD_VP)}", ",VP=0x0") for line in boot_lines(index=2)]
        result = self.run_tool(lines + failed)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["boots_valid"], 1)
        self.assertEqual(report["boots_invalid"], 1)
        self.assertIn("ZERO_VP", report["boots"][1]["errors"])

    def test_walk_not_ok_is_invalid(self):
        lines = boot_lines()
        lines.insert(2, "BEACON: P693-WALK-ok=false")
        result = self.run_tool(lines)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["boots_invalid"], 1)
        self.assertIn("WALK_NOT_OK", report["boots"][0]["errors"])

    def test_dangling_vt_without_base_fails_closed(self):
        dangling = [
            f"BEACON: P693-WALK-IM=0x1000f59100,FO=0x10002df2c0,VP={hex(GOOD_VP)}",
            f"BEACON: P693-WALK-VT={vt_hex()}",
        ]
        result = self.run_tool(boot_lines(index=1) + dangling)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["incomplete_walks"], 1)
        self.assertEqual(report["boots_paired"], 1)

    def test_mixed_fingerprints_do_not_pass(self):
        bad = list(REF_DELTAS)
        bad[0] += 8
        result = self.run_tool(
            boot_lines(index=1) + boot_lines(vthex=vt_hex(deltas=bad), index=2)
        )
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["boots_valid"], 2)
        self.assertEqual(report["fingerprinted_boots"], 1)

    def test_aslr_basis_excludes_non_fingerprinted_walks(self):
        bad = list(REF_DELTAS)
        bad[0] += 8
        lines = []
        for index, base in enumerate((0x8355E8000, 0x83647C000, 0x83437C000), 1):
            vp = base + 0xC6A1B28
            lines.extend(boot_lines(vp=vp, base=base, vthex=vt_hex(vp, bad), index=index))
        result = self.run_tool(lines)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["aslr_stats"]["basis_boots"], 0)
        self.assertEqual(report["aslr_verdict"], "INSUFFICIENT_DATA")

    def test_base_without_vt_is_ignored(self):
        result = self.run_tool([f"BEACON: P693-BASE-{hex(GOOD_BASE)}"])
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["boots_paired"], 0)
        self.assertEqual(report["unpaired_base_lines_ignored"], 1)
        self.assertEqual(report["boots_valid"], 0)

    def test_fixed_base_candidate_is_not_a_sliding_claim(self):
        lines = []
        for index, base in enumerate((GOOD_BASE, GOOD_BASE, GOOD_BASE), 1):
            vp = base + 0xC6A1B28
            lines.extend(boot_lines(vp=vp, base=base, index=index))
        report = self.report(lines)
        self.assertEqual(report["aslr_verdict"], "FIXED_CANDIDATE")
        self.assertEqual(report["aslr_stats"]["distinct_bases"], 1)
        self.assertEqual(report["aslr_stats"]["fixed_base_hits"], 0)

    def test_sliding_bases_are_classified_from_capture_set_only(self):
        lines = []
        for index, base in enumerate((0x8355E8000, 0x83647C000, 0x83437C000), 1):
            vp = base + 0xC6A1B28
            lines.extend(boot_lines(vp=vp, base=base, index=index))
        report = self.report(lines)
        self.assertEqual(report["aslr_verdict"], "SLIDING")
        self.assertTrue(report["aslr_stats"]["all_0x4000_aligned"])
        self.assertEqual(report["aslr_stats"]["fixed_base_hits"], 0)

    def test_unaligned_base_does_not_produce_sliding_verdict(self):
        lines = []
        for index, base in enumerate((0x8355E8001, 0x83647C001, 0x83437C001), 1):
            vp = base + 0xC6A1B28
            lines.extend(boot_lines(vp=vp, base=base, index=index))
        report = self.report(lines)
        self.assertEqual(report["aslr_verdict"], "UNRESOLVED")
        self.assertFalse(report["aslr_stats"]["all_0x4000_aligned"])

    def test_committed_captures_answer_slot0_and_aslr_offline(self):
        report = self.report()
        self.assertGreaterEqual(report["boots_paired"], 19)
        self.assertEqual(report["boots_valid"], report["boots_paired"])
        self.assertEqual(report["fingerprinted_boots"], report["boots_valid"])
        self.assertEqual(report["distinct_slot0_deltas"], ["0x1710b78"])
        self.assertEqual(report["distinct_vp_minus_base"], ["0xc6a1b28"])
        self.assertEqual(report["vp_minus_base_matches_probe_assumption"], report["boots_valid"])
        self.assertEqual(report["vp_minus_base_matches_issue295_live"], 0)
        self.assertEqual(report["aslr_verdict"], "SLIDING")
        self.assertTrue(report["aslr_stats"]["all_0x4000_aligned"])
        self.assertEqual(report["aslr_stats"]["fixed_base_hits"], 0)
        self.assertIn("unresolved", report["absolute_base_claim"])

    def test_text_mode_reports_fingerprint_and_absolute_base_warning(self):
        result = subprocess.run(
            [sys.executable, str(TOOL), str(LOG_DIR)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(self.run_tool().stdout)
        self.assertIn(f"fingerprinted: {report['fingerprinted_boots']}", result.stdout)
        self.assertIn("distinct slot-0 deltas: 0x1710b78", result.stdout)
        self.assertIn("incomplete walks (VT with no BASE): 0", result.stdout)
        self.assertIn("absolute base: unresolved", result.stdout)


if __name__ == "__main__":
    unittest.main()
