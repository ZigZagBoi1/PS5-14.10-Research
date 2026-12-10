#!/usr/bin/env python3
"""Tests for tools/parse_beacons.py — synthetic nginx beacon logs."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "parse_beacons.py")

# Reference fingerprint (p691-run3): VP=0x80C6A1B28, slots as in REF.
# Issue #295 has the same deltas at a different absolute VP RVA.
REF_VP = 0x80C6A1B28
REF_SLOTS = [0x80AF90FB0, 0x80AF90FE0, 0x809455750, 0x80AF916B0,
             0x809455750, 0x809455750, 0x80ABE7400, 0x80AF91810, 0x0]


class BeaconAnalyzerTests(unittest.TestCase):
    def make_log(self, lines):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.addCleanup(os.unlink, path)
        return path

    @staticmethod
    def beacon(uid, msg):
        return (f'1.2.3.4 - - [17/Nov/2026:00:00:00 +0000] '
                f'"GET /beacon/MOD-{msg}?t=1&u={uid} HTTP/1.1" 200 2')

    @staticmethod
    def full_run(uid, vp, slots, base):
        lines = [BeaconAnalyzerTests.beacon(uid, "VER-DATA-1"),
                 BeaconAnalyzerTests.beacon(uid, "WALK-ok%3Dtrue"),
                 BeaconAnalyzerTests.beacon(uid, f"VP-{hex(vp)}"),
                 BeaconAnalyzerTests.beacon(uid, f"BASE-{hex(base)}")]
        for i, slot in enumerate(slots):
            lines.append(BeaconAnalyzerTests.beacon(uid, f"S{i}-{hex(slot)}"))
        lines.append(BeaconAnalyzerTests.beacon(uid, "COMPLETE"))
        return lines

    def run_tool(self, path, *extra):
        return subprocess.run([sys.executable, TOOL, path, *extra],
                              capture_output=True, text=True)

    def test_match_reference_layout(self):
        """Identical deltas at a different slide match the fingerprint only."""
        slide = 0x120000  # different ASLR slide from the reference family
        vp = REF_VP + slide
        slots = [s + slide if s else 0 for s in REF_SLOTS]
        path = self.make_log(self.full_run("AAAAAA", vp, slots, vp - 0xC6A1B28))
        r = self.run_tool(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("MATCH_REFERENCE_DELTAS", r.stdout)
        self.assertIn("absolute VP_RVA=unresolved", r.stdout)

    def test_uniform_shift_stays_relative(self):
        """A uniform VP-relative shift cannot prove an absolute RVA."""
        # Text slots keep their reference RVAs (same slide as VP), but the
        # vtable itself sits 0x8000 higher against .text, so each VP-si delta
        # grows by exactly 0x8000 while inter-slot gaps are unchanged.
        shift = 0x8000
        vp = REF_VP + 0x120000
        slots = [s + 0x120000 if s else 0 for s in REF_SLOTS]
        vp += shift
        path = self.make_log(self.full_run("BBBBBB", vp, slots, vp - 0xC6A1B28))
        r = self.run_tool(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("UNIFORM_SHIFT_REFERENCE_DELTAS", r.stdout)
        self.assertIn("relative shift=0x8000 absolute VP_RVA=unresolved", r.stdout)

    def test_mismatch_is_consistent_but_requires_manual_review(self):
        """A complete unknown fingerprint is consistent data, not a success."""
        vp = 0x812345678
        slots = [0x811111110, 0x822222220, 0x833333330, 0x844444440,
                 0x855555550, 0x866666660, 0x877777770, 0x888888880, 0x0]
        path = self.make_log(self.full_run("CCCCCC", vp, slots, vp - 0xC6A1B28))
        r = self.run_tool(path, "--json")
        self.assertEqual(r.returncode, 1, r.stderr)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "MISMATCH_MANUAL_REVIEW")
        self.assertTrue(data["run_valid"])
        self.assertEqual(data["absolute_rva"], "unresolved")

    def test_incomplete_run(self):
        """Only a UA beacon, no VP -> INCOMPLETE, exit 1."""
        path = self.make_log([self.beacon("DDDDDD", "UA-Mozilla%2F5.0")])
        r = self.run_tool(path)
        self.assertEqual(r.returncode, 1)
        self.assertIn("INVALID_RUN", r.stdout)

    def test_base_claim_disagreement_flagged(self):
        """Probe BASE claim inconsistent with its own VP -> agree=False."""
        slide = 0x120000
        vp = REF_VP + slide
        slots = [s + slide if s else 0 for s in REF_SLOTS]
        wrong_base = vp - 0xC6A1B28 - 0x4000  # corrupted beacon
        path = self.make_log(self.full_run("EEEEEE", vp, slots, wrong_base))
        r = self.run_tool(path)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("INVALID_RUN", r.stdout)
        self.assertIn("agree=False", r.stdout)
        self.assertIn("MATCH_REFERENCE_DELTAS", r.stdout)  # slots still decide

    def test_zero_required_slot_invalidates_run(self):
        vp = REF_VP + 0x120000
        slots = [s + 0x120000 if s else 0 for s in REF_SLOTS]
        slots[2] = 0
        path = self.make_log(self.full_run("ZEROSLOT", vp, slots,
                                           vp - 0xC6A1B28))
        r = self.run_tool(path, "--json")
        self.assertEqual(r.returncode, 1, r.stderr)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "INVALID_RUN")
        self.assertFalse(data["run_valid"])
        self.assertIn("required slots S0-S7 missing or zero",
                      data["validation_errors"])

    def test_reference_deltas_do_not_confirm_absolute_rva(self):
        """Issue #295 family: same deltas, different absolute VP RVA.

        A matching slot fingerprint validates the walk shape, not the probe's
        hardcoded 0xC6A1B28 base assumption.
        """
        vp = 0x8158EDB28
        deltas = [0x1710B78, 0x1710B48, 0x324C3D8, 0x1710478,
                  0x324C3D8, 0x324C3D8, 0x1ABA728, 0x1710318]
        slots = [vp - delta for delta in deltas] + [0]
        path = self.make_log(self.full_run("FAMILY2", vp, slots,
                                           vp - 0xC6A1B28))
        r = self.run_tool(path, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "MATCH_REFERENCE_DELTAS")
        self.assertTrue(data["run_valid"])
        self.assertEqual(
            data["address_inference"],
            "unresolved: relative slot deltas cannot determine absolute module base")
        self.assertNotIn("base_candidate", data)
        self.assertNotIn("vp_rva_assumed", data)

    def test_uid_filter_and_json(self):
        slide = 0x120000
        vp = REF_VP + slide
        slots = [s + slide if s else 0 for s in REF_SLOTS]
        lines = self.full_run("AAAAAA", vp, slots, vp - 0xC6A1B28)
        lines += self.full_run("BBBBBB", 0x0, [0] * 9, 0x0)
        path = self.make_log(lines)
        r = self.run_tool(path, "--uid", "AAAAAA", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["uid"], "AAAAAA")
        self.assertEqual(data[0]["verdict"], "MATCH_REFERENCE_DELTAS")


class BeaconSummaryTests(unittest.TestCase):
    """Aggregate --summary output across a batch of beacon runs."""

    def make_log(self, lines):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.addCleanup(os.unlink, path)
        return path

    def run_tool(self, path, *extra):
        return subprocess.run([sys.executable, TOOL, path, *extra],
                              capture_output=True, text=True)

    def _good_run(self, uid, extra_vp_slide=0):
        """Produce a valid MATCH_REFERENCE_DELTAS run, optionally reslid."""
        slide = 0x120000 + extra_vp_slide
        vp = REF_VP + slide
        slots = [s + slide if s else 0 for s in REF_SLOTS]
        return BeaconAnalyzerTests.full_run(uid, vp, slots, vp - 0xC6A1B28), vp

    def _invalid_run(self, uid):
        """Produce an INVALID_RUN (missing VP, zero slots)."""
        return [BeaconAnalyzerTests.beacon(uid, "UA-Mozilla%2F5.0")]

    def test_summary_text_format(self):
        """Mix matching, mismatching, and invalid runs; text layout is stable."""
        lines_a, _ = self._good_run("AAAAAA")
        lines_b, _ = self._good_run("BBBBBB", extra_vp_slide=0x7000)
        lines = list(lines_a) + list(lines_b) + self._invalid_run("CCCCCC")
        path = self.make_log(lines)
        r = self.run_tool(path, "--summary")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout.splitlines()
        self.assertEqual(out[0],
                         "runs: total=3 valid=2 valid_matching=2")
        self.assertIn("verdicts:", out)
        self.assertIn("  MATCH_REFERENCE_DELTAS: 2", out)
        self.assertIn("  INVALID_RUN: 1", out)
        self.assertIn("validation_errors:", out)
        # The INVALID run contributes the four completeness errors exactly once:
        self.assertTrue(any("walk not successful: 1" in line for line in out))
        self.assertTrue(any("completion missing: 1" in line for line in out))
        self.assertTrue(any("VP missing or zero: 1" in line for line in out))
        self.assertTrue(any("required slots S0-S7 missing or zero: 1"
                            in line for line in out))
        self.assertTrue(any("invalid UIDs (1): CCCCCC" in line for line in out))
        # Two matching runs with different VPs give two distinct VPs.
        distinct_lines = [l for l in out
                          if l.startswith("distinct VPs among valid matching")]
        self.assertEqual(len(distinct_lines), 1)
        self.assertIn("(2)", distinct_lines[0])

    def test_summary_json(self):
        """--summary --json emits a single aggregate object, not per-run list."""
        lines_a, vp_a = self._good_run("AAAAAA")
        lines_b, vp_b = self._good_run("BBBBBB", extra_vp_slide=0x1000)
        lines = list(lines_a) + list(lines_b) + self._invalid_run("CCCCCC")
        path = self.make_log(lines)
        r = self.run_tool(path, "--summary", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertIsInstance(data, dict)
        self.assertEqual(data["total_runs"], 3)
        self.assertEqual(data["valid_runs"], 2)
        self.assertEqual(data["valid_matching_runs"], 2)
        self.assertEqual(data["verdict_counts"]["MATCH_REFERENCE_DELTAS"], 2)
        self.assertEqual(data["verdict_counts"]["INVALID_RUN"], 1)
        self.assertEqual(sorted(data["valid_matching_uids"]),
                         ["AAAAAA", "BBBBBB"])
        self.assertEqual(data["invalid_uids"], ["CCCCCC"])
        self.assertEqual(sorted(data["distinct_valid_match_vps"]),
                         sorted([hex(vp_a), hex(vp_b)]))

    def test_summary_fails_closed_without_matches(self):
        """Only mismatching data: summary exit is 1, aggregate still prints."""
        vp = 0x812345678
        slots = [0x811111110, 0x822222220, 0x833333330, 0x844444440,
                 0x855555550, 0x866666660, 0x877777770, 0x888888880, 0x0]
        lines = BeaconAnalyzerTests.full_run("MISMATC", vp, slots,
                                             vp - 0xC6A1B28)
        path = self.make_log(lines)
        r = self.run_tool(path, "--summary")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("MISMATCH_MANUAL_REVIEW: 1", r.stdout)
        self.assertIn("valid_matching=0", r.stdout)
        self.assertIn("distinct VPs among valid matching runs (0)", r.stdout)

    def test_summary_collapses_shared_validation_errors(self):
        """A validation error that recurs across runs is counted per-run."""
        lines = self._invalid_run("AAAAAA") + self._invalid_run("BBBBBB")
        path = self.make_log(lines)
        r = self.run_tool(path, "--summary", "--json")
        self.assertEqual(r.returncode, 1, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["total_runs"], 2)
        self.assertEqual(data["valid_runs"], 0)
        # Each invalid run contributes the same four completeness errors once.
        self.assertEqual(data["validation_error_counts"]["walk not successful"],
                         2)
        self.assertEqual(data["validation_error_counts"]["completion missing"],
                         2)
        self.assertEqual(data["validation_error_counts"]["VP missing or zero"],
                         2)
        self.assertEqual(
            data["validation_error_counts"]
                ["required slots S0-S7 missing or zero"],
            2)

    def test_summary_with_uid_filter(self):
        """--summary respects --uid so a reviewer can scope a batch."""
        lines_a, _ = self._good_run("AAAAAA")
        lines_b = self._invalid_run("BBBBBB")
        path = self.make_log(list(lines_a) + lines_b)
        r = self.run_tool(path, "--uid", "AAAAAA", "--summary", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["total_runs"], 1)
        self.assertEqual(data["valid_matching_runs"], 1)
        self.assertEqual(data["valid_matching_uids"], ["AAAAAA"])


if __name__ == "__main__":
    unittest.main()
