"""Tests for the bounded no-console offline verifier."""

from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools" / "verify_offline.py"


class OfflineVerificationCliTests(unittest.TestCase):
    def test_empty_selected_modules_are_a_setup_error(self):
        from tools import verify_offline

        original_modules = verify_offline.SAFE_TEST_MODULES
        self.addCleanup(setattr, verify_offline, "SAFE_TEST_MODULES", original_modules)
        verify_offline.SAFE_TEST_MODULES = ()

        stream = __import__("io").StringIO()
        original_stderr = sys.stderr
        self.addCleanup(setattr, sys, "stderr", original_stderr)
        sys.stderr = stream

        self.assertEqual(verify_offline.main([]), 2)
        self.assertIn("offline verification setup error", stream.getvalue())

    def test_empty_selected_module_remains_a_setup_error(self):
        from tools import verify_offline

        class EmptyLoader:
            def loadTestsFromName(self, module_name):
                return unittest.TestSuite()

        original_modules = verify_offline.SAFE_TEST_MODULES
        self.addCleanup(setattr, verify_offline, "SAFE_TEST_MODULES", original_modules)
        verify_offline.SAFE_TEST_MODULES = ("tests.empty",)

        with self.assertRaisesRegex(RuntimeError, "selected module has no tests: tests.empty"):
            verify_offline.build_suite(EmptyLoader())

    def test_run_suite_propagates_a_selected_test_failure(self):
        from tools import verify_offline

        self.assertTrue(callable(getattr(verify_offline, "run_suite", None)))

        class FailingTest(unittest.TestCase):
            def runTest(self):
                self.fail("intentional failure")

        stream = __import__("io").StringIO()
        self.assertEqual(verify_offline.run_suite(unittest.TestSuite([FailingTest()]), stream), 1)

    def test_default_run_executes_the_bounded_suite(self):
        proc = subprocess.run(
            [sys.executable, str(RUNNER)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Ran ", proc.stderr)
        self.assertIn("OK", proc.stderr)

    def test_list_is_sorted_and_uses_only_the_bounded_suite(self):
        proc = subprocess.run(
            [sys.executable, str(RUNNER), "--list"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        modules = tuple(line for line in proc.stdout.splitlines() if line)
        self.assertEqual(modules, tuple(sorted(modules)))
        self.assertEqual(modules, (
            "tests.test_audit_research",
            "tests.test_kernel_decomp_manifest",
            "tools.test_analyze_oracle_scan",
            "tools.test_analyze_result",
            "tools.test_audit_p693_walk",
            "tools.test_beacon_validity",
            "tools.test_browser_runner_capture",
            "tools.test_browser_runner_http",
            "tools.test_browser_runner_paths",
            "tools.test_canvas_state_geometry",
            "tools.test_check_lua_syntax",
            "tools.test_cited_evidence",
            "tools.test_data_gather_walk",
            "tools.test_decode_fault_scan",
            "tools.test_deep_result_scanner",
            "tools.test_dns_tools",
            "tools.test_evidence_pins",
            "tools.test_extract_ioctl_catalog",
            "tools.test_fault_oracle_boundary",
            "tools.test_fontface_abi_contracts",
            "tools.test_fonts_oracle_polarity",
            "tools.test_galberik_crosscheck",
            "tools.test_handler_claim_audit",
            "tools.test_handler_ptrfree",
            "tools.test_jailbreak_dns",
            "tools.test_layout_pages",
            "tools.test_p691_rip2_slots",
            "tools.test_parse_beacons",
            "tools.test_probe_js_syntax",
            "tools.test_regen_archives",
            "tools.test_remaining_cve_triage",
            "tools.test_render_progress",
            "tools.test_state",
            "tools.test_sys622_bitmap",
            "tools.test_sys622_prose",
            "tools.test_syscall_labels",
            "tools.test_task_db",
            "tools.test_tester_hub_loader",
            "tools.test_tester_hub_stages",
            "tools.test_umtx454_correction",
            "tools.test_v88_forge_geometry",
            "tools.test_validate_galberik_offsets",
            "tools.test_validate_p693_free",
            "tools.test_validate_p973_got_transfer",
            "tools.test_vps_setup",
            "tools.test_webkit_false_positive",
        ))



if __name__ == "__main__":
    unittest.main()
