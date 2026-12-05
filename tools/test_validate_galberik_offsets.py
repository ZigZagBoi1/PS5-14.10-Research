"""Offline checks for the galberik offset validator."""
import unittest
from pathlib import Path

from tools import validate_galberik_offsets as v

ROOT = Path(__file__).resolve().parent.parent


class NormalizationTests(unittest.TestCase):
    def test_client_ap_normalizes(self):
        self.assertEqual(v.normalize_client_ap(), v.LOCAL_1410_CLIENT_VP)
        self.assertEqual(v.EXTERNAL_1410_CLIENT_AP + v.TEXT_TO_IMAGE_BIAS, v.LOCAL_1410_CLIENT_VP)

    def test_ret_normalizes(self):
        self.assertEqual(v.normalize_ret(), v.LOCAL_1410_COMMON_STUB)
        self.assertEqual(v.EXTERNAL_1410_RET + v.TEXT_TO_IMAGE_BIAS, v.LOCAL_1410_COMMON_STUB)

    def test_module_lands_above_first_xo(self):
        self.assertTrue(v.module_above_first_xo())


class FourBootTests(unittest.TestCase):
    def test_rows_keep_relative_geometry(self):
        self.assertEqual(v.check_four_boot_rows(), [])


class P818Tests(unittest.TestCase):
    def test_slides_keep_distance_and_offset(self):
        self.assertEqual(v.check_p818_slides(), [])


if __name__ == "__main__":
    unittest.main()
