"""Offline checks for the p973 GOT-transfer validator."""
import unittest
from tools import validate_p973_got_transfer as v


class ArithmeticTests(unittest.TestCase):
    def test_got_target(self):
        self.assertEqual(v.got_target(), v.GOT_TARGET)

    def test_control_read(self):
        self.assertEqual(v.control_read(), v.CONTROL_READ)


if __name__ == "__main__":
    unittest.main()
