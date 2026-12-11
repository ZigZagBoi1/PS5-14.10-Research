"""Tests for the kernel decompilation manifest validator."""

import csv
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.verify_kernel_decomp_manifest import validate_manifest


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools" / "verify_kernel_decomp_manifest.py"
HEADER = ["path", "group", "filename", "size_bytes", "git_blob_sha"]
VALID_ROW = [
    "details/kernel-decomp/decomp/bzero.c",
    "decomp",
    "bzero.c",
    "796",
    "0123456789abcdef0123456789abcdef01234567",
]


class KernelDecompManifestTests(unittest.TestCase):
    def write_manifest(self, rows, header=HEADER):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = Path(temp_dir.name) / "MANIFEST.csv"
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(header)
            writer.writerows(rows)
        return path

    def test_valid_row_is_counted(self):
        path = self.write_manifest([VALID_ROW])
        count, groups = validate_manifest(path)
        self.assertEqual(count, 1)
        self.assertEqual(groups, {"decomp": 1})

    def test_duplicate_paths_are_rejected(self):
        path = self.write_manifest([VALID_ROW, VALID_ROW])
        with self.assertRaisesRegex(ValueError, "duplicate path"):
            validate_manifest(path)

    def test_paths_outside_the_kernel_decomp_corpus_are_rejected(self):
        row = VALID_ROW.copy()
        row[0] = "details/other/bzero.c"
        path = self.write_manifest([row])
        with self.assertRaisesRegex(ValueError, "outside expected corpus"):
            validate_manifest(path)

    def test_group_must_match_the_path(self):
        row = VALID_ROW.copy()
        row[1] = "decomp_ioctl"
        path = self.write_manifest([row])
        with self.assertRaisesRegex(ValueError, "group does not match"):
            validate_manifest(path)

    def test_invalid_git_blob_id_is_rejected(self):
        row = VALID_ROW.copy()
        row[4] = "not-a-git-blob-id"
        path = self.write_manifest([row])
        with self.assertRaisesRegex(ValueError, "invalid Git blob object ID"):
            validate_manifest(path)

    def test_repository_snapshot_passes_command_line_validator(self):
        proc = subprocess.run(
            [sys.executable, str(RUNNER)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Validated 417 entries across 7 groups.", proc.stdout)


if __name__ == "__main__":
    unittest.main()
