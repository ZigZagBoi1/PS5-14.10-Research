"""Tests for the kernel decompilation manifest validator."""

import csv
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools.verify_kernel_decomp_manifest import (
    validate_manifest,
    validate_manifest_against_tree,
)


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools" / "verify_kernel_decomp_manifest.py"
MANIFEST = ROOT / "details" / "kernel-decomp" / "MANIFEST.csv"
HEADER = ["path", "group", "filename", "size_bytes", "git_blob_sha"]
VALID_ROW = [
    "details/kernel-decomp/decomp/bzero.c",
    "decomp",
    "bzero.c",
    "796",
    "0123456789abcdef0123456789abcdef01234567",
]


def read_manifest_rows(path):
    with path.open("r", encoding="utf-8", newline="") as stream:
        rows = list(csv.reader(stream))
    return rows[0], rows[1:]


def write_rows(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)
    return path


class KernelDecompManifestStructureTests(unittest.TestCase):
    def write_manifest(self, rows, header=HEADER):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = Path(temp_dir.name) / "MANIFEST.csv"
        return write_rows(path, header, rows)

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


class KernelDecompManifestTreeTests(unittest.TestCase):
    """Tamper tests: the tree cross-check must fail closed on drift.

    All tampering happens on copies in a temp directory; the real manifest is
    never modified.
    """

    def tampered_copy(self, mutate):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        header, rows = read_manifest_rows(MANIFEST)
        mutate(rows)
        path = Path(temp_dir.name) / "MANIFEST.csv"
        return write_rows(path, header, rows)

    def test_wrong_size_is_rejected_against_tree(self):
        def mutate(rows):
            rows[0][3] = str(int(rows[0][3]) + 1)

        path = self.tampered_copy(mutate)
        with self.assertRaisesRegex(ValueError, "size mismatch"):
            validate_manifest_against_tree(path, root=ROOT)

    def test_well_formed_wrong_blob_sha_is_rejected_against_tree(self):
        def mutate(rows):
            rows[0][4] = "0" * 40

        path = self.tampered_copy(mutate)
        with self.assertRaisesRegex(ValueError, "git blob SHA mismatch"):
            validate_manifest_against_tree(path, root=ROOT)

    def test_deleted_row_is_rejected_against_tree(self):
        def mutate(rows):
            rows.pop(0)

        path = self.tampered_copy(mutate)
        with self.assertRaisesRegex(ValueError, "manifest incomplete"):
            validate_manifest_against_tree(path, root=ROOT)

    def test_unknown_path_is_rejected_against_tree(self):
        def mutate(rows):
            group = rows[0][1]
            rows[0][0] = f"details/kernel-decomp/{group}/no_such_file.c"
            rows[0][2] = "no_such_file.c"

        path = self.tampered_copy(mutate)
        with self.assertRaisesRegex(ValueError, "path not in git tree"):
            validate_manifest_against_tree(path, root=ROOT)

    def test_extra_worktree_c_file_is_rejected(self):
        extra = ROOT / "details" / "kernel-decomp" / "decomp" / "zz_extra_tamper_probe.c"
        extra.write_text("/* tamper probe */\n", encoding="utf-8")
        self.addCleanup(extra.unlink, missing_ok=True)
        with self.assertRaisesRegex(ValueError, "not in manifest"):
            validate_manifest_against_tree(MANIFEST, root=ROOT)

    def test_missing_git_fails_closed(self):
        if shutil.which("git") is None:
            self.skipTest("git not available in this environment")
        empty_bin = tempfile.TemporaryDirectory()
        self.addCleanup(empty_bin.cleanup)
        env = dict(os.environ)
        env["PATH"] = empty_bin.name
        with self.assertRaisesRegex(ValueError, "failed closed"):
            # PATH without git: the validator must refuse, not silently pass.
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = empty_bin.name
            try:
                validate_manifest_against_tree(MANIFEST, root=ROOT)
            finally:
                os.environ["PATH"] = old_path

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

    def test_command_line_validator_rejects_tampered_manifest(self):
        def mutate(rows):
            rows[0][3] = str(int(rows[0][3]) + 1)

        path = self.tampered_copy(mutate)
        proc = subprocess.run(
            [sys.executable, str(RUNNER), "--manifest", str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("size mismatch", proc.stderr)


if __name__ == "__main__":
    unittest.main()
