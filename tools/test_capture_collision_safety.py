#!/usr/bin/env python3
"""Offline regressions for collision-safe Python capture persistence.

These tests call the real ``_save_capture`` helper in a temporary checkout
layout.  They do not open a network connection or send a probe.
"""

import contextlib
import errno
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


TOOLS_DIR = Path(__file__).resolve().parent
SENDER_PATH = TOOLS_DIR / "send_probe.py"
FIXED_STAMP = "20240102_030405"


def _load_sender():
    spec = importlib.util.spec_from_file_location("capture_collision_sender", SENDER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load %s" % SENDER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def _in_directory(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def _symlink_or_skip(testcase, link, target, target_is_directory=False):
    """Create a symlink, skipping when the platform refuses the privilege."""
    try:
        link.symlink_to(target, target_is_directory=target_is_directory)
    except (OSError, NotImplementedError) as exc:
        testcase.skipTest("symlink creation is unavailable: %s" % exc)


class CaptureCollisionSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory(prefix="capture-collision-")
        self.addCleanup(self.tempdir.cleanup)
        self.checkout = Path(self.tempdir.name) / "checkout"
        self.run_dir = self.checkout / "run"
        self.probe = self.checkout / "probes" / "phase_collision" / "same_probe.lua"
        self.probe.parent.mkdir(parents=True)
        self.run_dir.mkdir(parents=True)
        self.probe.write_text("-- offline fixture\n", encoding="utf-8")
        self.sender = _load_sender()
        # _results_dir derives the checkout's probes root from module __file__.
        self.sender.__file__ = str(self.checkout / "tools" / "send_probe.py")

    def _save(self, response, metadata, write_metadata=True):
        with _in_directory(self.run_dir), mock.patch.object(
            self.sender, "_timestamp", return_value=FIXED_STAMP
        ), contextlib.redirect_stdout(io.StringIO()):
            return self.sender._save_capture(
                self.probe, response, metadata, write_metadata=write_metadata
            )

    @property
    def legacy_dir(self):
        return self.run_dir / "details" / "phase_collision"

    @property
    def legacy_stem(self):
        return "same_probe_%s" % FIXED_STAMP

    def test_same_timestamp_metadata_runs_keep_distinct_matched_pairs(self):
        first_txt, first_json = self._save(b"first response", {"run": 1})
        second_txt, second_json = self._save(b"second response", {"run": 2})

        self.assertEqual(first_txt.name, self.legacy_stem + ".txt")
        self.assertEqual(first_json.name, self.legacy_stem + ".json")
        self.assertEqual(first_txt.parent, Path("details/phase_collision"))
        self.assertNotEqual(first_txt, second_txt)
        self.assertEqual(second_txt.name, first_txt.name)
        self.assertEqual(second_json.name, first_json.name)
        self.assertEqual(second_txt.parent, second_json.parent)
        self.assertFalse(second_txt.is_absolute())
        self.assertFalse(second_json.is_absolute())
        self.assertEqual(second_txt.parent.parent, Path("details/phase_collision"))

        saved_txt = sorted((self.run_dir / "details").rglob("*.txt"))
        saved_json = sorted((self.run_dir / "details").rglob("*.json"))
        self.assertEqual(len(saved_txt), 2)
        self.assertEqual(len(saved_json), 2)
        self.assertEqual({path.read_bytes() for path in saved_txt},
                         {b"first response", b"second response"})
        records = [json.loads(path.read_text(encoding="utf-8")) for path in saved_json]
        self.assertEqual({record["run"] for record in records}, {1, 2})
        for record, meta_path in zip(records, saved_json):
            self.assertFalse(Path(record["output_path"]).is_absolute())
            self.assertFalse(Path(record["metadata_path"]).is_absolute())
            output_path = self.run_dir / record["output_path"]
            recorded_meta_path = self.run_dir / record["metadata_path"]
            self.assertTrue(output_path.is_file())
            self.assertEqual(recorded_meta_path, meta_path)
            self.assertEqual(output_path.parent, meta_path.parent)

    def test_collision_keeps_relative_paths_when_mkdtemp_returns_absolute(self):
        self.legacy_dir.mkdir(parents=True)
        (self.legacy_dir / (self.legacy_stem + ".txt")).write_bytes(b"older capture")
        real_mkdtemp = tempfile.mkdtemp

        def absolute_mkdtemp(*args, **kwargs):
            return os.path.realpath(real_mkdtemp(*args, **kwargs))

        with mock.patch.object(self.sender.tempfile, "mkdtemp", side_effect=absolute_mkdtemp):
            out_path, meta_path = self._save(b"new capture", {"run": "abs-mkdtemp"})

        self.assertFalse(out_path.is_absolute())
        self.assertFalse(meta_path.is_absolute())
        self.assertEqual(out_path.parent.parent, Path("details/phase_collision"))
        self.assertEqual(out_path.parent, meta_path.parent)
        record = json.loads((self.run_dir / meta_path).read_text(encoding="utf-8"))
        self.assertFalse(Path(record["output_path"]).is_absolute())
        self.assertFalse(Path(record["metadata_path"]).is_absolute())
        self.assertEqual(record["output_path"], str(out_path))
        self.assertEqual(record["metadata_path"], str(meta_path))

    def test_same_timestamp_silent_metadata_runs_keep_distinct_empty_pairs(self):
        first_txt, first_json = self._save(b"", {"run": "first"})
        second_txt, second_json = self._save(b"", {"run": "second"})

        self.assertNotEqual(first_txt, second_txt)
        self.assertEqual(second_txt.parent, second_json.parent)
        self.assertEqual((self.run_dir / first_txt).read_bytes(), b"")
        self.assertEqual((self.run_dir / second_txt).read_bytes(), b"")
        records = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in sorted((self.run_dir / "details").rglob("*.json"))
        ]
        self.assertEqual({record["run"] for record in records}, {"first", "second"})

    def test_noncolliding_response_keeps_legacy_root_filename(self):
        out_path, meta_path = self._save(
            b"ordinary", {"unused": True}, write_metadata=False
        )

        self.assertEqual(out_path, Path("details/phase_collision") /
                         (self.legacy_stem + ".txt"))
        self.assertIsNone(meta_path)
        self.assertEqual((self.run_dir / out_path).read_bytes(), b"ordinary")

    def test_unserializable_metadata_does_not_publish_an_unmatched_capture(self):
        with self.assertRaises(TypeError):
            self._save(b"response", {"not_json": object()})

        results = self.run_dir / "details"
        saved_files = list(results.rglob("*")) if results.exists() else []
        self.assertEqual([path for path in saved_files if path.is_file()], [])

    def test_collision_and_unserializable_metadata_leave_prior_capture_and_no_run_dir(self):
        self.legacy_dir.mkdir(parents=True)
        legacy_txt = self.legacy_dir / (self.legacy_stem + ".txt")
        legacy_txt.write_bytes(b"older capture")

        with self.assertRaises(TypeError) as caught:
            self._save(b"new capture", {"not_json": object()})

        self.assertIs(type(caught.exception), TypeError)
        self.assertIn("not JSON serializable", str(caught.exception))
        self.assertEqual(legacy_txt.read_bytes(), b"older capture")
        self.assertEqual(list(self.legacy_dir.iterdir()), [legacy_txt])

    def test_collision_serialization_cleanup_failure_keeps_primary_typeerror_and_diagnostics(self):
        self.legacy_dir.mkdir(parents=True)
        legacy_txt = self.legacy_dir / (self.legacy_stem + ".txt")
        legacy_txt.write_bytes(b"older capture")

        def fail_rmdir(path):
            raise OSError(errno.EACCES, "injected collision directory cleanup failure", path)

        with mock.patch.object(Path, "rmdir", autospec=True, side_effect=fail_rmdir):
            with self.assertRaises(TypeError) as caught:
                self._save(b"new capture", {"not_json": object()})

        self.assertIs(type(caught.exception), TypeError)
        self.assertIn("not JSON serializable", str(caught.exception))
        notes = list(getattr(caught.exception, "__notes__", ()))
        notes.extend(getattr(caught.exception, "_capture_cleanup_notes", ()))
        self.assertTrue(any("collision directory cleanup failed" in note for note in notes))

    def test_existing_capture_symlink_is_not_followed_or_overwritten(self):
        self.legacy_dir.mkdir(parents=True)
        protected = self.checkout / "protected-by-symlink.txt"
        protected.write_bytes(b"do not overwrite")
        legacy_txt = self.legacy_dir / (self.legacy_stem + ".txt")
        _symlink_or_skip(self, legacy_txt, protected)

        out_path, meta_path = self._save(b"new capture", {"run": "safe"})

        self.assertEqual(protected.read_bytes(), b"do not overwrite")
        self.assertNotEqual(self.run_dir / out_path, legacy_txt)
        self.assertFalse((self.run_dir / out_path).is_symlink())
        self.assertEqual((self.run_dir / out_path).read_bytes(), b"new capture")
        self.assertEqual((self.run_dir / out_path).parent,
                         (self.run_dir / meta_path).parent)

    def test_symlinked_results_component_does_not_create_phase_outside(self):
        outside = self.checkout / "outside"
        outside.mkdir()
        _symlink_or_skip(self, self.run_dir / "details", outside, target_is_directory=True)

        with self.assertRaisesRegex(OSError, "symlinked capture directory"):
            self._save(b"capture", {"run": "safe"})

        self.assertFalse((outside / "phase_collision").exists())

    def test_existing_metadata_sidecar_routes_pair_without_overwriting_it(self):
        self.legacy_dir.mkdir(parents=True)
        legacy_json = self.legacy_dir / (self.legacy_stem + ".json")
        legacy_json.write_text('{"preexisting": true}\n', encoding="utf-8")

        out_path, meta_path = self._save(b"capture", {"run": "new"})

        self.assertEqual(legacy_json.read_text(encoding="utf-8"),
                         '{"preexisting": true}\n')
        self.assertNotEqual((self.run_dir / meta_path), legacy_json)
        self.assertEqual((self.run_dir / out_path).parent,
                         (self.run_dir / meta_path).parent)
        record = json.loads((self.run_dir / meta_path).read_text(encoding="utf-8"))
        self.assertEqual(record["output_path"], str(out_path))
        self.assertEqual(record["metadata_path"], str(meta_path))

    def test_orphaned_metadata_sidecar_routes_raw_only_capture_to_run_dir(self):
        self.legacy_dir.mkdir(parents=True)
        legacy_json = self.legacy_dir / (self.legacy_stem + ".json")
        legacy_json.write_text('{"stale": true}\n', encoding="utf-8")

        out_path, meta_path = self._save(b"capture", {"unused": True},
                                         write_metadata=False)

        self.assertIsNone(meta_path)
        self.assertEqual(legacy_json.read_text(encoding="utf-8"),
                         '{"stale": true}\n')
        self.assertNotEqual(self.run_dir / out_path,
                            self.legacy_dir / (self.legacy_stem + ".txt"))
        self.assertEqual((self.run_dir / out_path).read_bytes(), b"capture")

    def test_sidecar_failure_removes_new_raw_capture_and_empty_collision_dir(self):
        self.legacy_dir.mkdir(parents=True)
        legacy_txt = self.legacy_dir / (self.legacy_stem + ".txt")
        legacy_txt.write_bytes(b"older capture")
        original_write = self.sender._write_new_file
        calls = []

        def fail_second_write(path, content):
            calls.append(path)
            if len(calls) == 2:
                raise OSError("injected sidecar write failure")
            return original_write(path, content)

        with mock.patch.object(self.sender, "_write_new_file", side_effect=fail_second_write):
            with self.assertRaisesRegex(OSError, "injected sidecar write failure"):
                self._save(b"new capture", {"run": "new"})

        self.assertEqual(legacy_txt.read_bytes(), b"older capture")
        self.assertEqual(list(self.legacy_dir.iterdir()), [legacy_txt])

    def test_sidecar_failure_does_not_remove_foreign_raw_replacement(self):
        self.legacy_dir.mkdir(parents=True)
        (self.legacy_dir / (self.legacy_stem + ".txt")).write_bytes(b"older capture")
        foreign = self.checkout / "foreign-raw.txt"
        foreign.write_bytes(b"foreign replacement")
        original_write = self.sender._write_new_file
        calls = []

        primary = OSError(errno.EIO, "injected sidecar write failure")

        def replace_raw_then_fail_sidecar(path, content):
            calls.append(path)
            if len(calls) == 2:
                foreign.replace(calls[0])
                raise primary
            return original_write(path, content)

        with mock.patch.object(self.sender, "_write_new_file",
                               side_effect=replace_raw_then_fail_sidecar):
            with self.assertRaisesRegex(OSError, "injected sidecar write failure") as caught:
                self._save(b"new capture", {"run": "new"})

        foreign_raw = self.run_dir / calls[0]
        self.assertEqual(foreign_raw.read_bytes(), b"foreign replacement")
        self.assertIs(caught.exception, primary)
        self.assertEqual(caught.exception.errno, errno.EIO)
        notes = list(getattr(caught.exception, "__notes__", ()))
        notes.extend(getattr(caught.exception, "_capture_cleanup_notes", ()))
        self.assertTrue(any("collision directory cleanup failed" in note for note in notes))


if __name__ == "__main__":
    unittest.main()
