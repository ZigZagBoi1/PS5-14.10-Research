#!/usr/bin/env python3
"""Pins for findings/REMAINING_CVE_TRIAGE.md.

The triage note's value is that every "blocked" or "untested" verdict points at
a committed line. These tests hold those lines: the 54a capture, the FINDINGS
console-device line, the scene-research CVE headings, the 13.60 sendfile entry,
and the absence of KTLS strings in the captured data range.

Offline and read-only.
"""

import json
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DUMPS = ROOT / "findings" / "dumps_13.60"
NOTE = ROOT / "findings" / "REMAINING_CVE_TRIAGE.md"
SCENE = ROOT / "findings" / "research" / "scene_research_oct2026.md"
FINDINGS = ROOT / "findings" / "FINDINGS.md"
ATTACK = ROOT / "findings" / "ATTACK_SURFACE.md"
INDEX = ROOT / "findings" / "PROBE_INDEX.md"
RESULT_54A = ROOT / "details" / "54a_dsp_access_check_20261018_032254.txt"
PROBE_54A = ROOT / "probes" / "phase10_untested_theories" / "54a_dsp_access_check.lua"


class ResultCitationTests(unittest.TestCase):
    def test_54a_capture_records_the_control_and_the_three_failures(self):
        lines = RESULT_54A.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[2], "/dev/null: OPEN_OK fd=22 (closing immediately)")
        for i, path in ((4, "/dev/dsp"), (5, "/dev/dsp0.0"), (6, "/dev/sndstat")):
            self.assertEqual(
                lines[i],
                f"{path}: OPEN_DENIED_OR_ABSENT ret=0xffffffffffffffffffffffff")
        self.assertIn("RESULT_LIMIT: accessibility only", "\n".join(lines))

    def test_54a_source_states_its_own_scope(self):
        source = PROBE_54A.read_text(encoding="utf-8")
        self.assertIn("open/close only; no mmap or ioctl", source)
        self.assertIn("CRASH_CLASS: LOW", source)

    def test_findings_blocks_console_and_tty(self):
        text = FINDINGS.read_text(encoding="utf-8")
        self.assertIn(
            "`/dev/console`, `/dev/tty`, `/dev/bpf`, `/dev/crypto`, `/dev/pf` all blocked",
            text)

    def test_attack_surface_lists_ioctl_as_blocked(self):
        text = ATTACK.read_text(encoding="utf-8")
        self.assertIn("| `ioctl` | 54 | Blocked |", text)

    def test_probe_index_records_sys622_device_context_failure(self):
        text = INDEX.read_text(encoding="utf-8")
        self.assertIn("0x800E0001", text)


class SceneResearchTests(unittest.TestCase):
    def test_the_four_cves_are_named_where_the_note_says(self):
        # Locate by content, not line index: the scene document gains sections
        # over time and a line pin silently rots.
        text = SCENE.read_text(encoding="utf-8")
        for heading in (
            "**CVE-2026-49417 - /dev/dsp close-while-mapped UAF**",
            "**CVE-2026-45257 - KTLS receive page cache overwrite**",
            "**CVE-2026-49416 - vt(4) CONS_HISTORY ioctl overflow**",
            "**CVE-2026-49414 - ELF ASLR disable for setuid PIE**",
        ):
            self.assertIn(heading, text, heading)


class SendfileArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (DUMPS / "kernel_text.bin").read_bytes()
        cls.index = {e["num"]: e for e in
                     json.loads((DUMPS / "sysent_index.json").read_text())["entries"]}

    def test_sendfile_slot_and_body(self):
        entry = self.index[393]
        self.assertEqual(entry["narg"], 7)
        slot = int(entry["sy_call_off"], 16)
        self.assertEqual(slot, 0x265B88)
        rel = struct.unpack_from("<i", self.text, slot + 1)[0]
        self.assertEqual((slot + 5 + rel) & 0xFFFFFFFFFFFFFFFF, 0x8340E0)

    def test_sendfile_copies_in_a_0x20_byte_hdtr(self):
        # mov edx,0x20 at 0x834150 then call 0x259280 (copyin) at 0x834158.
        self.assertEqual(self.text[0x834150:0x834155], bytes.fromhex("ba20000000"))
        self.assertEqual(self.text[0x834158], 0xE8)
        rel = struct.unpack_from("<i", self.text, 0x834159)[0]
        self.assertEqual((0x834158 + 5 + rel) & 0xFFFFFFFFFFFFFFFF, 0x259280)

    def test_data_range_has_no_ktls_string(self):
        data = (DUMPS / "kernel_data.bin").read_bytes()
        for needle in (b"ktls", b"KTLS", b"SO_TXTLS"):
            self.assertEqual(data.count(needle), 0, needle)


class CorpusAbsenceTests(unittest.TestCase):
    """Check current live-capture evidence for the remaining CVE paths."""

    def _corpus_text(self) -> str:
        chunks = []
        for path in ROOT.glob("details/**/*.txt"):
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        return "\n".join(chunks)

    def test_sendfile_live_capture_records_failed_shapes(self):
        capture = ROOT / "details/phase15_native_sysent/58d_shm_sendfile_reachability_20261019_185429.txt"
        output = capture.read_text(encoding="utf-8", errors="replace")
        self.assertIn("sendfile(flags=0): ret=-1", output)
        self.assertIn("sendfile(SF_NOCACHE): ret=-1", output)

    def test_execve_captures_are_documented_reachability_checks(self):
        corpus = self._corpus_text().lower()
        for needle in ("make_syscall(59)", "sc_execve"):
            self.assertNotIn(needle, corpus, needle)
        capture_name = "184a_new_cve_reachability_20261022_122318.txt"
        allowed = {
            capture_name,
            # 93d5/93d8 record execve(NULL)/fexecve(0) reachability only;
            # none executes a file. 93d6/93d7 make the same fexecve(0) call
            # but their captures do not contain an execve line.
            "93d5_rack_tcp_probe_20261105_090502.txt",
            "93d8_mmap_noread_20261105_091044.txt",
        }
        elsewhere = []
        for path in ROOT.glob("details/**/*.txt"):
            if path.name in allowed:
                continue
            if "execve(" in path.read_text(encoding="utf-8", errors="replace").lower():
                elsewhere.append(str(path.relative_to(ROOT)))
        self.assertEqual(elsewhere, [], "execve( recorded outside allowed captures")
        capture = (
            ROOT / "details/phase22_cve_hunt" / capture_name
        ).read_text(encoding="utf-8", errors="replace")
        self.assertIn("execve(/nonexistent)=-1", capture)
        self.assertIn("execve(/bin/sh)=-1", capture)

    def test_execve_probe_calls_are_limited_to_reachability_probes(self):
        allowed = {
            "93d5_rack_tcp_probe.lua",
            "93d6_dev_mmap_scan.lua",
            "93d7_dev_mmap_safe.lua",
            "93d8_mmap_noread.lua",
        }
        call = re.compile(r"\bmk\s*\(\s*(?:59|492)\s*\)")
        offenders = []
        for path in (ROOT / "probes").rglob("*.lua"):
            if path.name in allowed:
                continue
            if call.search(path.read_text(encoding="utf-8", errors="replace")):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [], "exec probe call outside reachability probes")

    def test_no_setuid_mention_in_the_corpus(self):
        self.assertNotIn("setuid", self._corpus_text().lower())


class NoteTests(unittest.TestCase):
    def test_note_has_a_row_for_every_cve(self):
        text = NOTE.read_text(encoding="utf-8")
        for cve in ("49417", "45257", "49416", "49414"):
            self.assertIn(f"| {cve} |", text)

    def test_note_states_the_limits(self):
        text = NOTE.read_text(encoding="utf-8")
        self.assertIn("not evidence of absence", text)
        self.assertIn("Blocked at the tested open path", text)
        self.assertIn("No CVE is assessed here", text)

    def test_note_links_only_files_that_exist_on_master(self):
        text = NOTE.read_text(encoding="utf-8")
        import re
        for target in re.findall(r"\]\(([A-Za-z0-9_.-]+\.md)\)", text):
            candidates = [ROOT / "findings" / target, ROOT / target]
            self.assertTrue(any(p.exists() for p in candidates), target)


if __name__ == "__main__":
    unittest.main()
