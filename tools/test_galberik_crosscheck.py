"""Offline regression checks for the galberik-userland cross-verification."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
CROSSCHECK = ROOT / "findings" / "GALBERIK_USERLAND_CROSSCHECK_2026-11-29.md"
P818 = ROOT / "details" / "p818_fw1400_rva_20261118.md"
P973 = ROOT / "details" / "p973_fw1400_got_transfer_20261118.md"
README = ROOT / "README.md"
CHAIN = ROOT / "findings" / "WEBKIT_FONTFACE_EXPLOIT_CHAIN_ANALYSIS.md"
V88 = ROOT / "findings" / "V88_FORGE_GEOMETRY_RECONCILIATION.md"
FW1400_LAYOUT = ROOT / "findings" / "FONTFACE_WEAKHASHSET_LAYOUT_1400.md"

TEXT_TO_IMAGE_BIAS = 0x4000000
EXTERNAL_1410_CLIENT_AP = 0x324DB28
EXTERNAL_1410_RET = 0x1750
LOCAL_1410_CLIENT_VP = 0x724DB28
LOCAL_1410_COMMON_STUB = 0x4001750
FW1400_VP_TO_XO_DISTANCE = 0x7F00000


def read(path):
    return path.read_text(encoding="utf-8")


class OffsetOriginTests(unittest.TestCase):
    def test_1410_client_address_point_normalizes_to_measured_rva(self):
        self.assertEqual(
            EXTERNAL_1410_CLIENT_AP + TEXT_TO_IMAGE_BIAS,
            LOCAL_1410_CLIENT_VP,
        )

    def test_1410_ret_normalizes_to_measured_common_stub(self):
        self.assertEqual(
            EXTERNAL_1410_RET + TEXT_TO_IMAGE_BIAS,
            LOCAL_1410_COMMON_STUB,
        )

    def test_copied_1400_table_places_module_above_measured_xo_boundary(self):
        # external module = VP - client_ap; first XO page = VP - distance.
        # A smaller subtracted delta therefore produces the higher address.
        self.assertLess(EXTERNAL_1410_CLIENT_AP, FW1400_VP_TO_XO_DISTANCE)
        vp = 0x811F01B28
        module = vp - EXTERNAL_1410_CLIENT_AP
        first_xo = vp - FW1400_VP_TO_XO_DISTANCE
        self.assertGreater(module, first_xo)

    def test_1400_absolute_rva_is_not_promoted_to_measured(self):
        text = read(P818)
        self.assertIn("VP-to-first-exec-page distance = `0x7F00000`", text)
        self.assertIn("**[M]**", text)
        self.assertIn("CSSFontFaceSet vtable RVA = `0x7F00B28` | **[I]**", text)
        self.assertIn("Absolute base = first execute-only page | **[I]**", text)

    def test_only_vp_relative_transfer_is_corroborated(self):
        text = read(P973)
        self.assertIn("VP-relative vtable slots (s0-s7) | transfers", text)
        self.assertIn("base-relative import GOT (`+0x3350850`) | does not transfer", text)


class DocumentationScopeTests(unittest.TestCase):
    def test_crosscheck_pins_both_sources(self):
        text = read(CROSSCHECK)
        self.assertIn("3fa81784038cde01a241e3de909d74da77b2a0e7", text)
        self.assertIn("f66baea9", text)
        self.assertIn("Tracking issue:** #334", text)

    def test_external_1410_execution_is_not_presented_as_local_measurement(self):
        text = read(CROSSCHECK)
        self.assertIn("not** a locally corroborated 14.10 end-to-end chain", text)
        self.assertIn("externally attested / [I] source-inferred", text)
        self.assertIn("No 14.10 `VERDICT`, `PIVOT_POST`", text)

    def test_weakptr_layout_is_build_scoped_in_summary_docs(self):
        for path in (README, CHAIN, V88):
            with self.subTest(path=path.name):
                text = read(path)
                self.assertIn("14.00", text)
                self.assertIn("14.10", text)
                self.assertRegex(text, r"\+0x08")
                self.assertRegex(text, r"\+0x10")
        self.assertIn("`m_ptr` at **+0x08**", read(FW1400_LAYOUT))

    def test_crosscheck_does_not_call_1410_gadget_table_verified(self):
        text = read(CROSSCHECK)
        self.assertIn("Only these two addresses are numerically corroborated", text)
        self.assertIn("lack local byte or symbol confirmation", text)
        self.assertIn("shared 14.00/14.10 table remains [R] and conflicts with our [M] boundary result", text)

    def test_external_1400_console_datapoint_is_attributed_and_scoped(self):
        text = read(CROSSCHECK)
        self.assertIn("sanechkin79", text)
        self.assertIn("galberik-userland/issues/4", text)
        self.assertIn("external [M] console result attributed to sanechkin79", text)
        self.assertIn("It says nothing about 14.10. The 14.10 status below is unchanged.", text)

    def test_external_beacon_deltas_are_not_claimed_as_independent_rvas(self):
        text = read(CROSSCHECK)
        self.assertIn("`module` is derived as `client_address_point - wk_client_ap`", text)
        self.assertIn("`ROUNDTRIP_GATE exact=1` does constrain the relative 14.00 vtable geometry", text)
        self.assertIn("`0x4CB3000` above that page", text)

    def test_external_1400_identity_artifact_is_recorded_as_unobtainable(self):
        text = read(CROSSCHECK)
        self.assertIn("execute-only first page cannot be lifted from that sandbox", text)
        self.assertIn("no 14.00 PUP/image (only 13.60)", text)
        self.assertIn("`MODHDR`/`MODLOAD`/`MODNOTE`/`MODBUILDID` probe", text)
        self.assertIn("from an image in our own corpus", text)
        self.assertIn("kernel-side read on a unit where XOM can be bypassed", text)

    def test_external_four_boot_geometry_is_relative_only(self):
        text = read(CROSSCHECK)
        rows = re.findall(
            r"^\| `(0x[0-9A-F]+)` \| `(0x[0-9A-F]+)` \| `(0x[0-9A-F]+)` \| `(0x[0-9A-F]+)` \| 1 \|$",
            text,
            re.MULTILINE,
        )
        self.assertEqual(len(rows), 4)
        for module, ap, slot2, capture in rows:
            module, ap, slot2, capture = (int(value, 16) for value in (module, ap, slot2, capture))
            self.assertEqual(ap - module, 0x3145AB0)
            self.assertEqual(slot2 - module, 0x7E0B60)
            self.assertEqual(capture - module, 0x2AB81FB)
        self.assertIn("this is relative-geometry evidence only", text)
        self.assertIn("declined to adjudicate the `0x4CB3000` gap without a `PT_LOAD` map", text)

    def test_external_calibration_formula_is_not_promoted_to_local_evidence(self):
        text = read(CROSSCHECK)
        self.assertIn("external **[R]** observation", text)
        self.assertIn("it was not checked against our 14.10 corpus", text)
        self.assertIn("does not change the 14.10 status below", text)

    def test_crosscheck_links_the_measured_anchor_documents(self):
        text = read(CROSSCHECK)
        for name in (
            "p809v25e37_try17_rodata_backwalk.md",
            "p811_addrof_read_results.md",
            "p818_fw1400_rva_20261118.md",
            "p973_fw1400_got_transfer_20261118.md",
            "CONSOLE_FINDINGS_DEM9N101_2026-10-25.md",
        ):
            with self.subTest(name=name):
                self.assertIn(name, text)


class EvidenceTableTests(unittest.TestCase):
    def test_p818_has_sixteen_measured_slides_at_the_same_distance(self):
        text = read(P818)
        rows = re.findall(r"^\| \d+ \| `0x[0-9a-f]+` \| `0x[0-9a-f]+` \|", text, re.MULTILINE)
        self.assertEqual(len(rows), 16)
        for row in rows:
            values = re.findall(r"`0x([0-9a-f]+)`", row)
            self.assertEqual(len(values), 2)
            vp, first_xo = (int(value, 16) for value in values)
            self.assertEqual(vp & 0xFFF, 0xB28)
            self.assertEqual((vp & ~0xFFF) - first_xo, FW1400_VP_TO_XO_DISTANCE)


if __name__ == "__main__":
    unittest.main()
