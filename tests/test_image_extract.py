import tempfile
import unittest
from pathlib import Path

from xr6_inspector import image_extract
from tests.helpers import (digest, identity, make_ipsw, make_phone5_ipsw,
                           make_xr_ipsw, write, write_fake_img4)


class ImageExtractTests(unittest.TestCase):
    def test_phone5_root_extract_and_reuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_phone5_ipsw(folder / "Phone5.ipsw", root_data=b"ROOT-IMAGE")
            config = {"phone5": str(ipsw)}
            output = folder / "out"
            report = image_extract.extract_member(
                config, image_extract.PHONE5_ROOT, output, None)
            self.assertEqual(report["digest_algorithm"], "sha384")
            self.assertTrue(report["manifest_digest_verified"])
            self.assertEqual(report["output_name"], "OS.dmg")
            self.assertFalse(report["reused"])
            self.assertEqual((output / "OS.dmg").read_bytes(), b"ROOT-IMAGE")
            again = image_extract.extract_member(
                config, image_extract.PHONE5_ROOT, output, None)
            self.assertTrue(again["reused"])

    def test_sha1_manifest_is_supported(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_phone5_ipsw(folder / "Phone5.ipsw", root_data=b"OLD-ROOT",
                                    algorithm="sha1")
            report = image_extract.extract_member(
                {"phone5": str(ipsw)}, image_extract.PHONE5_ROOT, folder / "out", None)
            self.assertEqual(report["digest_algorithm"], "sha1")
            self.assertEqual((folder / "out/OS.dmg").read_bytes(), b"OLD-ROOT")

    def test_baseline_raw_payloads_and_optional_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_xr_ipsw(folder / "XR.ipsw")
            img4 = write_fake_img4(folder / "img4")
            output = folder / "stock"
            summary = image_extract.extract_baseline(
                {"xr": str(ipsw)}, output, None, img4, force=True)
            self.assertEqual(sorted(summary["components"]), [
                "DeviceTree", "KernelCache", "RestoreRamDisk",
                "RestoreTrustCache", "iBEC", "iBSS",
            ])
            missing = {item["key"] for item in summary["missing_optional"]}
            self.assertEqual(missing, {"GFX", "ANE", "SIO", "ISP", "AOP", "RestoreSEP"})
            self.assertEqual((output / "iBSS.raw").read_bytes(), b"iBSS-PAYLOAD")
            self.assertEqual((output / "RestoreRamDisk.dmg").read_bytes(), b"RD-PAYLOAD")
            report = summary["components"]["iBSS"]
            self.assertTrue(report["raw_payload_extracted"])
            self.assertEqual(report["raw_sha256"], report["output_sha256"])
            self.assertTrue((output / "baseline-extraction.json").is_file())

    def test_manifest_digest_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_ipsw(
                folder / "Phone5.ipsw", "6.1.3", "10B329", ["iPhone5,2"],
                [identity("n42ap", "Customer Erase Install (IPSW)",
                          [("OS", "OS.dmg", digest(b"EXPECTED", "sha384"))])],
                {"OS.dmg": b"ACTUAL"})
            with self.assertRaises(ValueError):
                image_extract.extract_member(
                    {"phone5": str(ipsw)}, image_extract.PHONE5_ROOT,
                    folder / "out", None, force=True)


if __name__ == "__main__":
    unittest.main()
