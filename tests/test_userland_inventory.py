import tempfile
import unittest
from pathlib import Path

from xr6_inspector import userland_inventory
from tests.helpers import make_userland_root


class UserlandInventoryTests(unittest.TestCase):
    def test_synthetic_root_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_userland_root(Path(temporary) / "root")
            report = userland_inventory.scan(root)
            self.assertEqual(report["files_scanned"], 9)
            self.assertEqual(report["mach_o"]["total"], 7)
            self.assertEqual(report["mach_o"]["thin"], 6)
            self.assertEqual(report["mach_o"]["fat"], 1)
            self.assertEqual(report["mach_o"]["bits_32"], 6)
            self.assertEqual(report["mach_o"]["bits_64"], 1)
            self.assertEqual(report["mach_o"]["mixed"], 0)
            self.assertEqual(report["mach_o"]["invalid"], 0)
            self.assertEqual(report["architectures"], {"arm64": 1, "armv7": 1, "armv7s": 6})
            self.assertEqual(report["arm64_binary_count"], 1)
            self.assertEqual(report["arm64_examples"], ["usr/lib/arm64.dylib"])
            self.assertEqual(report["fat_binary_count"], 1)
            self.assertEqual(report["framework_bundles"], 1)
            self.assertEqual(report["application_bundles"], 1)
            self.assertEqual(report["launchd_units"], 1)
            self.assertTrue(report["springboard_present"])
            self.assertTrue(report["launchd_present"])
            self.assertTrue(report["dyld_present"])
            self.assertTrue(report["libsystem_present"])
            self.assertEqual(report["system_version"], {
                "ProductVersion": "6.1.3", "ProductBuildVersion": "10B329",
            })
            self.assertTrue(any("64-bit" in warning for warning in report["warnings"]))

    def test_empty_root_reports_missing_components(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            root.mkdir()
            report = userland_inventory.scan(root)
            self.assertEqual(report["files_scanned"], 0)
            self.assertEqual(report["mach_o"]["total"], 0)
            self.assertFalse(report["springboard_present"])
            self.assertFalse(report["launchd_present"])
            self.assertFalse(report["dyld_present"])
            self.assertFalse(report["libsystem_present"])
            self.assertIsNone(report["system_version"])
            self.assertEqual(len(report["warnings"]), 5)


if __name__ == "__main__":
    unittest.main()
