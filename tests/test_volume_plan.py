import tempfile
import unittest
from pathlib import Path

from xr6_inspector import volume_plan
from tests.helpers import make_phone5_ipsw, write


class VolumePlanTests(unittest.TestCase):
    def test_plan_sizes_and_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_phone5_ipsw(folder / "Phone5.ipsw", root_data=b"ROOT-IMAGE")
            root_image = write(folder / "OS.dmg", b"ROOT-IMAGE")
            config = {"xr": str(folder / "XR.ipsw"), "phone5": str(ipsw),
                      "workspace": str(folder / "ws")}
            report_path = folder / "volume-plan.json"
            report = volume_plan.plan_volumes(
                config, root_image, report_path, data_bytes=1024 * 1024,
                system_bytes=2 * 1024 * 1024)
            self.assertTrue(report_path.is_file())
            self.assertEqual(report["volumes"]["XR6-System"]["bytes"], 2 * 1024 * 1024)
            self.assertEqual(report["volumes"]["XR6-Data"]["bytes"], 1024 * 1024)
            self.assertEqual(report["total_planned_bytes"], 3 * 1024 * 1024)
            self.assertFalse(report["system_bytes_estimated"])
            self.assertTrue(report["source_image"]["manifest_digest_verified"])
            self.assertEqual(report["source_image"]["manifest_component"], "OS")
            self.assertFalse(report["device_space_verified"])
            self.assertFalse(report["device_layout_verified"])
            self.assertFalse(report["device_write_performed"])
            self.assertTrue(report["read_only_plan"])
            self.assertIn("XR6-System", report["volumes"])
            self.assertIn("XR6-Data", report["volumes"])

    def test_estimated_system_size(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_phone5_ipsw(folder / "Phone5.ipsw", root_data=b"SMALL")
            root_image = write(folder / "OS.dmg", b"SMALL")
            report = volume_plan.plan_volumes(
                {"phone5": str(ipsw)}, root_image, folder / "plan.json",
                data_bytes=1024)
            self.assertTrue(report["system_bytes_estimated"])
            self.assertEqual(report["volumes"]["XR6-System"]["bytes"], 2 * 1024**3)
            self.assertTrue(report["volumes"]["XR6-System"]["estimated"])
            self.assertEqual(report["volumes"]["XR6-Data"]["bytes"], 1024)

    def test_wrong_root_image_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_phone5_ipsw(folder / "Phone5.ipsw", root_data=b"ROOT-IMAGE")
            root_image = write(folder / "OS.dmg", b"TAMPERED")
            with self.assertRaises(ValueError):
                volume_plan.plan_volumes(
                    {"phone5": str(ipsw)}, root_image, folder / "plan.json",
                    data_bytes=1024, system_bytes=2048)


if __name__ == "__main__":
    unittest.main()
