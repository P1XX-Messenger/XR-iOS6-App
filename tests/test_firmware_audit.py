import logging
import tempfile
import unittest
from pathlib import Path

from xr6_inspector import firmware_audit
from tests.helpers import make_ipsw, make_phone5_ipsw, make_xr_ipsw


class FirmwareAuditTests(unittest.TestCase):
    def test_inventory_roles_discover_and_full_audit(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw_dir = folder / "ipsws"
            ipsw_dir.mkdir()
            xr = make_xr_ipsw(ipsw_dir / "XR.ipsw")
            phone5 = make_phone5_ipsw(ipsw_dir / "Phone5.ipsw")
            self.assertEqual(firmware_audit.inventory(xr)["role"], "xr")
            self.assertEqual(firmware_audit.inventory(phone5)["role"], "phone5")
            self.assertEqual(firmware_audit.discover(ipsw_dir), {
                "xr": str(xr.resolve()), "phone5": str(phone5.resolve()),
            })
            config = {"xr": str(xr), "phone5": str(phone5), "workspace": str(folder / "ws")}
            log = logging.getLogger("xr6-test")
            log.addHandler(logging.NullHandler())
            report = firmware_audit.audit(config, log, full=True)
            self.assertTrue(report["xr"]["crc_ok"])
            self.assertTrue(report["phone5"]["crc_ok"])
            self.assertEqual(len(report["xr"]["sha256"]), 64)
            self.assertEqual(len(report["phone5"]["sha256"]), 64)
            self.assertTrue((folder / "ws/xr6-inspector/verified.json").is_file())
            reused = firmware_audit.audit(config, log, full=True)
            self.assertEqual(reused["xr"]["sha256"], report["xr"]["sha256"])
            self.assertEqual(reused["phone5"]["sha256"], report["phone5"]["sha256"])

    def test_wrong_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = make_ipsw(Path(temporary) / "Other.ipsw", "18.7.13", "22H391",
                             ["iPhone11,8"], [], {"x": b"x"})
            with self.assertRaises(ValueError):
                firmware_audit.inventory(path)


if __name__ == "__main__":
    unittest.main()
