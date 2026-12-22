import tempfile
import unittest
from pathlib import Path

from xr6_inspector import boot_candidate, boot_transport
from tests.helpers import (make_ticket, make_xr_stock, write, write_fake_img4)


class BootCandidateTests(unittest.TestCase):
    def test_ticketed_maintenance_candidate_and_dry_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            stock = make_xr_stock(folder / "stock")
            img4 = write_fake_img4(folder / "img4")
            ticket = write(folder / "ticket.im4m", make_ticket())
            candidate_dir = folder / "candidate"
            result = boot_candidate.build_candidate(
                stock, candidate_dir, img4, profile="maintenance",
                ticket=ticket, force=True)
            self.assertTrue(result["ticketed"])
            self.assertIn("iBSS.raw", result["files"])
            self.assertIn("payloads/iBEC.raw", result["files"])
            self.assertEqual(result["sequence"], [
                "RestoreRamDisk.img4", "RestoreTrustCache.img4", "GFX.img4",
                "DeviceTree.img4", "KernelCache.img4",
            ])
            self.assertTrue((candidate_dir / "ticketed/iBEC.img4").is_file())
            self.assertTrue((candidate_dir / "ticketed/packaging.json").is_file())
            proof = boot_candidate.validate_candidate(candidate_dir)
            self.assertEqual(proof["profile"], "maintenance")
            self.assertTrue(proof["ticketed"])
            self.assertTrue(proof["payload_hashes_checked"])
            self.assertTrue(proof["offline_verified"])
            self.assertFalse(proof["current_device_nonce_verified"])
            self.assertEqual(proof["target"]["ECID"], 0x123456789ABC)
            self.assertEqual(proof["sequence"][0], ("RestoreRamDisk.img4", "ramdisk"))
            self.assertEqual(proof["sequence"][-1], ("KernelCache.img4", "bootx"))
            dry = boot_transport.boot_maintenance(
                candidate_dir, folder / "loader", folder / "irecovery")
            self.assertTrue(dry["dry_run"])
            self.assertFalse(dry["device_tested"])
            with self.assertRaises(ValueError):
                boot_transport.boot_disk(candidate_dir, folder / "loader",
                                         folder / "irecovery")
            reused = boot_candidate.build_candidate(
                stock, candidate_dir, img4, profile="maintenance", ticket=ticket)
            self.assertTrue(reused["reused"])
            write(candidate_dir / "ticketed/KernelCache.img4", b"tampered")
            with self.assertRaises(ValueError):
                boot_candidate.validate_candidate(candidate_dir)

    def test_unticketed_candidate_requires_ticket_before_boot(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            stock = make_xr_stock(folder / "stock")
            img4 = write_fake_img4(folder / "img4")
            candidate_dir = folder / "candidate"
            result = boot_candidate.build_candidate(
                stock, candidate_dir, img4, profile="maintenance", force=True)
            self.assertFalse(result["ticketed"])
            self.assertIn("iBSS.raw", result["files"])
            proof = boot_candidate.validate_candidate(candidate_dir, require_ticket=False)
            self.assertFalse(proof["ticketed"])
            with self.assertRaises(ValueError):
                boot_candidate.validate_candidate(candidate_dir)
            with self.assertRaises(ValueError):
                boot_transport.boot_maintenance(
                    candidate_dir, folder / "loader", folder / "irecovery")


if __name__ == "__main__":
    unittest.main()
