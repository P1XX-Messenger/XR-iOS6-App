import unittest

from xr6_inspector import volume_check


class VolumeCheckTests(unittest.TestCase):
    def test_parse_volumes_and_assess(self):
        native = volume_check.NATIVE_VOLUMES
        lines = [f"/dev/disk1s{i}:{name}" for i, name in enumerate(native, 1)]
        lines.extend(["/dev/disk1s9:XR6-System", "/dev/disk1s10:XR6-Data"])
        volumes = volume_check.parse_volumes("\n".join(lines) + "\nignored\n")
        self.assertEqual(volumes["System"], "/dev/disk1s1")
        self.assertEqual(volumes["XR6-Data"], "/dev/disk1s10")
        identity = "ECID_RAW:0000000012345678 TARGET:N841"
        report = volume_check.assess(volumes, identity)
        self.assertTrue(report["layout_valid"])
        self.assertTrue(report["identity_confirmed"])
        self.assertEqual(report["target_volumes"], {
            "XR6-System": "/dev/disk1s9", "XR6-Data": "/dev/disk1s10"})
        self.assertEqual(report["issues"], [])
        self.assertTrue(report["read_only"])

    def test_duplicate_missing_and_collision(self):
        with self.assertRaises(ValueError):
            volume_check.parse_volumes("/dev/disk1s1:System\n/dev/disk1s2:System\n")
        volumes = {"System": "/dev/disk1s1", "XR6-System": "/dev/disk1s2"}
        report = volume_check.assess(volumes, "ECID_RAW:0000000012345678 TARGET:N841")
        self.assertFalse(report["layout_valid"])
        joined = " ".join(report["issues"])
        self.assertIn("Native volume Data", joined)
        self.assertIn("occupies a native volume device node", joined)
        report2 = volume_check.assess(
            {name: f"/dev/disk1s{i}" for i, name in enumerate(volume_check.NATIVE_VOLUMES, 1)},
            "TARGET:N841")
        self.assertTrue(report2["layout_valid"])

    def test_identity_parsing_and_verification(self):
        parsed = volume_check.parse_identity(
            "ECID_RAW:0000000012345678 TARGET:N841\n")
        self.assertEqual(parsed["ECID"], 0x12345678)
        self.assertEqual(parsed["target"], "N841")
        with self.assertRaises(ValueError):
            volume_check.parse_identity("ECID_RAW:0000000012345678 TARGET:N69")

        class Remote:
            def run(self, command):
                self.command = command
                return "ECID_RAW:0000000012345678 TARGET:N841\n"

        remote = Remote()
        self.assertEqual(volume_check.verify_identity(remote, 0x12345678)["ECID"], 0x12345678)
        self.assertEqual(remote.command, volume_check.IDENTITY_COMMAND)
        with self.assertRaises(ValueError):
            volume_check.verify_identity(remote, 0x2222)


if __name__ == "__main__":
    unittest.main()
