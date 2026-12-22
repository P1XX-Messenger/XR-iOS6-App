import json
import tempfile
import unittest
from pathlib import Path

from xr6_inspector import system_deploy, volume_check
from tests.helpers import make_phone5_ipsw, write


class SystemDeployTests(unittest.TestCase):
    def test_marker_and_mount_parsing(self):
        marker = json.loads(system_deploy.marker_bytes(
            "XR6-System", "complete", "ab" * 48))
        self.assertEqual(marker["volume"], "XR6-System")
        self.assertEqual(marker["state"], "complete")
        self.assertEqual(marker["build"], "10B329")
        mounts = system_deploy.parse_mounts(
            "/dev/disk1s9 on /mnt9 (apfs, local, read-only, noatime)\n"
            "devfs on /dev (devfs, local, nobrowse)\n")
        self.assertEqual(mounts[0][0], "/dev/disk1s9")
        self.assertEqual(mounts[0][1], "/mnt9")
        self.assertIn("read-only", mounts[0][2])
        self.assertEqual(len(mounts), 2)

    def test_image_devices(self):
        output = ("/dev/disk5\n"
                  "/dev/disk5s1\n"
                  "/dev/disk6\n"
                  "/dev/disk6s1\n")
        slice_device, base = system_deploy.image_devices(output)
        self.assertEqual(slice_device, "/dev/disk6s1")
        self.assertEqual(base, "/dev/disk5")
        with self.assertRaises(ValueError):
            system_deploy.image_devices("/dev/disk1\n/dev/disk1s1\n")

    def test_populate_dry_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw = make_phone5_ipsw(folder / "Phone5.ipsw", root_data=b"ROOT-IMAGE")
            root_image = write(folder / "OS.dmg", b"ROOT-IMAGE")
            config = {"phone5": str(ipsw), "xr": str(folder / "XR.ipsw"),
                      "workspace": str(folder / "ws")}
            volumes_text = "\n".join(
                f"/dev/disk1s{index}:{name}"
                for index, name in enumerate(volume_check.NATIVE_VOLUMES, 1))

            class Remote:
                def __init__(self):
                    self.commands = []

                def run(self, command, data=None, timeout=60):
                    self.commands.append(command)
                    if command == volume_check.VOLUME_COMMAND:
                        return volumes_text + "\n"
                    if command == volume_check.IDENTITY_COMMAND:
                        return "ECID_RAW:0000000012345678 TARGET:N841\n"
                    if command == "/sbin/mount":
                        return ""
                    raise AssertionError(command)

            remote = Remote()
            result = system_deploy.populate(
                config, remote, 0x12345678, root_image=root_image, execute=False)
            self.assertTrue(result["dry_run"])
            self.assertEqual(result["planned_order"], ["XR6-System", "XR6-Data"])
            self.assertTrue(result["root_image"]["manifest_digest_verified"])
            self.assertFalse(result["device_write_performed"])
            self.assertFalse(result["boot_verified"])
            self.assertTrue(any(command == volume_check.VOLUME_COMMAND
                                for command in remote.commands))
            tampered = write(folder / "Tampered.dmg", b"TAMPERED")
            with self.assertRaises(ValueError):
                system_deploy.populate(
                    config, remote, 0x12345678, root_image=tampered, execute=False)
            with self.assertRaises(ValueError):
                system_deploy.populate(
                    config, remote, 0x2222, root_image=root_image, execute=False)


if __name__ == "__main__":
    unittest.main()
