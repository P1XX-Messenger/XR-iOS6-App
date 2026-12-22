import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from xr6_inspector import ramdisk, trustcache
from tests.helpers import (make_ssh_payload, write, write_executable,
                           write_fake_codesign, write_fake_img4, write_fake_ipsw)


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("hdiutil"),
                     "hdiutil is required for the ramdisk test")
class RamdiskTests(unittest.TestCase):
    def test_repack_with_ssh_and_trustcache(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            base = folder / "base"
            write(base / "System/Library/LaunchDaemons/com.apple.old.plist", b"<plist/>")
            image = folder / "RestoreRamDisk.dmg"
            subprocess.run([
                "hdiutil", "create", "-size", "16m", "-fs", "HFS+",
                "-volname", "XR6Test", "-format", "UDRW",
                "-srcfolder", str(base), str(image),
            ], check=True, capture_output=True)
            payload = make_ssh_payload(folder / "ssh.tar.gz")
            key = write(folder / "key.pub",
                        b"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7 fake@test\n")
            ipsw_tool = write_fake_ipsw(folder / "ipsw")
            img4_tool = write_fake_img4(folder / "img4")
            codesign = write_fake_codesign(folder / "codesign")
            tools = folder / "tools"
            tools.mkdir()
            write_executable(tools / "xr6_fastcopy", "#!/bin/sh\nexit 0\n# fastcopy\n")
            write_executable(tools / "xr6_tools", "#!/bin/sh\nexit 0\n# tools\n")
            stock_tc = write(folder / "stock-trustcache.bin",
                             trustcache.build_v2({}))
            output = folder / "out"
            result = ramdisk.build(
                image, payload, key, output, ipsw_tool, img4_tool,
                stock_trustcache=stock_tc, trustcache_version=2,
                codesign_tool=codesign, tools_dir=tools, force=True)
            self.assertTrue(result["offline_verified"])
            self.assertTrue(result["trustcache_updated"])
            self.assertFalse(result["reused"])
            self.assertEqual(len(result["removed_autostart_jobs"]), 1)
            paths = {item["path"] for item in result["injected"]}
            self.assertIn("/bin/sh", paths)
            self.assertIn("/usr/local/bin/dropbear", paths)
            self.assertIn("/usr/local/bin/xr6_fastcopy", paths)
            self.assertIn("/usr/local/bin/xr6_tools", paths)
            self.assertIn("/private/var/root/.ssh/authorized_keys", paths)
            self.assertIn("/private/var/mobile/.ssh/authorized_keys", paths)
            self.assertIn("/System/Library/LaunchDaemons/local.xr6.maintenance.plist", paths)
            self.assertTrue((output / "RestoreRamDisk.dmg").is_file())
            self.assertTrue((output / "RestoreRamDisk.im4p").is_file())
            self.assertTrue((output / "RestoreTrustCache.bin").is_file())
            self.assertTrue((output / "RestoreTrustCache.im4p").is_file())
            self.assertTrue((output / "ramdisk-build.json").is_file())
            tc_report = result["trustcache"]
            self.assertEqual(tc_report["version"], 2)
            self.assertEqual(tc_report["entries"], 5)
            self.assertEqual(len(trustcache.parse_v2(
                (output / "RestoreTrustCache.bin").read_bytes())), 5)
            self.assertEqual(result["tools_injected"], ["xr6_fastcopy", "xr6_tools"])


if __name__ == "__main__":
    unittest.main()
