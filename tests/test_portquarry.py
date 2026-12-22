import hashlib
import os
import plistlib
import tarfile
import tempfile
import unittest
from pathlib import Path

from xr6_inspector import portquarry
from tests.helpers import write


def make_guest_root(folder: Path, version: str = "6.1.3", build: str = "10B329") -> Path:
    write(folder / "System/Library/CoreServices/SystemVersion.plist",
          plistlib.dumps({"ProductVersion": version, "ProductBuildVersion": build}))
    write(folder / "Applications/Preferences.app/Preferences", b"preferences")
    write(folder / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7s",
          b"fake-shared-cache")
    write(folder / ".Trashes/secret", b"excluded")
    target = write(folder / "usr/lib/libSystem.B.dylib", b"libsystem")
    link = folder / "usr/lib/libSystem.dylib"
    link.symlink_to("libSystem.B.dylib")
    return folder


class PortQuarryTests(unittest.TestCase):
    def test_apply_patches_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary) / "portquarry"
            examples = portquarry.transformations()
            grouped: dict[str, list[str]] = {}
            for relative, _name, old, _new in examples:
                grouped.setdefault(relative, []).append(old)
            for relative, olds in grouped.items():
                write(checkout / relative, "\n// ----\n".join(olds))
            result = portquarry.apply_patches(checkout)
            self.assertFalse(result["reused"])
            self.assertEqual(len(result["applied"]), len(examples))
            texts = {relative: (checkout / relative).read_text()
                     for relative in grouped}
            for relative, _name, _old, new in examples:
                self.assertIn(new, texts[relative])
            self.assertIn("dyld_shared_cache_armv7s", texts["runtime/src/firmware.rs"])
            self.assertIn('Some("6.1.3")', texts["runtime/src/firmware.rs"])
            self.assertIn('N42AP.plist', texts["runtime/src/firmware.rs"])
            self.assertIn("1136u32", texts["runtime/src/firmware.rs"])
            self.assertIn("pub(crate) fn tweak_environment", texts["runtime/src/firmware.rs"])
            self.assertIn("DYLD_INSERT_LIBRARIES", texts["runtime/src/firmware.rs"])
            self.assertIn("under_firmware", texts["runtime/src/firmware.rs"])
            process = texts["runtime/src/process.rs"]
            self.assertIn("Ok(0), // XR6 virtual jailbreak: root mode.", process)
            self.assertIn("firmware.tweak_environment", process)
            ipsw = texts["mobile/src/ipsw/mod.rs"]
            self.assertIn("1_037_889_939", ipsw)
            self.assertIn("iPhone5,2 (10B329)", ipsw)
            self.assertIn("0x9f, 0x7d, 0xcc, 0x67", ipsw)
            self.assertIn("apply_jailbreak(staging.path())", ipsw)
            self.assertIn("include_bytes!(\"../../ios6-jailbreak.tar\")", ipsw)
            swift = texts["ios/PortQuarry/FirmwareInstaller.swift"]
            self.assertIn("iOS 6.1.3 (10B329)", swift)
            self.assertIn("iPhone5,2_6.1.3_10B329_Restore.ipsw", swift)
            self.assertIn("api.ipsw.me/v4/keys/ipsw/iPhone5,2/10B329", swift)
            self.assertIn("1_037_889_939", swift)
            self.assertEqual(sorted(result["file_sha256"]), sorted(grouped))
            again = portquarry.apply_patches(checkout)
            self.assertTrue(again["reused"])
            self.assertEqual(again["firmware_sha256_after"],
                             result["firmware_sha256_after"])
            self.assertEqual(again["file_sha256"], result["file_sha256"])

    def test_apply_patches_rejects_unknown_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            write(checkout / "runtime/src/firmware.rs", "// unrelated source\n")
            with self.assertRaises(ValueError):
                portquarry.apply_patches(checkout)

    def test_pack_guest_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_guest_root(Path(temporary) / "root")
            output = Path(temporary) / "ios6-root.tar"
            result = portquarry.pack_guest_archive(root, output)
            self.assertTrue(output.is_file())
            self.assertGreater(result["entries"], 0)
            self.assertEqual(result["product_version"], "6.1.3")
            self.assertEqual(result["build_version"], "10B329")
            self.assertEqual(result["sha256"],
                             hashlib.sha256(output.read_bytes()).hexdigest())
            with tarfile.open(output, "r") as archive:
                names = set(archive.getnames())
                self.assertIn("System/Library/CoreServices/SystemVersion.plist", names)
                self.assertIn("Applications/Preferences.app/Preferences", names)
                self.assertNotIn(".Trashes", names)
                self.assertNotIn(".Trashes/secret", names)
                link = archive.getmember("usr/lib/libSystem.dylib")
                self.assertTrue(link.issym())
                self.assertEqual(link.linkname, "libSystem.B.dylib")
                for member in archive.getmembers():
                    self.assertEqual(member.uid, 0)
                    self.assertEqual(member.gid, 0)
            self.assertTrue(Path(str(output) + ".json").is_file())
            with self.assertRaises(FileExistsError):
                portquarry.pack_guest_archive(root, output)
            again = portquarry.pack_guest_archive(root, output, force=True)
            self.assertEqual(again["sha256"], result["sha256"])

    def test_validate_guest_root_rejects_wrong_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_guest_root(Path(temporary) / "root", version="6.1.4")
            with self.assertRaises(ValueError):
                portquarry.validate_guest_root(root)
            root2 = Path(temporary) / "root2"
            write(root2 / "System/Library/CoreServices/SystemVersion.plist",
                  plistlib.dumps({"ProductVersion": "6.1.3", "ProductBuildVersion": "10B329"}))
            write(root2 / "Applications/Preferences.app/Preferences", b"p")
            with self.assertRaises(FileNotFoundError):
                portquarry.validate_guest_root(root2)


if __name__ == "__main__":
    unittest.main()
