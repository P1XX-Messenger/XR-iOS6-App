import tempfile
import unittest
from pathlib import Path

from xr6_inspector import macho
from tests.helpers import fat_macho, macho_header, write


class MachOTests(unittest.TestCase):
    def test_thin_armv7s_and_arm64e(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            armv7s = write(folder / "armv7s", macho_header(32, macho.CPU_TYPE_ARM, 11))
            info = macho.info(armv7s)
            self.assertEqual(info["format"], "thin")
            self.assertEqual(info["bits"], 32)
            self.assertEqual(info["slices"][0]["arch"], "armv7s")
            arm64e = write(folder / "arm64e",
                           macho_header(64, macho.CPU_TYPE_ARM64, 0x80000002))
            info = macho.info(arm64e)
            self.assertEqual(info["format"], "thin")
            self.assertEqual(info["bits"], 64)
            self.assertEqual(info["slices"][0]["bits"], 64)
            self.assertEqual(info["slices"][0]["arch"], "arm64e")

    def test_fat_mixed_slices(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = write(Path(temporary) / "fat", fat_macho([
                (macho.CPU_TYPE_ARM, 11, macho_header(32, macho.CPU_TYPE_ARM, 11)),
                (macho.CPU_TYPE_ARM64, 2, macho_header(64, macho.CPU_TYPE_ARM64, 2)),
            ]))
            info = macho.info(path)
            self.assertEqual(info["format"], "fat")
            self.assertEqual(info["bits"], "mixed")
            self.assertEqual([item["arch"] for item in info["slices"]], ["armv7s", "arm64e"])
            self.assertEqual([item["bits"] for item in info["slices"]], [32, 64])

    def test_non_macho_and_truncated(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            self.assertIsNone(macho.info(write(folder / "text", b"hello world")))
            truncated = write(folder / "truncated", macho_header(32)[:20])
            with self.assertRaises(ValueError):
                macho.info(truncated)
            short = write(folder / "short", b"ab")
            self.assertIsNone(macho.info(short))


if __name__ == "__main__":
    unittest.main()
