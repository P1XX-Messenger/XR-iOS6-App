import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from xr6_inspector import tool_build


class ToolBuildTests(unittest.TestCase):
    def test_device_sources_are_present(self):
        source = tool_build.default_sources()
        self.assertTrue((source / "xr6_fastcopy.c").is_file())
        self.assertTrue((source / "xr6_tools.c").is_file())
        self.assertTrue((source / "xr6_tools.entitlements.plist").is_file())
        tools = (source / "xr6_tools.c").read_text()
        self.assertIn("ECID_RAW:", tools)
        self.assertIn("TARGET:N841", tools)
        self.assertIn("CC_SHA384", tools)
        fastcopy = (source / "xr6_fastcopy.c").read_text()
        self.assertIn("FASTCOPY_DONE", fastcopy)
        self.assertIn("UMOUNT_OK", fastcopy)
        entitlements = plistlib.loads((source / "xr6_tools.entitlements.plist").read_bytes())
        self.assertTrue(entitlements["platform-application"])

    def test_build_requires_macos(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch("xr6_inspector.tool_build.platform.system", return_value="Linux"):
                with self.assertRaises(RuntimeError):
                    tool_build.build_tools(None, Path(temporary) / "tools")


if __name__ == "__main__":
    unittest.main()
