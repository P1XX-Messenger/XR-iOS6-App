import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from xr6_inspector import ssh_remote
from tests.helpers import write_executable


class SshRemoteTests(unittest.TestCase):
    def test_build_options(self):
        key = Path("/tmp/key")
        options = ssh_remote.build_ssh_options(key, 2223)
        self.assertIn("StrictHostKeyChecking=no", options)
        self.assertIn("HostKeyAlgorithms=+ssh-rsa", options)
        self.assertEqual(options[options.index("-i") + 1], str(key))
        self.assertEqual(options[options.index("-p") + 1], "2223")
        self.assertEqual(options[-1], "root@127.0.0.1")

    def test_select_usb_device(self):
        with tempfile.TemporaryDirectory() as temporary:
            tools = Path(temporary)
            write_executable(tools / "idevice_id", '''#!/bin/sh
if [ "${1:-}" = "-l" ]; then
    echo 00008110-000A1B2C3D4E5F60
fi
''')
            with mock.patch.dict(os.environ, {
                    "PATH": str(tools) + os.pathsep + os.environ.get("PATH", "")}):
                self.assertEqual(ssh_remote.select_usb_device(timeout=3),
                                 "00008110-000A1B2C3D4E5F60")
                write_executable(tools / "idevice_id", '''#!/bin/sh
if [ "${1:-}" = "-l" ]; then
    echo first
    echo second
fi
''')
                with self.assertRaises(ValueError):
                    ssh_remote.select_usb_device(timeout=3)


if __name__ == "__main__":
    unittest.main()
