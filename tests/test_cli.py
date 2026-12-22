import contextlib
import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from xr6_inspector import cli, config
from tests.helpers import (make_phone5_ipsw, make_ticket, make_userland_root,
                           make_xr_ipsw, write, write_executable, write_fake_img4,
                           write_fake_ipsw)


def run_cli(arguments: list[str]) -> tuple[int, str, str]:
    output = io.StringIO()
    error = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
        code = cli.main(arguments)
    return code, output.getvalue(), error.getvalue()


class CliTests(unittest.TestCase):
    def test_offline_pipeline_and_boot_dry_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            ipsw_dir = folder / "ipsws"
            ipsw_dir.mkdir()
            xr = make_xr_ipsw(ipsw_dir / "XR.ipsw")
            phone5 = make_phone5_ipsw(ipsw_dir / "Phone5.ipsw")
            workspace = folder / "ws"
            config_path = folder / "config.json"
            config.save(config_path, {
                "xr": str(xr), "phone5": str(phone5), "workspace": str(workspace),
            })
            user_root = make_userland_root(folder / "userroot")
            img4 = write_fake_img4(folder / "img4")
            ipsw_tool = write_fake_ipsw(folder / "ipsw")
            ticket = write(folder / "ticket.im4m", make_ticket())
            root = workspace / "xr6-inspector"
            with mock.patch.dict(os.environ, {"XR6_CONFIG": str(config_path)}):
                code, output, _error = run_cli(["env"])
                self.assertEqual(code, 0)
                self.assertIn("System", output)
                code, output, _error = run_cli(["verify"])
                self.assertEqual(code, 0)
                self.assertIn("xr:", output)
                self.assertTrue((root / "inventory.json").is_file())
                code, output, _error = run_cli(["userland", "--root", str(user_root)])
                self.assertEqual(code, 0)
                self.assertIn("Scanned 9 files", output)
                self.assertTrue((root / "userland-inventory.json").is_file())
                code, output, _error = run_cli(["compat"])
                self.assertEqual(code, 0)
                self.assertIn("kernel-32bit-abi", output)
                self.assertTrue((root / "compat-plan.json").is_file())
                code, output, _error = run_cli([
                    "full", "--img4-tool", str(img4), "--ipsw-tool", str(ipsw_tool),
                    "--data-bytes", str(1024 * 1024), "--system-bytes", str(2 * 1024 * 1024),
                ])
                self.assertEqual(code, 0, output)
                self.assertIn("Offline full workflow passed", output)
                self.assertTrue((root / "full.json").is_file())
                self.assertTrue((root / "stock-root/phone5/OS.dmg").is_file())
                self.assertTrue((root / "stock-boot-inputs/xr/iBSS.raw").is_file())
                code, output, _error = run_cli(["populate-volumes"])
                self.assertEqual(code, 0, output)
                self.assertIn("Dry run", output)
                self.assertIn("XR6-System", output)
                code, output, _error = run_cli([
                    "candidate", "--profile", "maintenance",
                    "--ticket", str(ticket), "--img4-tool", str(img4),
                ])
                self.assertEqual(code, 0, output)
                self.assertIn("ticketed", output)
                candidate_dir = root / "boot-candidate-maintenance"
                self.assertTrue((candidate_dir / "candidate.json").is_file())
                code, output, _error = run_cli([
                    "boot", "--candidate", str(candidate_dir), "--profile", "maintenance",
                ])
                self.assertEqual(code, 0, output)
                self.assertIn("Dry run passed", output)

    def test_fetch_ticket_and_device_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            xr = make_xr_ipsw(folder / "XR.ipsw")
            phone5 = make_phone5_ipsw(folder / "Phone5.ipsw")
            workspace = folder / "ws"
            config_path = folder / "config.json"
            config.save(config_path, {
                "xr": str(xr), "phone5": str(phone5), "workspace": str(workspace),
            })
            nonce = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            ecid = 0x12345678
            irecovery = write_executable(folder / "irecovery", f'''#!/bin/sh
cat <<'EOF'
MODEL: n841ap
CPID: 0x8020
BDID: 0x0C
MODE: DFU
PWND: usbliter8
NONC: {nonce}
SNON: 0011223344556677
ECID: {ecid:016X}
EOF
''')
            ticket = make_ticket(ecid=ecid, bnch=bytes.fromhex(nonce))
            tsschecker = write_executable(folder / "tsschecker", f'''#!/usr/bin/env python3
import plistlib
import sys
from pathlib import Path
args = sys.argv[1:]
save = Path(args[args.index("--save-path") + 1])
(save / "fake.shsh2").write_bytes(plistlib.dumps({{"ApImg4Ticket": bytes.fromhex("{ticket.hex()}")}}))
''')
            tools = folder / "tools"
            tools.mkdir()
            write_executable(tools / "idevice_id", '''#!/bin/sh
if [ "${1:-}" = "-l" ]; then
    echo 00008110-000A1B2C3D4E5F60
fi
''')
            write_executable(tools / "ideviceinfo", '''#!/bin/sh
case "$4" in
    ProductType) echo iPhone11,8 ;;
    ProductVersion) echo 18.7.12 ;;
    BuildVersion) echo 22H390 ;;
esac
''')
            environment = {
                "XR6_CONFIG": str(config_path),
                "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
            }
            with mock.patch.dict(os.environ, environment):
                code, output, _error = run_cli([
                    "fetch-ticket", "--irecovery-tool", str(irecovery),
                    "--tsschecker", str(tsschecker),
                ])
                self.assertEqual(code, 0, output)
                self.assertIn("Current XR ticket saved locally", output)
                ticket_path = (workspace / "xr6-inspector/private-tickets" /
                               f"{ecid:016X}" / nonce[:16] / "ticket.im4m")
                self.assertTrue(ticket_path.is_file())
                self.assertEqual(ticket_path.read_bytes(), ticket)
                code, output, _error = run_cli([
                    "fetch-ticket", "--irecovery-tool", str(irecovery),
                    "--tsschecker", str(tsschecker),
                ])
                self.assertEqual(code, 0, output)
                self.assertIn("reused=True", output)
                code, output, _error = run_cli(["device"])
                self.assertEqual(code, 0, output)
                self.assertIn("iPhone11,8", output)
                baseline = workspace / "xr6-inspector/device-baseline.json"
                self.assertTrue(baseline.is_file())
                self.assertIn(str(hashlib.sha256(b"00008110-000A1B2C3D4E5F60").hexdigest()),
                              baseline.read_text())


if __name__ == "__main__":
    unittest.main()
