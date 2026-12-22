import hashlib
import tempfile
import unittest
from pathlib import Path

from xr6_inspector import ticket_fetch, ticket_meta
from tests.helpers import (make_ticket, make_xr_ipsw, write,
                           write_executable)


NONCE = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
ECID = 0x12345678


def fake_irecovery(folder: Path) -> Path:
    script = f'''#!/bin/sh
cat <<'EOF'
MODEL: n841ap
CPID: 0x8020
BDID: 0x0C
MODE: DFU
PWND: usbliter8
NONC: {NONCE}
SNON: 0011223344556677
ECID: {ECID:016X}
EOF
'''
    return write_executable(folder / "irecovery", script)


class TicketTests(unittest.TestCase):
    def test_parse_ticket_and_target_checks(self):
        ticket = make_ticket(ecid=ECID, bnch=bytes.fromhex(NONCE))
        meta = ticket_meta.parse_ticket(ticket)
        self.assertEqual(meta["CHIP"], 0x8020)
        self.assertEqual(meta["BORD"], 0x0C)
        self.assertEqual(meta["ECID"], ECID)
        self.assertEqual(meta["apnonce_sha256"],
                         hashlib.sha256(bytes.fromhex(NONCE)).hexdigest())
        self.assertEqual(meta["ticket_sha256"], hashlib.sha256(ticket).hexdigest())
        bad = make_ticket(ecid=ECID, bnch=bytes.fromhex(NONCE), chip=0x8015)
        with self.assertRaises(ValueError):
            ticket_meta.parse_ticket(bad)
        with self.assertRaises(ValueError):
            ticket_meta.parse_ticket(ticket[:-1])
        with self.assertRaises(ValueError):
            ticket_meta.parse_ticket(b"")

    def test_read_dfu(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            device = ticket_fetch.read_dfu(fake_irecovery(folder))
            self.assertEqual(device["ecid"], ECID)
            self.assertEqual(device["apnonce"], NONCE)
            self.assertEqual(device["sepnonce"], "0011223344556677")
            self.assertEqual(device["nonce_sha256"],
                             hashlib.sha256(bytes.fromhex(NONCE)).hexdigest())

    def test_fetch_ticket_and_reuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            xr = make_xr_ipsw(folder / "XR.ipsw")
            config = {"xr": str(xr)}
            irecovery = fake_irecovery(folder)
            ticket = make_ticket(ecid=ECID, bnch=bytes.fromhex(NONCE))
            tsschecker = write_executable(folder / "tsschecker", f'''#!/usr/bin/env python3
import plistlib
import sys
from pathlib import Path
args = sys.argv[1:]
save = Path(args[args.index("--save-path") + 1])
ticket = bytes.fromhex("{ticket.hex()}")
(save / "fake.shsh2").write_bytes(plistlib.dumps({{"ApImg4Ticket": ticket}}))
''')
            output_root = folder / "tickets"
            result = ticket_fetch.fetch(config, irecovery, tsschecker, output_root)
            self.assertFalse(result["reused"])
            ticket_path = Path(result["ticket"])
            self.assertTrue(ticket_path.is_file())
            self.assertEqual(ticket_path.read_bytes(), ticket)
            self.assertIn(f"{ECID:016X}", str(ticket_path))
            again = ticket_fetch.fetch(config, irecovery, tsschecker, output_root)
            self.assertTrue(again["reused"])
            self.assertEqual(again["ticket_sha256"], result["ticket_sha256"])


if __name__ == "__main__":
    unittest.main()
