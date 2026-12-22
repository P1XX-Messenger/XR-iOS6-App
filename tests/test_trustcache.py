import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from xr6_inspector import trustcache, trustcache_v1
from tests.helpers import write, write_fake_codesign, write_fake_img4, write_fake_ipsw


class TrustCacheTests(unittest.TestCase):
    def test_v2_merge_and_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "stock.bin"
            source.write_bytes(trustcache.build_v2({
                b"\x11" * 20: b"\x01\x00\x00\x00",
                b"\x22" * 20: b"\x02\x00\x00\x00",
            }))
            one = write(folder / "one", b"one")
            two = write(folder / "two", b"two")
            codesign = write_fake_codesign(folder / "codesign")
            output = folder / "merged.bin"
            result = trustcache.merge_trustcache(
                source, output, {"one": one, "two": two}, codesign_tool=codesign)
            self.assertEqual(result["entries"], 4)
            self.assertEqual(result["added"]["one"],
                             hashlib.sha1(b"one").hexdigest())
            entries = trustcache.parse_v2(output.read_bytes())
            self.assertEqual(len(entries), 4)
            self.assertEqual(trustcache.missing_cdhashes(
                output, {"one": one, "two": two}, codesign_tool=codesign), [])
            self.assertEqual(trustcache.get_cdhash(one, codesign),
                             bytes.fromhex(hashlib.sha1(b"one").hexdigest()))

    def test_v1_update(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "stock-v1.bin"
            source.write_bytes(struct.pack("<I16sI", 1, b"\0" * 16, 1)
                               + b"\xaa" * 20 + b"\x05\x00")
            binary = write(folder / "binary", b"binary")
            codesign = write_fake_codesign(folder / "codesign")
            output = folder / "updated-v1.bin"
            result = trustcache_v1.update_v1(source, output, {"binary": binary},
                                             codesign_tool=codesign)
            raw = output.read_bytes()
            version, _uuid, count = struct.unpack_from("<I16sI", raw)
            self.assertEqual(version, 1)
            self.assertEqual(count, result["entries"])
            self.assertEqual(count, 3)
            self.assertEqual(len(raw), 24 + 22 * count)
            self.assertEqual(len(result["added"]["binary"]), 2)
            entries = {raw[24 + 22 * index:24 + 22 * (index + 1)] for index in range(count)}
            digest = bytes.fromhex(hashlib.sha1(b"binary").hexdigest())
            self.assertIn(digest + bytes((1, 0)), entries)
            self.assertIn(digest + bytes((2, 0)), entries)

    def test_pack_im4p_readback(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            tc = write(folder / "RestoreTrustCache.bin", b"TRUST-CACHE")
            ipsw_tool = write_fake_ipsw(folder / "ipsw")
            img4_tool = write_fake_img4(folder / "img4")
            target = folder / "RestoreTrustCache.im4p"
            trustcache.pack_im4p(tc, target, "2", ipsw_tool, img4_tool)
            self.assertTrue(target.is_file())
            self.assertTrue(target.read_bytes().startswith(b"FAKEIM4P"))
            self.assertFalse(target.with_suffix(".verify.bin").exists())


if __name__ == "__main__":
    unittest.main()
