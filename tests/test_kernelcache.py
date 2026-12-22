import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from xr6_inspector import kernelcache
from tests.helpers import write, write_fake_img4, write_fake_ipsw


def make_kernel(symbol_name: str = "_test_fn", code: bytes | None = None) -> bytes:
    code = code or bytes.fromhex("11223344aabbccddeeff001122334455")
    vmbase = 0x100000000
    code_offset = 0x200
    header_size = 32
    load_commands_size = 72 + 24 + 24
    symoff = code_offset + len(code)
    strings = b"\0" + symbol_name.encode() + b"\0"
    stroff = symoff + 16
    total = stroff + len(strings)
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                         3, load_commands_size, 0, 0)
    segment = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT".ljust(16, b"\0"),
                          vmbase, 0x2000, 0, total, 5, 5, 0, 0)
    symtab = struct.pack("<IIIIII", 0x2, 24, symoff, 1, stroff, len(strings))
    uuid = struct.pack("<II16s", 0x1B, 24, bytes(range(16)))
    symbol = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, vmbase + code_offset)
    data = bytearray(header + segment + symtab + uuid)
    data.extend(b"\0" * (code_offset - len(data)))
    data.extend(code)
    assert len(data) == symoff
    data.extend(symbol)
    data.extend(strings)
    assert len(data) == total
    return bytes(data)


def der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        encoded = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + encoded + content


class KernelCacheTests(unittest.TestCase):
    def test_default_recipe_is_valid_json(self):
        recipe = kernelcache.load_recipe(kernelcache.DEFAULT_RECIPE)
        self.assertEqual(recipe["default_groups"], ["amfi"])
        self.assertIn("amfi", recipe["groups"])
        self.assertIn("sandbox", recipe["groups"])
        selected = kernelcache._selected_patches(recipe, None)
        self.assertTrue(selected)

    def test_parse_symbols_and_apply_patch_groups(self):
        symbol = "_test_fn"
        data = make_kernel(symbol)
        kernel = kernelcache.KernelCache(data)
        self.assertEqual(kernel.uuid, bytes(range(16)).hex())
        self.assertEqual(kernel.modules[0].name, "__kernel__")
        self.assertEqual(kernel.symbol_count(), 1)
        self.assertEqual(kernel.symbol_offset(symbol), 0x200)
        self.assertEqual(kernel.module_of_symbol(symbol), "__kernel__")
        recipe = {
            "name": "test-recipe",
            "patches": [],
            "groups": {
                "demo": {"patches": [
                    {"id": "sym", "symbol": symbol, "expect": "11223344",
                     "replace": "20008052c0035fd6"},
                    {"id": "pattern", "search": "eeff0011", "replace": "deadbeef",
                     "count": 1},
                    {"id": "offset", "offset": "0x20c", "expect": "22334455",
                     "replace": "cafebabe"},
                    {"id": "missing", "symbol": "_not_present", "expect": "00",
                     "replace": "11", "required": False},
                ]}
            },
        }
        patched, report = kernelcache.apply_recipe(kernel, recipe, groups=["demo"])
        self.assertEqual(len(report["patches_applied"]), 3)
        self.assertEqual(len(report["patches_skipped"]), 1)
        self.assertEqual(patched[0x200:0x208], bytes.fromhex("20008052c0035fd6"))
        self.assertEqual(patched[0x208:0x20c], bytes.fromhex("deadbeef"))
        self.assertEqual(patched[0x20c:0x210], bytes.fromhex("cafebabe"))
        self.assertNotEqual(report["sha256_before"], report["sha256_after"])
        self.assertEqual(report["sha256_after"], hashlib.sha256(patched).hexdigest())

    def test_required_missing_symbol_and_bad_expect_fail(self):
        kernel = kernelcache.KernelCache(make_kernel())
        with self.assertRaises(ValueError):
            kernelcache.apply_recipe(kernel, {
                "patches": [{"id": "missing", "symbol": "_absent",
                             "expect": "00", "replace": "11"}],
            }, groups=[])
        with self.assertRaises(ValueError):
            kernelcache.apply_recipe(kernel, {
                "patches": [{"id": "bad", "symbol": "_test_fn",
                             "expect": "ffffffff", "replace": "00000000"}],
            }, groups=[])
        with self.assertRaises(ValueError):
            kernelcache.apply_recipe(kernel, {
                "patches": [{"id": "pattern-bad",
                             "search": "f1f2f3f4f5f6f7f8",
                             "replace": "0102030405060708"}],
            }, groups=[])
        with self.assertRaises(ValueError):
            kernelcache.apply_recipe(kernel, {
                "patches": [{"id": "unchecked", "symbol": "_test_fn",
                             "replace": "00000000"}],
            }, groups=[])
        with self.assertRaises(ValueError):
            kernelcache.apply_recipe(kernel, {"patches": []}, groups=["unknown"])

    def test_pattern_wildcards(self):
        pattern = kernelcache.compile_pattern("11??33?4")
        data = bytes.fromhex("001122334455")
        self.assertEqual(kernelcache.find_pattern(data, pattern), [1])
        data = bytes.fromhex("11223344")
        self.assertEqual(kernelcache.find_pattern(data, pattern), [0])
        data = bytes.fromhex("11229934")
        self.assertEqual(kernelcache.find_pattern(data, pattern), [])

    def test_im4p_fields_and_patch_im4p(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            payload = make_kernel()
            im4p = der(0x30, der(0x16, b"IM4P") + der(0x16, b"krnl")
                       + der(0x16, b"18.7.12") + der(0x04, payload))
            source = write(folder / "KernelCache.im4p", im4p)
            self.assertEqual(kernelcache._im4p_fields(source), ("krnl", "18.7.12"))
            recipe_path = write(folder / "recipe.json", json.dumps({
                "name": "test", "patches": [],
                "groups": {"g": {"patches": [
                    {"id": "sym", "symbol": "_test_fn", "expect": "11223344",
                     "replace": "20008052c0035fd6"}
                ]}},
            }))
            fake_input = write(folder / "fake-input.im4p", b"FAKEIM4P" + payload)
            img4 = write_fake_img4(folder / "img4")
            ipsw = write_fake_ipsw(folder / "ipsw")
            output = folder / "out"
            with mock.patch("xr6_inspector.kernelcache._im4p_fields",
                            return_value=("krnl", "18.7.12")):
                result = kernelcache.patch_im4p(
                    fake_input, output, recipe_path, img4, ipsw, groups=["g"], force=True)
            self.assertTrue(result["offline_verified"])
            self.assertEqual(len(result["report"]["patches_applied"]), 1)
            self.assertTrue((output / "KernelCache.macho").is_file())
            self.assertTrue((output / "KernelCache.im4p").is_file())
            self.assertTrue((output / "kernel-patch.json").is_file())
            self.assertEqual((output / "KernelCache.macho").read_bytes()[0x200:0x208],
                             bytes.fromhex("20008052c0035fd6"))


if __name__ == "__main__":
    unittest.main()
