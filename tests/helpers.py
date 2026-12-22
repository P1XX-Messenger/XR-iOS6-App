"""Synthetic fixtures and fake host tools for offline XR-iOS6 tests."""
from __future__ import annotations

import hashlib
import io
import plistlib
import struct
import tarfile
import zipfile
from pathlib import Path

from xr6_inspector import macho


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(data: bytes, algorithm: str = "sha384") -> bytes:
    return hashlib.new(algorithm, data).digest()


def write(path: Path, data: bytes | str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf8")
    path.write_bytes(data)
    return path


def write_executable(path: Path, text: str) -> Path:
    path = write(path, text)
    path.chmod(0o755)
    return path


def _signed32(value: int) -> int:
    return value - 0x100000000 if value >= 0x80000000 else value


def macho_header(bits: int = 32, cputype: int = macho.CPU_TYPE_ARM,
                 cpusubtype: int = 11, filetype: int = 2) -> bytes:
    if bits == 32:
        return struct.pack("<IiiIIII", macho.MH_MAGIC, _signed32(cputype),
                           _signed32(cpusubtype), filetype, 0, 0, 0) + b"\0" * 4
    return struct.pack("<IiiIIII", macho.MH_MAGIC_64, _signed32(cputype),
                       _signed32(cpusubtype), filetype, 0, 0, 0) + b"\0" * 4


def fat_macho(slices: list[tuple[int, int, bytes]]) -> bytes:
    count = len(slices)
    offset = 8 + 20 * count
    header = struct.pack(">II", macho.FAT_MAGIC, count)
    table = b""
    payload = b""
    cursor = offset
    for cputype, cpusubtype, data in slices:
        table += struct.pack(">iiIII", cputype, cpusubtype, cursor, len(data), 0)
        payload += data
        cursor += len(data)
    return header + table + payload


def identity(board: str, variant: str, components: list[tuple[str, str, bytes]]) -> dict:
    entry = {"Info": {"DeviceClass": board, "Variant": variant}, "Manifest": {}}
    for name, member, value in components:
        entry["Manifest"][name] = {"Info": {"Path": member}, "Digest": value}
    return entry


def make_ipsw(path: Path, version: str, build: str, products: list[str],
              identities: list[dict], members: dict[str, bytes]) -> Path:
    manifest = {
        "SupportedProductTypes": products,
        "ProductVersion": version,
        "ProductBuildVersion": build,
        "BuildIdentities": identities,
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("BuildManifest.plist",
                         plistlib.dumps(manifest, fmt=plistlib.FMT_XML))
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def _der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        encoded = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + encoded + content


def make_ticket(ecid: int = 0x123456789ABC, bnch: bytes = bytes(range(32)),
                chip: int = 0x8020, bord: int = 0x0C) -> bytes:
    def integer(value: int) -> bytes:
        raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\0" + raw
        return _der(0x02, raw)

    def item(name: str, value: bytes) -> bytes:
        return _der(0x30, _der(0x16, name.encode("ascii")) + value)

    fields = [
        item("CHIP", integer(chip)),
        item("BORD", integer(bord)),
        item("ECID", integer(ecid)),
        item("BNCH", _der(0x04, bnch)),
    ]
    return _der(0x30, b"".join(fields))


def write_fake_img4(path: Path) -> Path:
    script = '''#!/usr/bin/env python3
import sys
from pathlib import Path

FAKE_IM4P = b"FAKEIM4P"
FAKE_IMG4 = b"FAKEIMG4"
args = sys.argv[1:]

def value(flag):
    return args[args.index(flag) + 1] if flag in args else None

source = value("-i")
output = value("-o")
ticket = value("-M")
image_type = value("-T")
embedded = value("-m")
if not source:
    raise SystemExit(2)
data = Path(source).read_bytes()
if embedded:
    if not data.startswith(FAKE_IMG4):
        raise SystemExit(3)
    start = len(FAKE_IMG4) + 4
    size = int.from_bytes(data[len(FAKE_IMG4):start], "big")
    Path(embedded).write_bytes(data[start:start + size])
elif ticket and image_type:
    if not output:
        raise SystemExit(2)
    if data.startswith(FAKE_IM4P):
        data = data[len(FAKE_IM4P):]
    ticket_bytes = Path(ticket).read_bytes()
    Path(output).write_bytes(FAKE_IMG4 + len(ticket_bytes).to_bytes(4, "big") + ticket_bytes + data)
else:
    if not output:
        raise SystemExit(2)
    if data.startswith(FAKE_IMG4):
        start = len(FAKE_IMG4) + 4
        size = int.from_bytes(data[len(FAKE_IMG4):start], "big")
        data = data[start + size:]
    elif data.startswith(FAKE_IM4P):
        data = data[len(FAKE_IM4P):]
    Path(output).write_bytes(data)
'''
    return write_executable(path, script)


def write_fake_ipsw(path: Path) -> Path:
    script = '''#!/usr/bin/env python3
import sys
from pathlib import Path

args = sys.argv[1:]
if args[:3] != ["img4", "im4p", "create"] or len(args) < 4:
    raise SystemExit(2)
output = args[args.index("--output") + 1] if "--output" in args else None
if not output:
    raise SystemExit(2)
Path(output).write_bytes(b"FAKEIM4P" + Path(args[3]).read_bytes())
'''
    return write_executable(path, script)


def write_fake_codesign(path: Path) -> Path:
    script = '''#!/usr/bin/env python3
import hashlib
import sys
from pathlib import Path

binary = Path(sys.argv[-1])
digest = hashlib.sha1(binary.read_bytes()).hexdigest()
print(f"CDHash={digest}")
print(f"CandidateCDHash sha1={digest}")
print(f"CandidateCDHash sha256={digest}")
'''
    return write_executable(path, script)


def make_ssh_payload(path: Path, entries: dict[str, bytes] | None = None) -> Path:
    entries = entries or {
        "bin/sh": b"FAKE-SHELL",
        "usr/local/bin/dropbear": b"FAKE-DROPBEAR",
        "usr/local/bin/dropbearkey": b"FAKE-DROPBEARKEY",
        "private/etc/dropbear/dropbear_rsa_host_key": b"FAKE-HOST-KEY",
    }
    with tarfile.open(path, "w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            archive.addfile(info, io.BytesIO(data))
    return path


def make_phone5_ipsw(path: Path, root_data: bytes = b"ROOT-IMAGE",
                     algorithm: str = "sha384", board: str = "n42ap") -> Path:
    value = digest(root_data, algorithm)
    identities = [identity(board, "Customer Erase Install (IPSW)",
                           [("OS", "OS.dmg", value)])]
    return make_ipsw(path, "6.1.3", "10B329", ["iPhone5,2"], identities,
                     {"OS.dmg": root_data})


def make_xr_ipsw(path: Path, components: dict[str, bytes] | None = None,
                 board: str = "n841ap") -> Path:
    components = components or {
        "iBSS": b"iBSS-PAYLOAD", "iBEC": b"iBEC-PAYLOAD",
        "RestoreTrustCache": b"TC-PAYLOAD", "RestoreRamDisk": b"RD-PAYLOAD",
        "DeviceTree": b"DT-PAYLOAD", "KernelCache": b"KC-PAYLOAD",
    }
    manifest_components = []
    members = {}
    for name, data in components.items():
        if name == "RestoreSEP":
            member = "Firmware/all_flash/sep-firmware.n841ap.RELEASE.im4p"
        elif name in ("iBSS", "iBEC"):
            member = f"Firmware/dfu/{name}.n841ap.RELEASE.im4p"
        else:
            member = f"Firmware/all_flash/{name}.n841ap.RELEASE.im4p"
        manifest_components.append((name, member, digest(data, "sha384")))
        members[member] = data
    identities = [identity(board, "Customer Erase Install (IPSW)", manifest_components)]
    return make_ipsw(path, "18.7.12", "22H390", ["iPhone11,8"], identities, members)


def make_xr_stock(root: Path) -> Path:
    files = {
        "iBSS.im4p": b"PAYLOAD-iBSS", "iBEC.im4p": b"PAYLOAD-iBEC",
        "RestoreTrustCache.im4p": b"PAYLOAD-TC", "RestoreRamDisk.im4p": b"PAYLOAD-RD",
        "DeviceTree.im4p": b"PAYLOAD-DT", "KernelCache.im4p": b"PAYLOAD-KC",
        "GFX.im4p": b"PAYLOAD-GFX",
    }
    for name, data in files.items():
        write(root / name, data)
    return root


def make_userland_root(root: Path) -> Path:
    armv7s = macho_header(32, macho.CPU_TYPE_ARM, 11)
    armv7 = macho_header(32, macho.CPU_TYPE_ARM, 9)
    arm64 = macho_header(64, macho.CPU_TYPE_ARM64, 0)
    files = {
        "System/Library/CoreServices/SpringBoard.app/SpringBoard": armv7s + b"\1" * 16,
        "System/Library/Frameworks/UIKit.framework/UIKit": armv7s + b"\2" * 16,
        "usr/lib/dyld": fat_macho([
            (macho.CPU_TYPE_ARM, 9, armv7 + b"\3" * 16),
            (macho.CPU_TYPE_ARM, 11, armv7s + b"\4" * 16),
        ]),
        "sbin/launchd": armv7s + b"\5" * 16,
        "usr/lib/libSystem.B.dylib": armv7s + b"\6" * 16,
        "usr/lib/arm64.dylib": arm64 + b"\7" * 16,
        "Applications/Foo.app/Foo": armv7s + b"\8" * 16,
        "System/Library/LaunchDaemons/com.apple.test.plist": b"<plist/>",
        "System/Library/CoreServices/SystemVersion.plist": plistlib.dumps(
            {"ProductVersion": "6.1.3", "ProductBuildVersion": "10B329"}),
    }
    for name, data in files.items():
        write(root / name, data)
    return root
