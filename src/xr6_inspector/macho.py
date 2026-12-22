"""Pure-Python Mach-O header inspection for bitness and architecture audits."""
from __future__ import annotations

import struct
from pathlib import Path

CPU_TYPE_X86 = 7
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_POWERPC = 18
CPU_TYPE_POWERPC64 = 0x01000012

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

ARM_SUBTYPES = {
    5: "armv4t", 6: "armv6", 7: "armv5tej", 8: "armv6k", 9: "armv7",
    10: "armv7f", 11: "armv7s", 12: "armv7k", 13: "armv8",
}
ARM64_SUBTYPES = {0: "arm64", 1: "arm64v8", 2: "arm64e"}


def arch_name(cputype: int, cpusubtype: int) -> str:
    subtype = cpusubtype & 0x00FFFFFF
    if cputype == CPU_TYPE_ARM:
        return ARM_SUBTYPES.get(subtype, f"arm:{subtype}")
    if cputype == CPU_TYPE_ARM64:
        return ARM64_SUBTYPES.get(subtype, f"arm64:{subtype}")
    if cputype == CPU_TYPE_X86:
        return "i386"
    if cputype == CPU_TYPE_X86_64:
        return "x86_64"
    if cputype == CPU_TYPE_POWERPC:
        return "ppc"
    if cputype == CPU_TYPE_POWERPC64:
        return "ppc64"
    return f"cpu{cputype}:{subtype}"


def _bits_for_cputype(cputype: int) -> int:
    return 64 if cputype & 0x01000000 else 32


def _slice(cputype: int, cpusubtype: int, filetype: int | None, bits: int,
           offset: int, size: int) -> dict:
    return {"bits": bits, "cputype": cputype, "cpusubtype": cpusubtype,
            "arch": arch_name(cputype, cpusubtype), "filetype": filetype,
            "offset": offset, "size": size}


def _combined_bits(slices: list[dict]):
    values = {item["bits"] for item in slices}
    return values.pop() if len(values) == 1 else "mixed"


def info(path: Path) -> dict | None:
    """Return Mach-O slice metadata, or None when the file is not Mach-O."""
    path = Path(path)
    size = path.stat().st_size
    with path.open("rb") as stream:
        head = stream.read(4)
        if len(head) < 4:
            return None
        big = struct.unpack(">I", head)[0]
        if big in (FAT_MAGIC, FAT_MAGIC_64, FAT_CIGAM, FAT_CIGAM_64):
            if big in (FAT_MAGIC, FAT_MAGIC_64):
                endian = ">"
                wide = big == FAT_MAGIC_64
            else:
                endian = "<"
                wide = big == FAT_CIGAM_64
            count_raw = stream.read(4)
            if len(count_raw) < 4:
                raise ValueError(f"Truncated fat Mach-O header: {path}")
            count = struct.unpack(endian + "I", count_raw)[0]
            if not 1 <= count <= 64:
                raise ValueError(f"Invalid fat Mach-O slice count in {path}: {count}")
            entry_size = 32 if wide else 20
            table = stream.read(count * entry_size)
            if len(table) < count * entry_size:
                raise ValueError(f"Truncated fat Mach-O arch table: {path}")
            slices = []
            for index in range(count):
                base = index * entry_size
                if wide:
                    (cputype, cpusubtype, slice_offset, slice_size,
                     _align, _reserved) = struct.unpack_from(endian + "iiQQII", table, base)
                else:
                    (cputype, cpusubtype, slice_offset, slice_size,
                     _align) = struct.unpack_from(endian + "iiIII", table, base)
                if slice_offset + slice_size > size or slice_size < 28:
                    raise ValueError(f"Fat Mach-O slice out of bounds in {path}")
                slices.append(_slice(cputype, cpusubtype, None,
                                     _bits_for_cputype(cputype), slice_offset, slice_size))
            return {"format": "fat", "bits": _combined_bits(slices), "slices": slices}
        little = struct.unpack("<I", head)[0]
        if little == MH_MAGIC:
            endian, bits = "<", 32
        elif little == MH_MAGIC_64:
            endian, bits = "<", 64
        elif little == MH_CIGAM:
            endian, bits = ">", 32
        elif little == MH_CIGAM_64:
            endian, bits = ">", 64
        else:
            return None
        header_size = 32 if bits == 64 else 28
        stream.seek(0)
        header = stream.read(header_size)
        if len(header) < header_size:
            raise ValueError(f"Truncated Mach-O header: {path}")
        (magic, cputype, cpusubtype, filetype, _ncmds, _sizeofcmds,
         _flags) = struct.unpack_from(endian + "IiiIIII", header)
        return {"format": "thin", "bits": bits, "slices": [
            _slice(cputype, cpusubtype, filetype, bits, 0, size)]}
