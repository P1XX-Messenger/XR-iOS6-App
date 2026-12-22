"""Mach-O kernelcache inspection and patch-recipe application for XR-iOS6."""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from .config import load, save

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_UUID = 0x1b
LC_FILESET_ENTRY = 0x80000035
DEFAULT_RECIPE = Path(__file__).resolve().parent / "patches/xr-18.7.12-6.1.3.json"


def parse_hex(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Hex value must be a string")
    clean = "".join(ch for ch in text if not ch.isspace() and ch != "_")
    if clean.startswith(("0x", "0X")):
        clean = clean[2:]
    if not clean or len(clean) % 2 or any(ch not in "0123456789abcdefABCDEF" for ch in clean):
        raise ValueError(f"Invalid hexadecimal bytes: {text!r}")
    return bytes.fromhex(clean)


def compile_pattern(text: str) -> list[tuple[int, int]]:
    clean = "".join(ch for ch in text if not ch.isspace() and ch != "_")
    if clean.startswith(("0x", "0X")):
        clean = clean[2:]
    if not clean or len(clean) % 2:
        raise ValueError(f"Invalid byte pattern: {text!r}")
    compiled = []
    for index in range(0, len(clean), 2):
        pair = clean[index:index + 2]
        value = 0
        mask = 0
        for shift, ch in ((4, pair[0]), (0, pair[1])):
            if ch == "?":
                continue
            if ch not in "0123456789abcdefABCDEF":
                raise ValueError(f"Invalid byte pattern: {text!r}")
            value |= int(ch, 16) << shift
            mask |= 0xF << shift
        compiled.append((value, mask))
    return compiled


def _pattern_matches(data: bytes, start: int, pattern: list[tuple[int, int]]) -> bool:
    for index, (value, mask) in enumerate(pattern):
        if data[start + index] & mask != value:
            return False
    return True


def find_pattern(data: bytes, pattern: list[tuple[int, int]]) -> list[int]:
    if not pattern:
        raise ValueError("Empty search pattern")
    length = len(pattern)
    if all(mask == 0xFF for _value, mask in pattern):
        needle = bytes(value for value, _mask in pattern)
        results = []
        position = 0
        while True:
            found = data.find(needle, position)
            if found < 0:
                return results
            results.append(found)
            position = found + 1
    results = []
    for start in range(0, len(data) - length + 1):
        if data[start] & pattern[0][1] == pattern[0][0] and _pattern_matches(data, start, pattern):
            results.append(start)
    return results


class Module:
    def __init__(self, data: bytes, base_offset: int, name: str, depth: int = 0):
        self.data = data
        self.base_offset = base_offset
        self.name = name
        self.depth = depth
        self.segments: list[dict] = []
        self.symbols: dict[str, int] = {}
        self.filesets: list[tuple[str, int, int]] = []
        self.uuid: str | None = None
        self._parse()

    def _parse(self):
        if len(self.data) < 32:
            raise ValueError(f"Truncated Mach-O header in {self.name}")
        magic_le = struct.unpack_from("<I", self.data, 0)[0]
        if magic_le == MH_MAGIC_64:
            endian = "<"
        elif magic_le == MH_CIGAM_64:
            endian = ">"
        else:
            raise ValueError(f"Kernelcache module is not a 64-bit Mach-O: {self.name}")
        (_magic, _cputype, _cpusubtype, _filetype, ncmds, sizeofcmds,
         _flags, _reserved) = struct.unpack_from(endian + "IiiIIIII", self.data, 0)
        if 32 + sizeofcmds > len(self.data):
            raise ValueError(f"Mach-O load commands exceed file in {self.name}")
        offset = 32
        symtab = None
        for _ in range(ncmds):
            if offset + 8 > len(self.data):
                raise ValueError(f"Truncated load command in {self.name}")
            cmd, cmdsize = struct.unpack_from(endian + "II", self.data, offset)
            if cmdsize < 8 or offset + cmdsize > len(self.data):
                raise ValueError(f"Invalid load command size in {self.name}")
            if cmd == LC_SEGMENT_64:
                if cmdsize < 72:
                    raise ValueError(f"Truncated LC_SEGMENT_64 in {self.name}")
                (_cmd, _size, raw_name, vmaddr, vmsize, fileoff, filesize,
                 maxprot, initprot, _nsects, _segflags) = struct.unpack_from(
                    endian + "II16sQQQQiiII", self.data, offset)
                name = raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
                if not name:
                    name = "<unnamed>"
                self.segments.append({
                    "name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                    "fileoff": fileoff, "filesize": filesize,
                    "maxprot": maxprot, "initprot": initprot,
                })
            elif cmd == LC_SYMTAB:
                if cmdsize < 24:
                    raise ValueError(f"Truncated LC_SYMTAB in {self.name}")
                symtab = struct.unpack_from(endian + "IIII", self.data, offset + 8)
            elif cmd == LC_UUID:
                if cmdsize < 24:
                    raise ValueError(f"Truncated LC_UUID in {self.name}")
                raw = self.data[offset + 8:offset + 24]
                self.uuid = raw.hex()
            elif cmd == LC_FILESET_ENTRY:
                if cmdsize < 32:
                    raise ValueError(f"Truncated LC_FILESET_ENTRY in {self.name}")
                vmaddr, fileoff, entry_offset, _reserved = struct.unpack_from(
                    endian + "QQII", self.data, offset + 8)
                entry_name = "<fileset>"
                if 0 < entry_offset < cmdsize:
                    target = offset + entry_offset
                    end = self.data.find(b"\0", target, offset + cmdsize)
                    if end > target:
                        entry_name = self.data[target:end].decode("ascii", errors="replace")
                self.filesets.append((entry_name, vmaddr, fileoff))
            offset += cmdsize
        if symtab is not None:
            symoff, nsyms, stroff, strsize = symtab
            if symoff + nsyms * 16 > len(self.data) or stroff + strsize > len(self.data):
                raise ValueError(f"Symbol table exceeds file in {self.name}")
            strings = self.data[stroff:stroff + strsize]
            for index in range(nsyms):
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                    endian + "IBBHQ", self.data, symoff + index * 16)
                if n_value == 0 or n_type & 0xE0:
                    continue
                if not n_strx or n_strx >= len(strings):
                    continue
                end = strings.find(b"\0", n_strx)
                if end < 0:
                    continue
                try:
                    name = strings[n_strx:end].decode("ascii")
                except UnicodeDecodeError:
                    continue
                if name:
                    self.symbols.setdefault(name, n_value)

    def file_offset_for_vm(self, vmaddr: int) -> int | None:
        for segment in self.segments:
            start = segment["vmaddr"]
            delta = vmaddr - start
            if 0 <= delta < segment["filesize"]:
                return self.base_offset + segment["fileoff"] + delta
        return None


class KernelCache:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.modules: list[Module] = []
        self._load_module(self.data, 0, "__kernel__", 0)

    def _load_module(self, data: bytes, base: int, name: str, depth: int):
        if depth > 8:
            raise ValueError("Mach-O fileset nesting is too deep")
        module = Module(data, base, name, depth)
        self.modules.append(module)
        for entry_name, _vmaddr, fileoff in module.filesets:
            if fileoff <= 0 or fileoff >= len(data):
                raise ValueError(f"Fileset entry outside module: {entry_name}")
            end = len(data)
            self._load_module(data[fileoff:], base + fileoff, entry_name, depth + 1)

    @property
    def uuid(self) -> str | None:
        for module in self.modules:
            if module.uuid:
                return module.uuid
        return None

    def symbol_count(self) -> int:
        return sum(len(module.symbols) for module in self.modules)

    def symbol_offset(self, symbol: str, offset: int = 0) -> int:
        for module in self.modules:
            if symbol not in module.symbols:
                continue
            file_offset = module.file_offset_for_vm(module.symbols[symbol] + offset)
            if file_offset is None:
                raise ValueError(f"Symbol {symbol}+{offset:#x} is outside mapped segments")
            return file_offset
        raise KeyError(f"Symbol not found in kernelcache: {symbol}")

    def module_of_symbol(self, symbol: str) -> str | None:
        for module in self.modules:
            if symbol in module.symbols:
                return module.name
        return None


def load_recipe(path: Path) -> dict:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf8"))
    if not isinstance(data, dict):
        raise ValueError("Patch recipe must be a JSON object")
    if not isinstance(data.get("patches", []), list):
        raise ValueError("Recipe patches must be a list")
    if not isinstance(data.get("groups", {}), dict):
        raise ValueError("Recipe groups must be an object")
    return data


def _selected_patches(recipe: dict, groups: list[str] | None) -> list[dict]:
    selected = list(recipe.get("patches", []))
    group_map = recipe.get("groups", {})
    if groups is None:
        selected_groups = list(recipe.get("default_groups", []))
    elif groups == ["all"]:
        selected_groups = list(group_map)
    else:
        selected_groups = list(groups)
    for name in selected_groups:
        if name not in group_map:
            raise ValueError(f"Unknown patch group: {name}")
        group = group_map[name]
        if not isinstance(group, dict) or not isinstance(group.get("patches"), list):
            raise ValueError(f"Patch group has an invalid shape: {name}")
        selected.extend(group["patches"])
    return selected


def apply_recipe(kernel: KernelCache, recipe: dict, *, groups: list[str] | None = None) -> tuple[bytes, dict]:
    data = bytearray(kernel.data)
    applied = []
    skipped = []
    for index, patch in enumerate(_selected_patches(recipe, groups)):
        if not isinstance(patch, dict):
            raise ValueError(f"Patch {index} is not an object")
        patch_id = str(patch.get("id") or f"patch-{index}")
        required = patch.get("required", True)
        if "replace" not in patch:
            raise ValueError(f"{patch_id}: missing replace bytes")
        replacement = parse_hex(patch["replace"])
        if not replacement:
            raise ValueError(f"{patch_id}: replacement cannot be empty")
        expect = parse_hex(patch["expect"]) if patch.get("expect") is not None else None
        matches: list[int] = []
        if "search" in patch:
            pattern = compile_pattern(patch["search"])
            if len(replacement) != len(pattern):
                raise ValueError(f"{patch_id}: replacement length does not match search pattern")
            matches = find_pattern(bytes(data), pattern)
            count = patch.get("count", 1)
            if len(matches) != count:
                if not required and len(matches) == 0:
                    skipped.append({"id": patch_id, "reason": "pattern not found"})
                    continue
                raise ValueError(f"{patch_id}: found {len(matches)} pattern matches; expected {count}")
            for match in matches:
                if expect is not None and bytes(data[match:match + len(expect)]) != expect:
                    raise ValueError(f"{patch_id}: expected bytes do not match at {match:#x}")
        elif "symbol" in patch:
            offset = patch.get("symbol_offset", 0)
            if not isinstance(offset, int):
                raise ValueError(f"{patch_id}: symbol_offset must be an integer")
            try:
                match = kernel.symbol_offset(str(patch["symbol"]), offset)
            except KeyError as exc:
                if not required:
                    skipped.append({"id": patch_id, "reason": str(exc)})
                    continue
                raise ValueError(f"{patch_id}: {exc}") from exc
            matches = [match]
        elif "offset" in patch:
            value = patch["offset"]
            match = int(value, 0) if isinstance(value, str) else int(value)
            if match < 0:
                raise ValueError(f"{patch_id}: negative offset")
            matches = [match]
        else:
            raise ValueError(f"{patch_id}: patch needs search, symbol, or offset")
        if not ("search" in patch) and expect is None and patch.get("allow_unchecked") is not True:
            raise ValueError(f"{patch_id}: symbol/offset patch needs expect bytes or allow_unchecked")
        for match in matches:
            end = match + len(replacement)
            if end > len(data):
                raise ValueError(f"{patch_id}: replacement exceeds file")
            before = bytes(data[match:end])
            if expect is not None and before[:len(expect)] != expect:
                raise ValueError(f"{patch_id}: expected bytes mismatch at {match:#x}")
            data[match:end] = replacement
            applied.append({
                "id": patch_id, "offset": match, "before": before.hex(),
                "after": replacement.hex(), "symbol": patch.get("symbol"),
            })
    report = {
        "recipe": recipe.get("name"), "patches_applied": applied,
        "patches_skipped": skipped, "uuid": kernel.uuid,
        "modules": [module.name for module in kernel.modules],
        "symbols": kernel.symbol_count(),
        "sha256_before": hashlib.sha256(kernel.data).hexdigest(),
        "sha256_after": hashlib.sha256(bytes(data)).hexdigest(),
    }
    return bytes(data), report


def _im4p_fields(path: Path) -> tuple[str, str]:
    data = path.read_bytes()

    def field(offset: int):
        if offset + 2 > len(data):
            raise ValueError("IM4P DER is truncated")
        tag, first = data[offset], data[offset + 1]
        offset += 2
        if first & 0x80:
            width = first & 0x7F
            if not 1 <= width <= 4 or offset + width > len(data):
                raise ValueError("IM4P DER length is invalid")
            size = int.from_bytes(data[offset:offset + width], "big")
            offset += width
        else:
            size = first
        stop = offset + size
        if stop > len(data):
            raise ValueError("IM4P DER content is truncated")
        return tag, data[offset:stop], stop

    tag, body, _stop = field(0)
    if tag != 0x30:
        raise ValueError("Not an IM4P container")
    pos = 0
    # skip outer tag+length to the first child
    first = data[1]
    pos = 2
    if first & 0x80:
        pos += first & 0x7F
    fields = []
    while pos < len(data) and len(fields) < 4:
        tag, value, pos = field(pos)
        fields.append((tag, value))
    if len(fields) < 4 or fields[0] != (0x16, b"IM4P"):
        raise ValueError("Invalid IM4P fields")
    if fields[1][0] != 0x16 or fields[3][0] != 0x04:
        raise ValueError("Invalid IM4P type or payload field")
    return fields[1][1].decode("ascii"), fields[2][1].decode("ascii")


def patch_im4p(kernel_im4p: Path, output_dir: Path, recipe_path: Path,
               img4_tool: Path, ipsw_tool: Path, *, groups: list[str] | None = None,
               force: bool = False) -> dict:
    kernel_im4p = Path(kernel_im4p).expanduser().resolve()
    output_dir = Path(output_dir).expanduser().resolve()
    recipe_path = Path(recipe_path).expanduser().resolve()
    img4_tool = Path(img4_tool).expanduser().resolve()
    ipsw_tool = Path(ipsw_tool).expanduser().resolve()
    for path in (kernel_im4p, recipe_path, img4_tool, ipsw_tool):
        if not path.is_file():
            raise FileNotFoundError(path)
    recipe = load_recipe(recipe_path)
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "kernel-patch.json"
    inputs = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in (kernel_im4p, recipe_path, img4_tool, ipsw_tool)}
    old = load(report_path) if not force else {}
    macho_path = output_dir / "KernelCache.macho"
    im4p_path = output_dir / "KernelCache.im4p"
    if (old.get("inputs") == inputs and old.get("offline_verified") is True
            and macho_path.is_file() and im4p_path.is_file()
            and old.get("files", {}).get("KernelCache.macho") == hashlib.sha256(macho_path.read_bytes()).hexdigest()
            and old.get("files", {}).get("KernelCache.im4p") == hashlib.sha256(im4p_path.read_bytes()).hexdigest()):
        return {**old, "reused": True}
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        raw_path = Path(temporary) / "KernelCache.raw"
        subprocess.run([str(img4_tool), "-i", str(kernel_im4p), "-o", str(raw_path)],
                       check=True, stdout=subprocess.DEVNULL)
        raw = raw_path.read_bytes()
        patched, report = apply_recipe(KernelCache(raw), recipe, groups=groups)
        macho_path.write_bytes(patched)
        kind, version = _im4p_fields(kernel_im4p)
        subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(macho_path),
                        "--type", kind, "--version", version, "--compress", "lzfse_iboot",
                        "--output", str(im4p_path), "--no-color"], check=True)
        readback = Path(temporary) / "readback.macho"
        subprocess.run([str(img4_tool), "-i", str(im4p_path), "-o", str(readback)],
                       check=True, stdout=subprocess.DEVNULL)
        if hashlib.sha256(readback.read_bytes()).hexdigest() != hashlib.sha256(patched).hexdigest():
            raise ValueError("KernelCache IM4P readback mismatch")
    result = {
        "inputs": inputs, "recipe": str(recipe_path), "groups": groups,
        "report": report, "files": {
            "KernelCache.macho": hashlib.sha256(macho_path.read_bytes()).hexdigest(),
            "KernelCache.im4p": hashlib.sha256(im4p_path.read_bytes()).hexdigest(),
        },
        "im4p_type": kind, "im4p_version": version,
        "offline_verified": True, "device_tested": False, "reused": False,
    }
    save(report_path, result)
    return result
