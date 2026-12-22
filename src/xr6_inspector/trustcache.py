"""TrustCache v2 CDHash management and rtsc IM4P packaging."""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
from pathlib import Path


def get_cdhash(binary: Path, codesign_tool: str | Path = "codesign") -> bytes:
    """Return the 20-byte SHA-256 CDHash of a signed Mach-O binary."""
    output = subprocess.check_output([str(codesign_tool), "-dvvv", str(binary)],
                                     stderr=subprocess.STDOUT, text=True)
    match = re.search(r"^CDHash=([0-9a-fA-F]{40})$", output, re.M)
    if not match:
        raise ValueError(f"No CDHash found for {binary}")
    return bytes.fromhex(match.group(1))


def parse_v2(raw: bytes) -> dict[bytes, bytes]:
    if len(raw) < 24:
        raise ValueError("TrustCache v2 is too short")
    version, _uuid, count = struct.unpack_from("<I16sI", raw)
    if version != 2 or len(raw) != 24 + 24 * count:
        raise ValueError("Invalid TrustCache v2 format")
    return {raw[24 + 24 * index:44 + 24 * index]: raw[44 + 24 * index:48 + 24 * index]
            for index in range(count)}


def build_v2(entries: dict[bytes, bytes]) -> bytes:
    for cdhash, flags in entries.items():
        if len(cdhash) != 20 or len(flags) != 4:
            raise ValueError("Invalid TrustCache v2 entry")
    ordered = sorted(entries)
    body = b"".join(cdhash + entries[cdhash] for cdhash in ordered)
    uuid = hashlib.sha256(body).digest()[:16]
    return struct.pack("<I16sI", 2, uuid, len(ordered)) + body


def missing_cdhashes(tc_bin: Path, binaries: dict[str, Path], *,
                     codesign_tool: str | Path = "codesign") -> list[str]:
    """List signed binaries absent from a local TrustCache v2 payload."""
    entries = parse_v2(tc_bin.read_bytes())
    return [name for name, path in binaries.items()
            if get_cdhash(path, codesign_tool) not in entries]


def merge_trustcache(source_tc: Path, dst_tc: Path, extra_binaries: dict[str, Path],
                     *, codesign_tool: str | Path = "codesign") -> dict:
    """Merge extra binary CDHashes into a TrustCache v2 file and write dst_tc."""
    entries = parse_v2(source_tc.read_bytes())
    added: dict[str, str] = {}
    for name, path in extra_binaries.items():
        cdhash = get_cdhash(path, codesign_tool)
        entries[cdhash] = bytes((2, 0, 0, 0))
        added[name] = cdhash.hex()
    raw = build_v2(entries)
    dst_tc.parent.mkdir(parents=True, exist_ok=True)
    dst_tc.write_bytes(raw)
    if dst_tc.read_bytes() != raw:
        raise ValueError("TrustCache v2 readback mismatch")
    return {"entries": len(entries), "added": added, "sha256": hashlib.sha256(raw).hexdigest()}


def pack_im4p(tc_bin: Path, dst_im4p: Path, version_desc: str, ipsw_tool: str | Path,
              img4_tool: str | Path) -> None:
    """Pack TrustCache.bin into an rtsc IM4P and verify exact SHA-256 readback."""
    subprocess.run([
        str(ipsw_tool), "img4", "im4p", "create", str(tc_bin),
        "--type", "rtsc", "--version", version_desc,
        "--output", str(dst_im4p), "--no-color",
    ], check=True)
    verify = dst_im4p.with_suffix(".verify.bin")
    try:
        subprocess.run([str(img4_tool), "-i", str(dst_im4p), "-o", str(verify)], check=True,
                       stdout=subprocess.DEVNULL)
        if hashlib.sha256(verify.read_bytes()).hexdigest() != hashlib.sha256(tc_bin.read_bytes()).hexdigest():
            raise ValueError("RestoreTrustCache IM4P readback mismatch")
    finally:
        verify.unlink(missing_ok=True)
