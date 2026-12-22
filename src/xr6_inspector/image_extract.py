"""Extract and verify local OS images from the selected user-supplied IPSWs."""
from __future__ import annotations

import hashlib
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .config import load, save

PHONE5_ROOT = {
    "key": "phone5-root", "role": "phone5", "components": ("OS",),
    "boards": {"n41ap", "n42ap"}, "output_name": "OS.dmg", "required": True,
}
BASELINE_ROLE = "xr"
BASELINE_BOARDS = {"n841ap"}
BASELINE_SPECS = (
    {"key": "iBSS", "components": ("iBSS",), "output_name": "iBSS.im4p", "required": True},
    {"key": "iBEC", "components": ("iBEC",), "output_name": "iBEC.im4p", "required": True},
    {"key": "DeviceTree", "components": ("DeviceTree",), "output_name": "DeviceTree.im4p", "required": True},
    {"key": "KernelCache", "components": ("KernelCache",), "output_name": "KernelCache.im4p", "required": True},
    {"key": "RestoreTrustCache", "components": ("RestoreTrustCache",), "output_name": "RestoreTrustCache.im4p", "required": True},
    {"key": "RestoreRamDisk", "components": ("RestoreRamDisk",), "output_name": "RestoreRamDisk.im4p", "required": True},
    {"key": "GFX", "components": ("GFX",), "output_name": "GFX.im4p", "required": False},
    {"key": "ANE", "components": ("ANE",), "output_name": "ANE.im4p", "required": False},
    {"key": "SIO", "components": ("SIO",), "output_name": "SIO.im4p", "required": False},
    {"key": "ISP", "components": ("ISP",), "output_name": "ISP.im4p", "required": False},
    {"key": "AOP", "components": ("AOP",), "output_name": "AOP.im4p", "required": False},
    {"key": "RestoreSEP", "components": ("RestoreSEP", "SEP"), "output_name": "RestoreSEP.im4p", "required": False},
)
DIGEST_ALGORITHMS = {20: "sha1", 32: "sha256", 48: "sha384"}


def _digest(path: Path, algorithm: str) -> str:
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            result.update(chunk)
    return result.hexdigest()


def choose_member(ipsw: Path, components, boards: set[str]) -> tuple[str, str, bytes]:
    """Return (component, member path, manifest digest) for one board set."""
    wanted_boards = {board.lower() for board in boards}
    with zipfile.ZipFile(ipsw) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
    for name in components:
        choices = []
        for identity in manifest.get("BuildIdentities", []):
            info = identity.get("Info") or {}
            if str(info.get("DeviceClass", "")).lower() not in wanted_boards:
                continue
            entry = (identity.get("Manifest") or {}).get(name)
            if not isinstance(entry, dict):
                continue
            entry_info = entry.get("Info") or {}
            path = entry_info.get("Path") or entry.get("Path")
            digest = entry.get("Digest")
            if not isinstance(path, str) or not isinstance(digest, (bytes, bytearray)):
                continue
            choices.append((info.get("Variant"), path, bytes(digest)))
        if not choices:
            continue
        distinct = {(path, digest) for _, path, digest in choices}
        if len(distinct) > 1:
            preferred = {(path, digest) for variant, path, digest in choices
                         if variant == "Customer Erase Install (IPSW)"}
            if preferred:
                distinct = preferred
        if len(distinct) != 1:
            raise ValueError(f"Ambiguous manifest entries for {name} in {ipsw.name}: {sorted(distinct)}")
        member, digest = next(iter(distinct))
        relative = Path(member)
        if not relative.parts or relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Unsupported manifest member path: {member}")
        return name, member, digest
    raise ValueError(f"Manifest in {ipsw.name} has no {components} for boards {sorted(wanted_boards)}")


def extract_member(config: dict, spec: dict, output_dir: Path, ipsw_tool: Path | None,
                   *, force: bool = False) -> dict:
    """Extract one manifest member, verify its digest, and cache the result."""
    role = spec["role"]
    key = spec["key"]
    ipsw = Path(config[role]).resolve(strict=True)
    component, member, digest = choose_member(ipsw, spec["components"],
                                               {b.lower() for b in spec["boards"]})
    algorithm = DIGEST_ALGORITHMS.get(len(digest))
    if not algorithm:
        raise ValueError(f"Unsupported BuildManifest digest length {len(digest)} for {member}")
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = output_dir / spec["output_name"]
    report_path = output_dir / f"{key}.extraction.json"
    expected = digest.hex()
    old = load(report_path) if not force else {}
    if (old.get("ipsw") == str(ipsw) and old.get("member") == member
            and old.get("manifest_digest") == expected
            and old.get("digest_algorithm") == algorithm
            and old.get("output") == str(destination) and destination.is_file()
            and _digest(destination, algorithm) == expected):
        return {**old, "reused": True}
    with zipfile.ZipFile(ipsw) as archive:
        try:
            info = archive.getinfo(member)
        except KeyError as exc:
            raise ValueError(f"IPSW is missing {member}") from exc
        encrypted = member.endswith(".aea")
        if encrypted and (ipsw_tool is None or not Path(ipsw_tool).is_file()):
            raise FileNotFoundError(f"Missing ipsw tool to decrypt {member}")
        if shutil.disk_usage(output_dir).free < info.file_size * (3 if encrypted else 1):
            raise OSError(f"Not enough disk space to extract and decrypt {member}")
        wrapper = output_dir / Path(member).name
        with tempfile.NamedTemporaryFile(dir=output_dir, delete=False) as temporary:
            temp_path = Path(temporary.name)
            try:
                with archive.open(info) as source:
                    shutil.copyfileobj(source, temporary, length=8 * 1024**2)
                temporary.flush()
                if temp_path.stat().st_size != info.file_size:
                    raise ValueError(f"IPSW image extraction size mismatch: {member}")
                temp_path.replace(wrapper)
            finally:
                temp_path.unlink(missing_ok=True)
    if encrypted:
        subprocess.run([str(ipsw_tool), "fw", "aea", str(wrapper), "--output", str(output_dir),
                        "--no-color"], check=True)
        decrypted = output_dir / Path(member).name.removesuffix(".aea")
    else:
        decrypted = wrapper
    if decrypted != destination:
        if not decrypted.is_file():
            raise FileNotFoundError(f"Decrypted image missing: {decrypted}")
        decrypted.replace(destination)
    if not destination.is_file():
        raise FileNotFoundError(f"Extracted image missing: {destination}")
    actual = _digest(destination, algorithm)
    if actual != expected:
        raise ValueError(f"Extracted image {destination.name} does not match its BuildManifest digest")
    report = {
        "key": key, "role": role, "component": component, "ipsw": str(ipsw),
        "member": member, "output": str(destination), "output_name": destination.name,
        "bytes": destination.stat().st_size, "digest_algorithm": algorithm,
        "manifest_digest": expected, "manifest_digest_verified": True,
        "output_sha256": _digest(destination, "sha256"), "encrypted": encrypted,
        "wrapper": str(wrapper) if encrypted else None, "reused": False,
    }
    save(report_path, report)
    return report


def _payload(img4_tool: Path, source: Path, destination: Path) -> None:
    subprocess.run([str(img4_tool), "-i", str(source), "-o", str(destination)],
                   check=True, stdout=subprocess.DEVNULL)
    if not destination.is_file():
        raise ValueError(f"IMG4 payload extraction produced no file: {destination}")


def extract_baseline(config: dict, output_dir: Path, ipsw_tool: Path | None, img4_tool: Path | None,
                     *, force: bool = False) -> dict:
    """Extract XR 18.7.12 boot components and raw iBSS/RestoreRamDisk payloads."""
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    components = {}
    missing = []
    for base in BASELINE_SPECS:
        spec = {**base, "role": BASELINE_ROLE, "boards": set(BASELINE_BOARDS)}
        try:
            report = extract_member(config, spec, output_dir, ipsw_tool, force=force)
        except ValueError as exc:
            if base["required"]:
                raise
            missing.append({"key": base["key"], "reason": str(exc)})
            continue
        components[base["key"]] = report
        if base["key"] in ("iBSS", "RestoreRamDisk"):
            raw_name = "iBSS.raw" if base["key"] == "iBSS" else "RestoreRamDisk.dmg"
            raw_path = output_dir / raw_name
            if img4_tool is None or not Path(img4_tool).is_file():
                raise FileNotFoundError("Baseline raw payload extraction requires a local img4 executable")
            _payload(Path(img4_tool), Path(report["output"]), raw_path)
            report.update(raw=str(raw_path), raw_sha256=_digest(raw_path, "sha256"),
                          raw_payload_extracted=True)
            save(output_dir / f"{base['key']}.extraction.json", report)
    summary = {
        "role": BASELINE_ROLE, "components": components, "missing_optional": missing,
        "output_dir": str(output_dir), "offline_verified": True, "device_tested": False,
    }
    save(output_dir / "baseline-extraction.json", summary)
    return summary
