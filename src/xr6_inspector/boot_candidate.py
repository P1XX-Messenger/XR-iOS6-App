"""Assemble and validate offline boot candidates from verified XR boot inputs."""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .config import load, save
from .ticket_meta import inspect_ticket

PROFILES = ("maintenance", "disk")
CONTAINERS = (
    ("iBSS", "iBSS.im4p", "ibss"),
    ("iBEC", "iBEC.im4p", "ibec"),
    ("RestoreTrustCache", "RestoreTrustCache.im4p", "rtsc"),
    ("RestoreRamDisk", "RestoreRamDisk.im4p", "rdsk"),
    ("DeviceTree", "DeviceTree.im4p", "rdtr"),
    ("KernelCache", "KernelCache.im4p", "rkrn"),
    ("GFX", "GFX.im4p", "gfxf"),
    ("ANE", "ANE.im4p", "anef"),
    ("SIO", "SIO.im4p", "siof"),
    ("ISP", "ISP.im4p", "ispf"),
    ("AOP", "AOP.im4p", "aopf"),
    ("RestoreSEP", "RestoreSEP.im4p", "rsep"),
)
CONTAINER = {name: (file_name, img4_type) for name, file_name, img4_type in CONTAINERS}
ORDER = tuple(name for name, _, _ in CONTAINERS)
PROFILE_COMPONENTS = {
    "maintenance": ("iBSS", "iBEC", "RestoreTrustCache", "RestoreRamDisk",
                    "DeviceTree", "KernelCache", "GFX", "ANE", "SIO"),
    "disk": ("iBSS", "iBEC", "RestoreTrustCache", "DeviceTree", "KernelCache",
             "GFX", "ANE", "SIO", "ISP", "AOP", "RestoreSEP"),
}
REQUIRED = {
    "maintenance": ("iBSS", "iBEC", "RestoreTrustCache", "RestoreRamDisk",
                    "DeviceTree", "KernelCache"),
    "disk": ("iBSS", "iBEC", "RestoreTrustCache", "DeviceTree", "KernelCache"),
}
BOOT_SEQUENCE = {
    "maintenance": ("RestoreRamDisk", "RestoreTrustCache", "GFX", "ANE", "SIO",
                    "DeviceTree", "KernelCache"),
    "disk": ("RestoreTrustCache", "GFX", "ANE", "SIO", "ISP", "AOP",
             "DeviceTree", "RestoreSEP", "KernelCache"),
}
COMMANDS = {
    "RestoreRamDisk": "ramdisk",
    "RestoreTrustCache": "firmware",
    "GFX": "firmware",
    "ANE": "firmware",
    "SIO": "firmware",
    "ISP": "firmware",
    "AOP": "firmware",
    "DeviceTree": "devicetree",
    "RestoreSEP": "rsepfirmware",
    "KernelCache": "bootx",
}
BOOT_PROFILE = "xr6-a12"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_payload(img4_tool: Path, source: Path, destination: Path) -> None:
    subprocess.run([str(img4_tool), "-i", str(source), "-o", str(destination)],
                   check=True, stdout=subprocess.DEVNULL)
    if not destination.is_file():
        raise ValueError(f"IMG4 payload extraction produced no file: {destination}")


def payload_rel(component: str) -> str:
    return "iBSS.raw" if component == "iBSS" else f"payloads/{component}.raw"


def sequence_for(profile: str, available: set[str]) -> list[tuple[str, str]]:
    return [(f"{component}.img4", COMMANDS[component])
            for component in BOOT_SEQUENCE[profile] if component in available]


def _write_boot_script(candidate_dir: Path, profile: str) -> Path:
    path = candidate_dir / "boot.sh"
    script = (
        "#!/bin/sh\n"
        "set -eu\n"
        "DIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n"
        f"printf '%s\\n' \"XR-iOS6 {profile} boot candidate in $DIR. "
        f"Validate and boot with ./xr6.sh boot --candidate $DIR --profile {profile}.\"\n"
    )
    path.write_text(script, encoding="utf8")
    path.chmod(0o755)
    return path


def validate_candidate(candidate_dir: Path, *, require_ticket: bool = True) -> dict:
    """Validate candidate files and, when ticketed, every packaged container."""
    candidate_dir = Path(candidate_dir).expanduser().resolve()
    if not candidate_dir.is_dir():
        raise FileNotFoundError(f"Boot candidate directory not found: {candidate_dir}")
    candidate_path = candidate_dir / "candidate.json"
    if not candidate_path.is_file():
        raise FileNotFoundError(f"Boot candidate report missing: {candidate_path}")
    candidate = load(candidate_path)
    profile = candidate.get("profile")
    if profile not in PROFILES:
        raise ValueError(f"Unsupported boot candidate profile: {profile}")
    if candidate.get("boot_package_created") is not False:
        raise ValueError("Boot candidate report must mark boot_package_created=false")
    if candidate.get("offline_payload_verified") is not True:
        raise ValueError("Boot candidate payloads are not marked offline-payload verified")
    files = candidate.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("Boot candidate report has no file manifest")
    for name, record in files.items():
        relative = Path(name)
        if (not name or relative.is_absolute() or ".." in relative.parts
                or len(relative.parts) > 2):
            raise ValueError(f"Invalid boot candidate file name: {name}")
        path = candidate_dir / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Boot candidate file missing: {name}")
        if (not isinstance(record, dict) or path.stat().st_size != record.get("bytes")
                or _sha256(path) != record.get("sha256")):
            raise ValueError(f"Boot candidate file is corrupt: {name}")
    if "iBSS.raw" not in files:
        raise ValueError("Boot candidate is missing the iBSS.raw payload")
    for component in REQUIRED[profile]:
        file_name = CONTAINER[component][0]
        if file_name not in files:
            raise ValueError(f"Boot candidate is missing {file_name}")
        if payload_rel(component) not in files:
            raise ValueError(f"Boot candidate is missing raw payload for {component}")
    for component in PROFILE_COMPONENTS[profile]:
        if component in REQUIRED[profile]:
            continue
        file_name = CONTAINER[component][0]
        if file_name in files and payload_rel(component) not in files:
            raise ValueError(f"Boot candidate is missing raw payload for optional {component}")
    available = {component for component in PROFILE_COMPONENTS[profile]
                 if CONTAINER[component][0] in files}
    proof: dict = {
        "candidate": str(candidate_dir), "profile": profile,
        "ticketed": candidate.get("ticketed") is True,
        "offline_payload_verified": True, "device_tested": False, "boot_result": "unknown",
    }
    if not require_ticket:
        return proof
    if candidate.get("ticketed") is not True:
        raise ValueError("Boot candidate is not ticketed; provide --ticket or --fetch-ticket")
    packaging_path = candidate_dir / "ticketed/packaging.json"
    if not packaging_path.is_file():
        raise ValueError(f"Ticketed boot candidate packaging report missing: {packaging_path}")
    packaging = load(packaging_path)
    if (packaging.get("final_containers_offline_verified") is not True
            or packaging.get("ticket_meta_validated") is not True):
        raise ValueError("Ticketed boot candidate report is invalid")
    target = packaging.get("target") or {}
    if ((target.get("CHIP"), target.get("BORD")) != (0x8020, 0x0C)
            or not isinstance(target.get("ECID"), int) or target["ECID"] <= 0):
        raise ValueError("Ticket target is not an iPhone XR N841AP")
    nonce_hash = packaging.get("apnonce_sha256")
    if not isinstance(nonce_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce_hash):
        raise ValueError("Ticket is missing the target ApNonce digest")
    if packaging.get("boot_profile") != BOOT_PROFILE:
        raise ValueError("Unsupported boot profile in ticketed report")
    ticket_sha = packaging.get("ticket_sha256")
    if not isinstance(ticket_sha, str) or ticket_sha != candidate.get("ticket_sha256"):
        raise ValueError("Ticket digest does not match the boot candidate report")
    sequence = sequence_for(profile, available)
    expected_names = {f"{component}.img4" for component in available if component != "iBSS"}
    records = packaging.get("files")
    if not isinstance(records, dict) or set(records) != expected_names:
        raise ValueError("Ticketed container list does not match the candidate profile")
    for name, record in records.items():
        if not name.endswith(".img4"):
            raise ValueError(f"Invalid ticketed container name: {name}")
        component = name.removesuffix(".img4")
        if component not in CONTAINER or component == "iBSS":
            raise ValueError(f"Unexpected ticketed container: {name}")
        _file_name, img4_type = CONTAINER[component]
        path = candidate_dir / "ticketed" / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Ticketed container missing: {name}")
        if (not isinstance(record, dict) or path.stat().st_size != record.get("bytes")
                or _sha256(path) != record.get("sha256")):
            raise ValueError(f"Ticketed container is corrupt: {name}")
        if record.get("type") != img4_type:
            raise ValueError(f"Ticketed container type mismatch: {name}")
        raw_rel = payload_rel(component)
        if record.get("payload_sha256") != files[raw_rel]["sha256"]:
            raise ValueError(f"Ticketed container payload does not match its source: {name}")
    if packaging.get("sequence") != [name for name, _ in sequence]:
        raise ValueError("Ticketed sequence does not match the candidate profile")
    proof.update(
        target={"CHIP": target["CHIP"], "BORD": target["BORD"], "ECID": target["ECID"]},
        apnonce_sha256=nonce_hash, ticket_sha256=ticket_sha,
        sequence=sequence, payload_hashes_checked=True, offline_verified=True,
        current_device_nonce_verified=False,
    )
    return proof


def build_candidate(stock_dir: Path, output_dir: Path, img4_tool: Path, *,
                    profile: str = "maintenance", ticket: Path | None = None,
                    overrides_dir: Path | None = None, force: bool = False) -> dict:
    """Assemble an offline boot candidate from stock or overridden XR inputs."""
    if profile not in PROFILES:
        raise ValueError(f"Unsupported boot candidate profile: {profile}")
    stock_dir = Path(stock_dir).expanduser().resolve()
    output_dir = Path(output_dir).expanduser().resolve()
    img4_tool = Path(img4_tool).expanduser().resolve()
    if not stock_dir.is_dir():
        raise FileNotFoundError(f"Stock boot input directory not found: {stock_dir}")
    if not img4_tool.is_file():
        raise FileNotFoundError(f"img4 executable not found: {img4_tool}")
    if overrides_dir is not None:
        overrides_dir = Path(overrides_dir).expanduser().resolve()
        if not overrides_dir.is_dir():
            raise FileNotFoundError(f"Override directory not found: {overrides_dir}")
    if ticket is not None:
        ticket = Path(ticket).expanduser().resolve()
        if not ticket.is_file():
            raise FileNotFoundError(f"Ticket not found: {ticket}")
    ticket_info = inspect_ticket(ticket) if ticket is not None else None
    ticket_sha = ticket_info["ticket_sha256"] if ticket_info is not None else None
    overrides_text = str(overrides_dir) if overrides_dir is not None else None
    if output_dir.exists():
        if force:
            shutil.rmtree(output_dir)
        else:
            old = load(output_dir / "candidate.json")
            if (old.get("profile") == profile and old.get("source_dir") == str(stock_dir)
                    and old.get("overrides_dir") == overrides_text
                    and old.get("ticket_sha256") == ticket_sha
                    and old.get("offline_payload_verified") is True):
                try:
                    validate_candidate(output_dir, require_ticket=ticket is not None)
                    return {**old, "reused": True}
                except (OSError, ValueError, KeyError):
                    pass
            raise ValueError("Candidate directory exists with different inputs; rerun with --force")
    output_dir.mkdir(parents=True, exist_ok=True)
    sources: dict[str, Path] = {}
    available: set[str] = set()
    for component in PROFILE_COMPONENTS[profile]:
        file_name = CONTAINER[component][0]
        selected = None
        if overrides_dir is not None:
            candidate = overrides_dir / file_name
            if candidate.is_file():
                selected = candidate
        if selected is None:
            stock = stock_dir / file_name
            if stock.is_file():
                selected = stock
        if selected is None:
            if component in REQUIRED[profile]:
                raise FileNotFoundError(f"Missing required boot input: {file_name}")
            continue
        sources[component] = selected
        available.add(component)
    files: dict[str, dict] = {}
    for component in ORDER:
        if component not in available:
            continue
        file_name = CONTAINER[component][0]
        source = sources[component]
        copied = output_dir / file_name
        shutil.copyfile(source, copied)
        files[file_name] = {"bytes": copied.stat().st_size, "sha256": _sha256(copied)}
        raw_rel = payload_rel(component)
        raw_path = output_dir / raw_rel
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        _extract_payload(img4_tool, source, raw_path)
        files[raw_rel] = {"bytes": raw_path.stat().st_size, "sha256": _sha256(raw_path)}
    _write_boot_script(output_dir, profile)
    packaging = None
    if ticket is not None:
        ticket_bytes = ticket.read_bytes()
        target_dir = output_dir / "ticketed"
        target_dir.mkdir(parents=True, exist_ok=True)
        records: dict[str, dict] = {}
        with tempfile.TemporaryDirectory(dir=target_dir) as temporary:
            temp = Path(temporary)
            for component in ORDER:
                if component not in available or component == "iBSS":
                    continue
                file_name, img4_type = CONTAINER[component]
                source = sources[component]
                destination = target_dir / f"{component}.img4"
                subprocess.run([str(img4_tool), "-i", str(source), "-o", str(destination),
                                "-M", str(ticket), "-T", img4_type], check=True,
                               stdout=subprocess.DEVNULL)
                embedded = temp / f"{component}.im4m"
                payload = temp / f"{component}.payload"
                subprocess.run([str(img4_tool), "-i", str(destination), "-m", str(embedded)],
                               check=True, stdout=subprocess.DEVNULL)
                if embedded.read_bytes() != ticket_bytes:
                    raise ValueError(f"IMG4 ticket readback mismatch: {component}")
                subprocess.run([str(img4_tool), "-i", str(destination), "-o", str(payload)],
                               check=True, stdout=subprocess.DEVNULL)
                raw_rel = payload_rel(component)
                if _sha256(payload) != files[raw_rel]["sha256"]:
                    raise ValueError(f"IMG4 payload readback mismatch: {component}")
                records[f"{component}.img4"] = {
                    "bytes": destination.stat().st_size, "sha256": _sha256(destination),
                    "type": img4_type, "payload_sha256": files[raw_rel]["sha256"],
                }
        sequence = sequence_for(profile, available)
        packaging = {
            "files": records,
            "sequence": [name for name, _ in sequence],
            "ticket_sha256": ticket_info["ticket_sha256"],
            "target": {key: ticket_info[key] for key in ("CHIP", "BORD", "ECID")},
            "apnonce_sha256": ticket_info["apnonce_sha256"],
            "boot_profile": BOOT_PROFILE, "same_ticket_as_source": False,
            "ticket_meta_validated": True, "final_containers_offline_verified": True,
            "current_device_nonce_verified": False, "boot_package_created": False,
            "device_tested": False, "boot_result": "unknown",
        }
        save(target_dir / "packaging.json", packaging)
    candidate = {
        "label": f"xr6-boot-candidate-{profile}", "profile": profile,
        "source_dir": str(stock_dir), "overrides_dir": overrides_text,
        "files": files, "boot_package_created": False,
        "offline_payload_verified": True, "ticketed": ticket is not None,
        "ticket_sha256": ticket_sha,
        "target": ({"CHIP": ticket_info["CHIP"], "BORD": ticket_info["BORD"],
                    "ECID": ticket_info["ECID"]} if ticket_info is not None else None),
        "apnonce_sha256": (ticket_info["apnonce_sha256"] if ticket_info is not None else None),
        "boot_profile": BOOT_PROFILE,
        "ticket_meta_validated": ticket_info is not None,
        "final_containers_offline_verified": ticket_info is not None,
        "current_device_nonce_verified": False,
        "sequence": ((packaging or {}).get("sequence") or
                     [name for name, _ in sequence_for(profile, available)]),
        "device_tested": False, "boot_result": "unknown", "reused": False,
    }
    save(output_dir / "candidate.json", candidate)
    return candidate
