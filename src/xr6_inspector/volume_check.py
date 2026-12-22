"""Read-only APFS volume discovery for an already booted maintenance ramdisk."""
from __future__ import annotations

import re
from pathlib import Path

from .ssh_remote import USBRemote

NATIVE_VOLUMES = ("System", "Data", "xART", "Baseband Data", "Hardware",
                  "Preboot", "Update", "User")
TARGET_VOLUMES = ("XR6-System", "XR6-Data")
VOLUME_COMMAND = ('for s in /dev/disk1s*; do '
                  'echo "$s:$(/System/Library/Filesystems/apfs.fs/apfs.util -p "$s" 2>/dev/null || true)"; '
                  'done')
IDENTITY_COMMAND = "/usr/local/bin/xr6_tools identity"


def parse_volumes(text: str) -> dict[str, str]:
    volumes: dict[str, str] = {}
    for line in text.splitlines():
        match = re.fullmatch(r"(/dev/disk1s\d+):(.+)", line.strip())
        if not match:
            continue
        device, name = match.groups()
        name = name.strip()
        if not name:
            continue
        if name in volumes:
            raise ValueError(f"Duplicate APFS volume name: {name}")
        volumes[name] = device
    return volumes


def parse_identity(text: str) -> dict:
    ecid = re.search(r"ECID_RAW:([0-9A-Fa-f]{16})", text)
    target = re.search(r"TARGET:(\S+)", text)
    if not ecid or not target:
        raise ValueError("DeviceTree identity is missing ECID_RAW or TARGET")
    if not target.group(1).upper().startswith("N841"):
        raise ValueError(f"Device is not an iPhone XR N841: {target.group(1)}")
    return {"ECID": int(ecid.group(1), 16), "ecid_hex": ecid.group(1).upper(),
            "target": target.group(1).upper()}


def assess(volumes: dict[str, str], identity: str) -> dict:
    required = {name: f"/dev/disk1s{index}"
                for index, name in enumerate(NATIVE_VOLUMES, 1)}
    issues = []
    if "N841" not in identity.upper():
        issues.append("Could not confirm DeviceTree target-type=N841")
    for name, expected in required.items():
        if volumes.get(name) != expected:
            issues.append(f"Native volume {name} expected {expected}, found "
                          f"{volumes.get(name, 'not found')}")
    targets = {name: volumes.get(name) for name in TARGET_VOLUMES}
    if any(path is not None and path in required.values() for path in targets.values()):
        issues.append("An XR6 target volume occupies a native volume device node")
    return {
        "native_volumes": {name: volumes.get(name) for name in required},
        "target_volumes": targets,
        "identity_confirmed": "N841" in identity.upper(),
        "layout_valid": not issues,
        "volume_roles_verified": False,
        "device_ecid_verified": False,
        "issues": issues,
        "read_only": True,
    }


def verify_identity(remote, expected_ecid: int) -> dict:
    parsed = parse_identity(remote.run(IDENTITY_COMMAND))
    if parsed["ECID"] != expected_ecid:
        raise ValueError(f"Device ECID {parsed['ecid_hex']} does not match expected "
                         f"{expected_ecid:016X}")
    return parsed


def inspect(key: Path, port: int = 2223, timeout: int = 30, *,
            udid: str | None = None) -> dict:
    with USBRemote(key, port=port, udid=udid, timeout=timeout) as remote:
        volumes = parse_volumes(remote.run(VOLUME_COMMAND))
        identity = remote.run(IDENTITY_COMMAND)
    return assess(volumes, identity)
