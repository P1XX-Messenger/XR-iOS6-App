"""Read-only stock-device identity check before entering DFU."""
from __future__ import annotations

import hashlib
import subprocess
from datetime import datetime, timezone

from .env_check import _which

EXPECTED = {"ProductType": "iPhone11,8", "ProductVersion": "18.7.12", "BuildVersion": "22H390"}


def _run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=10)


def inspect() -> dict:
    id_tool = _which("idevice_id")
    info_tool = _which("ideviceinfo")
    if "not found" in (id_tool, info_tool):
        return {"ready": False, "reason": "idevice_id or ideviceinfo is missing"}
    try:
        found = _run([id_tool, "-l"])
    except (OSError, subprocess.TimeoutExpired):
        return {"ready": False, "reason": "USB device enumeration timed out or failed"}
    if found.returncode:
        return {"ready": False, "reason": "USB device enumeration failed"}
    identifiers = [line.strip() for line in found.stdout.splitlines() if line.strip()]
    if len(identifiers) != 1:
        return {"ready": False, "device_count": len(identifiers),
                "reason": "Exactly one queryable device must be connected"}
    result: dict = {"device_count": 1, "ready": False,
                    "observed_at_utc": datetime.now(timezone.utc).isoformat(),
                    "udid_sha256": hashlib.sha256(identifiers[0].encode()).hexdigest()}
    for key in EXPECTED:
        try:
            query = _run([info_tool, "-u", identifiers[0], "-k", key])
        except (OSError, subprocess.TimeoutExpired):
            result["reason"] = f"Could not read {key}: query timed out or failed"
            return result
        if query.returncode:
            result["reason"] = ("Device pairing record is invalid; cannot confirm the native version"
                                if "Invalid HostID" in query.stderr
                                else f"Could not read {key}; device returned no usable value")
            return result
        result[key] = query.stdout.strip()
    mismatches = [key for key, value in EXPECTED.items() if result.get(key) != value]
    result["ready"] = not mismatches
    result["reason"] = ("Product type, version, and build match" if not mismatches
                        else "Mismatch: " + ", ".join(mismatches))
    return result
