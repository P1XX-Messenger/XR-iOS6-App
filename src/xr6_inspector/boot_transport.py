"""Offline validation and guarded USB boot transport for XR boot candidates."""
from __future__ import annotations

import hashlib
import re
import subprocess
import time
from pathlib import Path

from .boot_candidate import validate_candidate
from .config import save


def _query(tool: Path) -> dict:
    output = subprocess.check_output([str(tool), "-q"], stderr=subprocess.STDOUT, text=True)

    def integer(name: str) -> int:
        match = re.search(r"^" + name + r":\s*(?:0x)?([0-9a-fA-F]+)\s*$", output, re.M)
        if not match:
            raise ValueError(f"Device query is missing {name}")
        return int(match.group(1), 16)

    mode = re.search(r"^MODE:\s*(\S+)", output, re.M)
    nonce = re.search(r"^NONC:\s*([0-9a-fA-F]{64})\s*$", output, re.M)
    marker = re.search(r"^PWND:\s*(\S+)", output, re.M)
    return {
        "CPID": integer("CPID"), "BDID": integer("BDID"), "ECID": integer("ECID"),
        "mode": mode.group(1) if mode else None,
        "nonce": nonce.group(1) if nonce else None,
        "pwn_marker": marker.group(1) if marker else None,
    }


def _recovery(tool: Path, target: dict, timeout: int = 30) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            current = _query(tool)
        except (OSError, subprocess.CalledProcessError, ValueError):
            time.sleep(1)
            continue
        if (current["CPID"], current["BDID"], current["ECID"]) != (0x8020, 0x0C, target["ECID"]):
            raise ValueError("Recovery device identity changed")
        if (current["mode"] or "").lower() == "recovery":
            return
        time.sleep(1)
    raise TimeoutError("Timed out waiting for the same XR to enter Recovery mode")


def _boot(candidate: Path, loader: Path, irecovery: Path, profile: str, *,
          execute: bool = False, observe_seconds: int = 90) -> dict:
    candidate = Path(candidate).expanduser().resolve()
    proof = validate_candidate(candidate, require_ticket=True)
    if proof["profile"] != profile:
        raise ValueError(f"Candidate profile is {proof['profile']}, expected {profile}")
    if not execute:
        return {**proof, "dry_run": True}
    loader = Path(loader)
    irecovery = Path(irecovery)
    for path in (loader, irecovery):
        if not path.is_file():
            raise FileNotFoundError(path)
    current = _query(irecovery)
    if (current["CPID"], current["BDID"], current["ECID"]) != (
            0x8020, 0x0C, proof["target"]["ECID"]):
        raise ValueError("DFU device identity does not match the ticket")
    if (current["mode"] or "").lower() != "dfu" or (
            current["pwn_marker"] or "").lower() != "usbliter8":
        raise ValueError("Device is not in matching pwned DFU")
    if not current["nonce"] or hashlib.sha256(
            bytes.fromhex(current["nonce"])).hexdigest() != proof["apnonce_sha256"]:
        raise ValueError("Current ApNonce does not match the ticket")
    usb_inventory = subprocess.run(
        ["/usr/sbin/system_profiler", "SPUSBDataType", "-detailLevel", "mini"],
        capture_output=True, text=True, timeout=20, check=True).stdout
    dfu_serials = re.findall(r"^\s*Serial Number:\s*(CPID:[^\r\n]+)$", usb_inventory, re.M)
    expected_ecid = f"ECID:{proof['target']['ECID']:016X}"
    if (len(dfu_serials) != 1 or expected_ecid not in dfu_serials[0]
            or "CPID:8020" not in dfu_serials[0] or "BDID:0C" not in dfu_serials[0]
            or "PWND:[usbliter8]" not in dfu_serials[0]):
        raise ValueError("Exactly one verified target XR DFU device must be connected")
    handoff = subprocess.run([str(loader), "boot", str(candidate / "iBSS.raw")],
                             capture_output=True)
    _recovery(irecovery, proof["target"])
    for name, command in proof["sequence"]:
        path = candidate / "ticketed" / name
        subprocess.run([str(irecovery), "-f", str(path)], check=True)
        subprocess.run([str(irecovery), "-c", command], check=True)
    if observe_seconds > 0:
        time.sleep(observe_seconds)
    report = {
        **proof, "dry_run": False, "device_tested": True,
        "ibss_transport_returncode": handoff.returncode,
        "image_upload": "transport_completed", "boot_result": "unknown",
    }
    save(candidate / "transport-result.json", report)
    return report


def boot_maintenance(candidate: Path, loader: Path, irecovery: Path, *,
                     execute: bool = False, observe_seconds: int = 90) -> dict:
    return _boot(candidate, loader, irecovery, "maintenance", execute=execute,
                 observe_seconds=observe_seconds)


def boot_disk(candidate: Path, loader: Path, irecovery: Path, *,
              execute: bool = False, observe_seconds: int = 90) -> dict:
    return _boot(candidate, loader, irecovery, "disk", execute=execute,
                 observe_seconds=observe_seconds)
