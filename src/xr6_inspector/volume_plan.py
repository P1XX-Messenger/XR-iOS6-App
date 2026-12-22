"""Read-only size and digest plan for the XR6-System and XR6-Data volumes."""
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from .config import save
from .image_extract import DIGEST_ALGORITHMS, PHONE5_ROOT, choose_member

SYSTEM_VOLUME = "XR6-System"
DATA_VOLUME = "XR6-Data"
SYSTEM_EXPANSION_FACTOR = 3.0
MIN_SYSTEM_BYTES = 2 * 1024**3
DEFAULT_DATA_BYTES = 4 * 1024**3
NATIVE_VOLUMES = ("System", "Data", "xART", "Baseband Data", "Hardware",
                  "Preboot", "Update", "User")


def _digest(path: Path, algorithm: str) -> str:
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            result.update(chunk)
    return result.hexdigest()


def plan_volumes(config: dict, root_image: Path, report_path: Path, *,
                 data_bytes: int = DEFAULT_DATA_BYTES, system_bytes: int | None = None,
                 board: str | None = None) -> dict:
    """Verify the 6.1.3 root image and size the two planned APFS volumes."""
    root_image = Path(root_image).expanduser().resolve(strict=True)
    ipsw = Path(config["phone5"]).resolve(strict=True)
    boards = {board.lower()} if board else set(PHONE5_ROOT["boards"])
    if not boards <= {"n41ap", "n42ap"}:
        raise ValueError("--board must be n41ap or n42ap for the iPhone 5 6.1.3 source")
    component, member, digest = choose_member(ipsw, PHONE5_ROOT["components"], boards)
    algorithm = DIGEST_ALGORITHMS.get(len(digest))
    if not algorithm:
        raise ValueError(f"Unsupported BuildManifest digest length {len(digest)} for {member}")
    actual = _digest(root_image, algorithm)
    if actual != digest.hex():
        raise ValueError(f"Root image does not match the {component} digest in the selected "
                         f"iPhone 5 IPSW: {root_image}")
    source_bytes = root_image.stat().st_size
    estimated = system_bytes is None
    if system_bytes is None:
        system_bytes = max(MIN_SYSTEM_BYTES, int(source_bytes * SYSTEM_EXPANSION_FACTOR))
    if not isinstance(system_bytes, int) or system_bytes <= 0:
        raise ValueError("--system-bytes must be a positive integer")
    if not isinstance(data_bytes, int) or data_bytes <= 0:
        raise ValueError("--data-bytes must be a positive integer")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    volumes = {
        SYSTEM_VOLUME: {
            "bytes": system_bytes, "role": "read-only system", "read_only": True,
            "estimated": estimated, "source": str(root_image), "source_bytes": source_bytes,
            "filesystem": "APFS", "contents": "iOS 6.1.3 root image (converted or carried from HFS+)",
        },
        DATA_VOLUME: {
            "bytes": data_bytes, "role": "read-write data", "read_only": False,
            "estimated": False, "source": "generic iOS 6 bootstrap template",
            "filesystem": "APFS",
            "contents": "no historical activation, keybag, or persona files",
        },
    }
    report = {
        "volumes": volumes,
        "total_planned_bytes": system_bytes + data_bytes,
        "system_bytes_estimated": estimated,
        "source_image": {
            "path": str(root_image), "bytes": source_bytes,
            "sha256": _digest(root_image, "sha256"),
            "manifest_component": component, "manifest_member": member,
            "digest_algorithm": algorithm, "manifest_digest_verified": True,
        },
        "native_volumes_expected": list(NATIVE_VOLUMES),
        "host_workspace_free_bytes": shutil.disk_usage(report_path.parent).free,
        "device_space_verified": False,
        "device_layout_verified": False,
        "device_write_performed": False,
        "boot_host_verified": False,
        "read_only_plan": True,
    }
    save(report_path, report)
    return report
