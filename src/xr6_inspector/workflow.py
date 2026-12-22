"""High-level offline pipeline for the XR-iOS6 port."""
from __future__ import annotations

from pathlib import Path

from . import compat_plan, firmware_audit, image_extract, volume_plan
from .config import load, save
from .image_extract import PHONE5_ROOT


def extract_inputs(config: dict, log, *, ipsw_tool: Path | None, img4_tool: Path,
                    force: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr6-inspector"
    root_dir = root / "stock-root/phone5"
    stock_dir = root / "stock-boot-inputs/xr"
    root_report = image_extract.extract_member(config, PHONE5_ROOT, root_dir, ipsw_tool,
                                               force=force)
    baseline = image_extract.extract_baseline(config, stock_dir, ipsw_tool, img4_tool,
                                              force=force)
    summary = {"root": root_report, "baseline": baseline,
               "offline_verified": True, "device_tested": False}
    save(root / "extract.json", summary)
    return summary


def full(config: dict, log, *, ipsw_tool: Path | None, img4_tool: Path,
         force: bool = False, data_bytes: int = volume_plan.DEFAULT_DATA_BYTES,
         system_bytes: int | None = None) -> dict:
    root = Path(config["workspace"]) / "xr6-inspector"
    verified = firmware_audit.audit(config, log, full=True, force=force)
    extracted = extract_inputs(config, log, ipsw_tool=ipsw_tool, img4_tool=img4_tool,
                              force=force)
    volumes = volume_plan.plan_volumes(
        config, Path(extracted["root"]["output"]), root / "volume-plan.json",
        data_bytes=data_bytes, system_bytes=system_bytes)
    inventory_path = root / "userland-inventory.json"
    inventory = load(inventory_path) if inventory_path.is_file() else None
    compat = compat_plan.generate(inventory, root / "compat-plan.json")
    summary = {
        "verified_roles": sorted(verified),
        "root_image": extracted["root"]["output"],
        "baseline": sorted(extracted["baseline"]["components"]),
        "missing_optional": extracted["baseline"]["missing_optional"],
        "volumes": volumes, "compat": compat,
        "offline_verified": True, "device_tested": False, "boot_verified": False,
    }
    save(root / "full.json", summary)
    return summary
