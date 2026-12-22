"""Local configuration for XR-iOS6.

The tool works only with two official IPSWs supplied by the user:
- iPhone XR 18.7.12 (22H390): native boot baseline
- iPhone 5,1/5,2 6.1.3 (10B329): 32-bit port source
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

APP_DIR = "xr6-inspector"
HOME = Path.home() / "Library/Application Support/xr6-inspector"
CONFIG = HOME / "config.json"
# Display name, marketing version, build, acceptable product identifiers
TARGETS = {
    "xr": ("iPhone XR (baseline)", "18.7.12", "22H390", {"iPhone11,8"}),
    "phone5": ("iPhone 5 (6.1.3 source)", "6.1.3", "10B329", {"iPhone5,1", "iPhone5,2"}),
}
BASELINE = "xr"
SOURCE = "phone5"


def active_config() -> Path:
    """Return the config path, honouring XR6_CONFIG for isolated tests."""
    override = os.environ.get("XR6_CONFIG")
    return Path(override).expanduser() if override else CONFIG


def save(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        name = Path(temp.name)
    try:
        name.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        os.replace(name, path)
    finally:
        name.unlink(missing_ok=True)


def load(path: Path) -> dict:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid JSON object: {path}")
    return data


def settings(path: Path) -> dict:
    data = load(path)
    if data and any(not isinstance(data.get(k), str) or not Path(data[k]).is_absolute()
                    for k in (*TARGETS, "workspace")):
        raise ValueError(f"Invalid configuration {path}; use menu option 2 to configure again")
    return data


def firmware_folder(config: dict) -> Path:
    """Locate a shared parent for the two selected local IPSWs."""
    folders = {Path(config[key]).resolve().parent for key in TARGETS}
    if len(folders) != 1:
        raise ValueError("The two IPSWs are in different directories; provide explicit paths")
    return folders.pop()
