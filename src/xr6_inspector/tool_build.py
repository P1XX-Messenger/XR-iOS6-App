"""Compile the arm64 on-device maintenance helpers on macOS."""
from __future__ import annotations

import hashlib
import plistlib
import platform
import shutil
import subprocess
from pathlib import Path

from .config import load, save

TOOLS = ("xr6_fastcopy", "xr6_tools")


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            value.update(chunk)
    return value.hexdigest()


def default_sources() -> Path:
    return Path(__file__).resolve().parents[2] / "device"


def build_tools(source_dir: Path | None, output_dir: Path, *, force: bool = False) -> dict:
    """Build xr6_fastcopy and xr6_tools for arm64 iOS and sign them with platform-application."""
    if platform.system() != "Darwin":
        raise RuntimeError("Building the arm64 maintenance tools requires macOS with Xcode")
    source_dir = (Path(source_dir) if source_dir else default_sources()).expanduser().resolve()
    output_dir = Path(output_dir).expanduser().resolve()
    entitlements = source_dir / "xr6_tools.entitlements.plist"
    sources = {
        "xr6_fastcopy": source_dir / "xr6_fastcopy.c",
        "xr6_tools": source_dir / "xr6_tools.c",
    }
    for path in (entitlements, *sources.values()):
        if not path.is_file():
            raise FileNotFoundError(path)
    xcrun = shutil.which("xcrun")
    ldid = shutil.which("ldid") or shutil.which("ldid", path="/opt/local/bin:/opt/homebrew/bin:/usr/local/bin")
    if not xcrun:
        raise FileNotFoundError("xcrun not found; install Xcode command-line tools")
    if not ldid:
        raise FileNotFoundError("ldid not found; install ldid (brew install ldid)")
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                  text=True).strip()
    expected_entitlements = plistlib.loads(entitlements.read_bytes())
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "build.json"
    inputs = {str(path): _digest(path) for path in (entitlements, *sources.values())}
    inputs[f"toolchain:{xcrun}"] = _digest(Path(xcrun))
    inputs[f"sdk:{sdk}"] = _digest(Path(sdk)) if Path(sdk).is_file() else sdk
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and old.get("offline_verified") is True
            and all((output_dir / name).is_file()
                    and old.get("files", {}).get(name) == _digest(output_dir / name)
                    for name in TOOLS)):
        return {**old, "reused": True}
    records = {}
    for name, source in sources.items():
        output = output_dir / name
        temporary = output_dir / f".{name}.building"
        try:
            command = [
                xcrun, "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios12.0",
                "-isysroot", sdk, "-Os", "-Wall", "-Wextra", "-Werror", "-Wl,-no_uuid",
                str(source), "-framework", "CoreFoundation", "-framework", "IOKit",
                "-o", str(temporary),
            ]
            subprocess.run(command, check=True)
            subprocess.run([ldid, "-S" + str(entitlements), str(temporary)], check=True)
            signed = plistlib.loads(subprocess.check_output([ldid, "-e", str(temporary)]))
            if signed != expected_entitlements:
                raise ValueError(f"{name} entitlements readback mismatch")
            lipo = shutil.which("lipo") or "/usr/bin/lipo"
            archs = subprocess.check_output([lipo, "-archs", str(temporary)], text=True).split()
            if archs != ["arm64"]:
                raise ValueError(f"{name} has wrong architecture: {archs}")
            temporary.replace(output)
            output.chmod(0o755)
        finally:
            temporary.unlink(missing_ok=True)
        records[name] = _digest(output)
    result = {"inputs": inputs, "files": records, "arch": "arm64",
              "entitlements": str(entitlements), "offline_verified": True,
              "device_tested": False, "reused": False}
    save(report_path, result)
    return result
