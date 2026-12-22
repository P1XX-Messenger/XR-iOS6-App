"""Scan a mounted iOS 6.1.3 root for Mach-O bitness and architecture."""
from __future__ import annotations

import os
import plistlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import macho

FRAMEWORK_BASES = ("System/Library/Frameworks", "System/Library/PrivateFrameworks")
LAUNCHD_BASES = ("System/Library/LaunchDaemons", "System/Library/LaunchAgents")
BINARY_BASES = ("bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec")


def _bucket(relative: str) -> str:
    if relative.startswith("Applications/"):
        return "applications"
    if relative.startswith("System/Library/Frameworks/"):
        return "system_frameworks"
    if relative.startswith("System/Library/PrivateFrameworks/"):
        return "private_frameworks"
    if (relative.startswith("System/Library/LaunchDaemons/")
            or relative.startswith("System/Library/LaunchAgents/")):
        return "launchd_units"
    if relative.startswith("usr/lib/"):
        return "usr_lib"
    if relative.startswith("usr/libexec/"):
        return "usr_libexec"
    if relative.startswith(("bin/", "sbin/", "usr/bin/", "usr/sbin/")):
        return "binaries"
    if relative.startswith("System/Library/"):
        return "system_library"
    return "other"


def _count_bundles(folder: Path, suffix: str) -> int:
    if not folder.is_dir():
        return 0
    return sum(1 for path in folder.iterdir() if path.is_dir() and path.name.endswith(suffix))


def _count_files(folder: Path) -> int:
    if not folder.is_dir():
        return 0
    return sum(1 for path in folder.iterdir() if path.is_file())


def _system_version(root: Path) -> dict | None:
    path = root / "System/Library/CoreServices/SystemVersion.plist"
    if not path.is_file():
        return None
    try:
        data = plistlib.loads(path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("ProductVersion")
    build = data.get("ProductBuildVersion")
    if not isinstance(version, str) or not isinstance(build, str):
        return None
    return {"ProductVersion": version, "ProductBuildVersion": build}


def scan(root: Path) -> dict:
    """Inventory Mach-O binaries and key iOS 6 userland components under root."""
    root = Path(root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Userland root is not a directory: {root}")
    files_scanned = 0
    bytes_scanned = 0
    macho_total = 0
    thin = 0
    fat = 0
    bits_32 = 0
    bits_64 = 0
    mixed = 0
    invalid = 0
    architectures: Counter[str] = Counter()
    files_by_bucket: Counter[str] = Counter()
    macho_by_bucket: Counter[str] = Counter()
    bytes_by_bucket: Counter[str] = Counter()
    arm64: list[str] = []
    arm64_count = 0
    fat_examples: list[str] = []
    fat_count = 0
    for folder, directories, names in os.walk(root, followlinks=False):
        directories.sort()
        names.sort()
        for name in names:
            path = Path(folder) / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            bucket = _bucket(relative)
            try:
                size = path.stat().st_size
                info = macho.info(path)
            except (OSError, ValueError):
                invalid += 1
                continue
            files_scanned += 1
            bytes_scanned += size
            files_by_bucket[bucket] += 1
            bytes_by_bucket[bucket] += size
            if info is None:
                continue
            macho_total += 1
            macho_by_bucket[bucket] += 1
            if info["format"] == "fat":
                fat += 1
                fat_count += 1
                if len(fat_examples) < 50:
                    fat_examples.append(relative)
            else:
                thin += 1
            if info["bits"] == 32:
                bits_32 += 1
            elif info["bits"] == 64:
                bits_64 += 1
            else:
                mixed += 1
            is_arm64 = False
            for part in info["slices"]:
                architectures[part["arch"]] += 1
                if part["cputype"] == macho.CPU_TYPE_ARM64:
                    is_arm64 = True
            if is_arm64:
                arm64_count += 1
                if len(arm64) < 50:
                    arm64.append(relative)
    springboard = (root / "System/Library/CoreServices/SpringBoard.app/SpringBoard").is_file()
    launchd = any((root / entry).is_file() for entry in ("sbin/launchd", "usr/libexec/launchd"))
    dyld = (root / "usr/lib/dyld").is_file()
    libsystem = any((root / entry).is_file() for entry in (
        "usr/lib/libSystem.B.dylib", "usr/lib/system/libsystem_c.dylib"))
    frameworks = sum(_count_bundles(root / base, ".framework") for base in FRAMEWORK_BASES)
    applications = _count_bundles(root / "Applications", ".app")
    launchd_units = sum(_count_files(root / base) for base in LAUNCHD_BASES)
    warnings = []
    if bits_64:
        warnings.append(f"{bits_64} 64-bit Mach-O files present; a stock iOS 6.1.3 root is expected to be 32-bit")
    if mixed:
        warnings.append(f"{mixed} fat Mach-O files mix 32-bit and 64-bit slices")
    if not springboard:
        warnings.append("SpringBoard binary not found at System/Library/CoreServices/SpringBoard.app/SpringBoard")
    if not launchd:
        warnings.append("launchd binary not found under sbin/ or usr/libexec/")
    if not dyld:
        warnings.append("usr/lib/dyld not found")
    if not libsystem:
        warnings.append("libSystem not found under usr/lib/")
    if not applications:
        warnings.append("No .app bundles found under Applications/")
    report = {
        "root": str(root),
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "mach_o": {
            "total": macho_total, "thin": thin, "fat": fat,
            "bits_32": bits_32, "bits_64": bits_64, "mixed": mixed, "invalid": invalid,
        },
        "architectures": dict(sorted(architectures.items())),
        "arm64_binary_count": arm64_count,
        "arm64_examples": sorted(arm64),
        "fat_binary_count": fat_count,
        "fat_examples": sorted(fat_examples),
        "files_by_bucket": dict(sorted(files_by_bucket.items())),
        "mach_o_by_bucket": dict(sorted(macho_by_bucket.items())),
        "bytes_by_bucket": dict(sorted(bytes_by_bucket.items())),
        "framework_bundles": frameworks,
        "application_bundles": applications,
        "launchd_units": launchd_units,
        "springboard_present": springboard,
        "launchd_present": launchd,
        "dyld_present": dyld,
        "libsystem_present": libsystem,
        "system_version": _system_version(root),
        "warnings": warnings,
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    return report
