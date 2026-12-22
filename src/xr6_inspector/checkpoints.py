"""Fingerprints for resumeable local verification caches."""
from __future__ import annotations

from pathlib import Path


def fingerprint(path: Path) -> list:
    stat = path.stat()
    return [str(path.resolve()), stat.st_dev, stat.st_ino, stat.st_size,
            stat.st_mtime_ns, stat.st_ctime_ns]


def matches_fingerprint(saved: object, current: list, *, prepared: bool = False) -> bool:
    """Match persisted records without relying on a per-mount device number.

    Full verification caches retain inode and timestamp comparisons. Prepared
    flash inputs use the documented fast path: resolved path and byte size.
    Existing six-field checkpoint files do not require migration.
    """
    if not isinstance(saved, (list, tuple)) or len(saved) != 6 or len(current) != 6:
        return False
    fields = (0, 3) if prepared else (0, 2, 3, 4, 5)
    return all(saved[index] == current[index] for index in fields)
