"""Create and populate XR6-System and XR6-Data over maintenance USB SSH.

The original iPhone 5 6.1.3 OS.dmg is uploaded to the XR, attached with hdik,
mounted read-only, and copied with xr6_fastcopy into new APFS volumes. Native
XR volumes are never modified.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from pathlib import Path

from . import image_extract, volume_check

SYSTEM_VOLUME = "XR6-System"
DATA_VOLUME = "XR6-Data"
SYSTEM_MOUNT = "/mnt9"
DATA_MOUNT = "/mnt10"
SOURCE_MOUNT = "/mnt1"
STAGE_DIR = ".xr6_stage"
SYSTEM_MARKER = ".xr6-install-state.json"
DATA_MARKER = ".xr6-data-state.json"
BUILD_VERSION = "10B329"

# Generic iOS 6 data layout added only when the copied /private/var template
# does not provide it. Historical activation/keybag/user-session files are never
# fabricated or copied from another device.
BOOTSTRAP_DIRECTORIES = (
    ("keybags", 0, 0, "0755"),
    ("PersonaVolumes", 0, 0, "0755"),
    ("Users", 0, 0, "0755"),
    ("db", 501, 20, "0755"),
    ("db/UserManagement", 0, 0, "0755"),
    ("db/com.apple.xpc.launchd", 0, 0, "0755"),
    ("Logs/CrashReporter", 0, 0, "0755"),
    ("mobile/tmp", 501, 501, "1777"),
    ("root/.ssh", 0, 0, "0700"),
)


def _quote(value: str) -> str:
    return shlex.quote(value)


def _digest(path: Path, algorithm: str) -> str:
    value = hashlib.new(algorithm)
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            value.update(chunk)
    return value.hexdigest()


def marker_bytes(volume: str, state: str, root_sha384: str) -> bytes:
    return (json.dumps({"volume": volume, "build": BUILD_VERSION,
                        "root_image_sha384": root_sha384, "state": state},
                       sort_keys=True) + "\n").encode()


def parse_mounts(text: str) -> list[tuple[str, str, set[str]]]:
    entries = []
    for line in text.splitlines():
        match = re.fullmatch(r"(.+?) on (.+?) \(([^\n]*)\)", line.strip())
        if match:
            entries.append((match[1], match[2],
                            {item.strip() for item in match[3].split(",")}))
    return entries


def image_devices(output: str) -> tuple[str, str]:
    """Return (mountable slice, backing image disk) from hdik's attach output."""
    devices = re.findall(r"^(/dev/disk\d+(?:s\d+)*)\b", output, re.M)
    slices = [device for device in devices if re.fullmatch(r"/dev/disk\d+(?:s\d+)+", device)]
    if not slices:
        raise ValueError("Cannot identify a mountable volume in hdik output")
    if any(int(re.match(r"/dev/disk(\d+)", device).group(1)) <= 1 for device in devices):
        raise ValueError("The image unexpectedly resolves to an internal device disk")
    whole_disks = [device for device in devices if re.fullmatch(r"/dev/disk\d+", device)]
    parents = {re.match(r"/dev/disk\d+", device).group(0) for device in devices}
    if not whole_disks and len(parents) != 1:
        raise ValueError("Cannot identify the backing image disk in hdik output")
    return slices[-1], whole_disks[0] if whole_disks else next(iter(parents))


def _layout(remote) -> tuple[dict[str, str], dict]:
    volumes = volume_check.parse_volumes(remote.run(volume_check.VOLUME_COMMAND))
    identity = remote.run(volume_check.IDENTITY_COMMAND)
    return volumes, volume_check.assess(volumes, identity)


def _ensure_mounted(remote, device: str, mount: str, *, readonly: bool = False,
                    command: str | None = None) -> None:
    def reusable() -> bool:
        entries = parse_mounts(remote.run("/sbin/mount"))
        at_target = [(source, options) for source, target, options in entries if target == mount]
        elsewhere = [target for source, target, _options in entries
                     if source == device and target != mount]
        if elsewhere:
            raise ValueError(f"{device} is already mounted at {', '.join(elsewhere)}; expected {mount}")
        if not at_target:
            return False
        if len(at_target) != 1 or at_target[0][0] != device:
            raise ValueError(f"Mountpoint {mount} is occupied by another device: {at_target[0][0]}")
        read_only = bool({"read-only", "ro"} & at_target[0][1])
        if read_only != readonly:
            raise ValueError(f"{device} at {mount} is {'read-only' if read_only else 'writable'}; "
                             f"expected {'read-only' if readonly else 'writable'}")
        print(f"Resume: {device} already mounted at {mount}; reusing", flush=True)
        return True

    if reusable():
        return
    remote.run(f"/bin/mkdir -p {_quote(mount)}")
    if command is None:
        command = (f"/sbin/mount_apfs {'-o ro ' if readonly else ''}"
                   f"{_quote(device)} {_quote(mount)}")
    try:
        remote.run(command, timeout=120)
    except RuntimeError:
        if reusable():
            return
        raise


def _unmount(remote, mount: str) -> None:
    output = remote.run(f"/usr/local/bin/xr6_fastcopy --umount {_quote(mount)}", timeout=120)
    if "UMOUNT_OK" not in output:
        raise RuntimeError(f"Unmount did not confirm success: {mount}: {output.strip()}")


def _remote_hash(remote, path: str, algorithm: str) -> tuple[str, int] | None:
    command = (f"if [ -f {_quote(path)} ]; then "
               f"/usr/local/bin/xr6_tools hash {algorithm} {_quote(path)}; else echo MISSING; fi")
    output = remote.run(command).strip()
    if output == "MISSING":
        return None
    parts = output.split()
    if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{96}", parts[0]) or not parts[1].isdigit():
        raise ValueError(f"Cannot parse remote hash output: {output!r}")
    return parts[0], int(parts[1])


def _write_file(remote, path: str, data: bytes) -> None:
    remote.run(f"/bin/cat > {_quote(path)}", data)


def _read_marker(remote, path: str) -> dict | None:
    output = remote.run(f"/bin/cat {_quote(path)} 2>/dev/null || true").strip()
    if not output:
        return None
    try:
        value = json.loads(output)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _upload(remote, source: Path, destination: str, *, algorithm: str = "sha384") -> dict:
    source = Path(source)
    if not source.is_file():
        raise FileNotFoundError(source)
    expected = _digest(source, algorithm)
    size = source.stat().st_size
    existing = _remote_hash(remote, destination, algorithm)
    if existing == (expected, size):
        print(f"Reusing uploaded {source.name}", flush=True)
        return {"path": destination, "sha256": _digest(source, "sha256"),
                "bytes": size, "reused": True}
    remote.run(f"/bin/mkdir -p {_quote(str(Path(destination).parent))}")
    print(f"Uploading {source.name} ({size / 2**20:,.1f} MiB)", flush=True)
    remote.run_file(f"/bin/cat > {_quote(destination)}", source, timeout=7200)
    actual = _remote_hash(remote, destination, algorithm)
    if actual != (expected, size):
        raise ValueError(f"Uploaded image readback mismatch: {destination}")
    return {"path": destination, "sha256": _digest(source, "sha256"), "bytes": size,
            "reused": False}


def _attach_image(remote, staged: str) -> tuple[str, str]:
    output = remote.run(f"/usr/sbin/hdik -nomount {_quote(staged)}", timeout=120)
    return image_devices(output)


def _detach_image(remote, base: str) -> None:
    try:
        remote.run(f"/usr/sbin/hdik -e {_quote(base)}", timeout=120)
    except RuntimeError as error:
        present = remote.run(
            f"if [ -e {_quote(base)} ]; then echo PRESENT; else echo GONE; fi").strip()
        if present == "GONE":
            print(f"Temporary image {base} is already detached", flush=True)
            return
        raise error


def _ensure_bootstrap_directories(remote, mount: str) -> dict:
    changed = []
    for relative, uid, gid, mode in BOOTSTRAP_DIRECTORIES:
        target = f"{mount}/{relative}"
        parent = target.rsplit("/", 1)[0]
        name = target.rsplit("/", 1)[1]
        current = mount
        for part in relative.split("/"):
            current += "/" + part
            if remote.run(f"[ -L {_quote(current)} ] && echo LINK || echo CLEAR").strip() != "CLEAR":
                raise ValueError(f"XR6-Data bootstrap path is a symlink: {current}")
        existed = remote.run(f"[ -d {_quote(target)} ] && echo PRESENT || echo ABSENT").strip()
        if existed not in ("PRESENT", "ABSENT"):
            raise ValueError(f"Cannot inspect XR6-Data bootstrap directory: {relative}")
        remote.run(f"/bin/mkdir -p {_quote(target)}")
        remote.run(f"[ -d {_quote(target)} ] && [ ! -L {_quote(target)} ]")
        if existed == "ABSENT":
            changed.append(relative)
        spec = (". type=dir\n"
                f"  {name} type=dir uid={uid} gid={gid} mode={mode}\n"
                "..\n").encode()
        check = f'/usr/sbin/mtree -e -p {_quote(parent)} || [ "$?" -eq 2 ]'
        if remote.run(check, spec).strip():
            remote.run(f"/usr/sbin/mtree -U -e -p {_quote(parent)} >/dev/null", spec)
            if relative not in changed:
                changed.append(relative)
        if remote.run(check, spec).strip():
            raise ValueError(f"XR6-Data bootstrap directory metadata differs: {relative}")
    return {"directories": [item[0] for item in BOOTSTRAP_DIRECTORIES],
            "changed": changed, "persona_files_generated_on_device": False}


def _upload_overlay(remote, local_dir: Path, mount: str) -> list[dict]:
    local_dir = Path(local_dir).expanduser().resolve()
    if not local_dir.is_dir():
        raise FileNotFoundError(local_dir)
    records = []
    for source in sorted(local_dir.rglob("*")):
        if source.is_dir():
            continue
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"Runtime overlay contains a non-regular file: {source}")
        relative = source.relative_to(local_dir)
        if not relative.parts or relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Invalid runtime overlay path: {relative}")
        arc = relative.as_posix()
        remote_path = f"{mount}/{arc}"
        parent = str(Path(remote_path).parent)
        name = Path(remote_path).name
        data = source.read_bytes()
        expected_sha256 = hashlib.sha256(data).hexdigest()
        remote.run(f"/bin/mkdir -p {_quote(parent)}")
        remote.run(f"/bin/cat > {_quote(remote_path)}", data)
        actual = _remote_hash(remote, remote_path, "sha256")
        if actual != (expected_sha256, len(data)):
            raise ValueError(f"Runtime overlay readback mismatch: {arc}")
        mode = "0755" if source.stat().st_mode & 0o111 else "0644"
        spec = (". type=dir\n"
                f"  {name} type=file uid=0 gid=0 mode={mode}\n"
                "..\n").encode()
        check = f'/usr/sbin/mtree -e -p {_quote(parent)} || [ "$?" -eq 2 ]'
        if remote.run(check, spec).strip():
            remote.run(f"/usr/sbin/mtree -U -e -p {_quote(parent)} >/dev/null", spec)
        if remote.run(check, spec).strip():
            raise ValueError(f"Runtime overlay metadata differs: {arc}")
        records.append({"path": "/" + arc, "bytes": len(data),
                        "sha256": expected_sha256, "mode": mode})
    return records


def _root_image_record(config: dict, root_image: Path) -> dict:
    root_image = Path(root_image).expanduser().resolve(strict=True)
    ipsw = Path(config["phone5"]).resolve(strict=True)
    component, member, digest = image_extract.choose_member(
        ipsw, image_extract.PHONE5_ROOT["components"],
        set(image_extract.PHONE5_ROOT["boards"]))
    algorithm = image_extract.DIGEST_ALGORITHMS.get(len(digest))
    if not algorithm:
        raise ValueError(f"Unsupported BuildManifest digest length {len(digest)} for {member}")
    actual = _digest(root_image, algorithm)
    if actual != digest.hex():
        raise ValueError(f"Root image does not match the {component} digest in the "
                         f"selected iPhone 5 IPSW: {root_image}")
    return {"path": str(root_image), "bytes": root_image.stat().st_size,
            "sha256": _digest(root_image, "sha256"), "sha384": _digest(root_image, "sha384"),
            "manifest_component": component, "manifest_member": member,
            "manifest_algorithm": algorithm, "manifest_digest_verified": True}


def _check_markers(remote, mount: str, marker: str, volume: str,
                   root_sha384: str) -> dict | None:
    value = _read_marker(remote, f"{mount}/{marker}")
    if value is None:
        return None
    if value.get("volume") != volume or value.get("build") != BUILD_VERSION:
        raise ValueError(f"{volume} marker belongs to another volume or build: {value}")
    if value.get("root_image_sha384") != root_sha384:
        raise ValueError(f"{volume} marker belongs to a different root image")
    if value.get("state") not in ("in_progress", "complete"):
        raise ValueError(f"{volume} marker has an invalid state: {value}")
    return value


def _copy_checked(remote, source: str, destination: str, *, timeout: int = 7200) -> str:
    print(f"Syncing {source} -> {destination}; this can take several minutes", flush=True)
    output = remote.run(
        f"/usr/local/bin/xr6_fastcopy --sync-tree {_quote(source)} {_quote(destination)}",
        timeout=timeout)
    if "errors=0" not in output:
        raise ValueError(f"xr6_fastcopy did not report zero errors: {output.strip()[:400]}")
    return output.strip()


def plan(config: dict, root_image: Path) -> dict:
    """Read-only local plan for XR6 volume creation and population."""
    image = _root_image_record(config, root_image)
    return {
        "root_image": image, "planned_volumes": [SYSTEM_VOLUME, DATA_VOLUME],
        "native_volumes_expected": list(volume_check.NATIVE_VOLUMES),
        "dry_run": True, "device_connected": False,
        "device_write_performed": False, "boot_verified": False,
    }


def populate(config: dict, remote, expected_ecid: int, *, root_image: Path,
             execute: bool = False, runtime_dir: Path | None = None,
             force: bool = False) -> dict:
    """Create and populate XR6-System/XR6-Data, resumably, over maintenance SSH."""
    image = _root_image_record(config, root_image)
    volume_check.verify_identity(remote, expected_ecid)
    volumes, layout = _layout(remote)
    if not layout["layout_valid"]:
        raise ValueError("Native volume layout does not match the documented XR baseline: "
                         + "; ".join(layout["issues"]))
    planned = ("XR6-System", "XR6-Data")
    result: dict = {
        "target_ecid": f"{expected_ecid:016X}", "root_image": image,
        "native_volumes_before": layout["native_volumes"],
        "target_volumes_before": layout["target_volumes"],
        "planned_order": list(planned), "created": [], "completed": [],
        "device_write_performed": False, "data_seeded": False,
        "runtime_overlay": [], "reused": False, "boot_verified": False,
        "device_boot_tested": False,
    }
    if not execute:
        result["dry_run"] = True
        return result
    result["dry_run"] = False
    for path in ("/usr/local/bin/xr6_fastcopy", "/usr/local/bin/xr6_tools"):
        exists = remote.run(f"[ -x {_quote(path)} ] && echo YES || echo NO").strip()
        if exists != "YES":
            raise FileNotFoundError(f"Maintenance ramdisk lacks {path}; rebuild it with --tools-dir")
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("An internal APFS volume is already mounted")
    native_before = layout["native_volumes"]
    existed_before = set(volumes)
    created_names: list[str] = []
    for name in planned:
        if name in volumes:
            continue
        remote.run(f"/sbin/newfs_apfs -A -v {name} /dev/disk1", timeout=120)
        created_names.append(name)
        volumes, layout = _layout(remote)
        if layout["native_volumes"] != native_before:
            raise ValueError(f"Native volume layout changed after creating {name}")
        if volumes.get(name) is None:
            raise ValueError(f"Created volume is missing from APFS discovery: {name}")
    result["created"] = created_names
    if volumes.get(SYSTEM_VOLUME) == volumes.get(DATA_VOLUME):
        raise ValueError("XR6-System and XR6-Data resolved to the same device")
    mounted: list[str] = []
    source_mounted = False
    source_base: str | None = None
    cleanup_errors: list[str] = []
    try:
        _ensure_mounted(remote, volumes[SYSTEM_VOLUME], SYSTEM_MOUNT)
        mounted.append(SYSTEM_MOUNT)
        _ensure_mounted(remote, volumes[DATA_VOLUME], DATA_MOUNT)
        mounted.append(DATA_MOUNT)
        system_marker = _check_markers(remote, SYSTEM_MOUNT, SYSTEM_MARKER,
                                       SYSTEM_VOLUME, image["sha384"])
        data_marker = _check_markers(remote, DATA_MOUNT, DATA_MARKER,
                                     DATA_VOLUME, image["sha384"])
        system_done = system_marker is not None and system_marker.get("state") == "complete"
        data_done = data_marker is not None and data_marker.get("state") == "complete"
        if SYSTEM_VOLUME in existed_before and system_marker is None:
            raise ValueError("Existing XR6-System has no install marker; refusing to overwrite")
        if DATA_VOLUME in existed_before and data_marker is None:
            raise ValueError("Existing XR6-Data has no install marker; refusing to overwrite")
        need_source = not (system_done and data_done and runtime_dir is None)
        if need_source:
            staged = f"{DATA_MOUNT}/{STAGE_DIR}/iPhone5-6.1.3-OS.dmg"
            remote.run(f"/bin/mkdir -p {_quote(f'{DATA_MOUNT}/{STAGE_DIR}')}")
            upload = _upload(remote, Path(image["path"]), staged, algorithm="sha384")
            result["upload"] = upload
            if not upload["reused"]:
                result["device_write_performed"] = True
            source_dev, source_base = _attach_image(remote, staged)
            _ensure_mounted(
                remote, source_dev, SOURCE_MOUNT, readonly=True,
                command=(f"/sbin/mount_apfs -o ro {_quote(source_dev)} {_quote(SOURCE_MOUNT)} || "
                         f"/sbin/mount_hfs -o ro {_quote(source_dev)} {_quote(SOURCE_MOUNT)}"))
            source_mounted = True
            present = remote.run(
                f"if [ -f {_quote(SOURCE_MOUNT + '/System/Library/CoreServices/SystemVersion.plist')} ] "
                "&& [ -d " + _quote(SOURCE_MOUNT + "/private/var") +
                " ]; then echo YES; else echo NO; fi").strip()
            if present != "YES":
                raise ValueError("Mounted root image is missing SystemVersion.plist or private/var")
            if not system_done:
                _write_file(remote, f"{SYSTEM_MOUNT}/{SYSTEM_MARKER}",
                            marker_bytes(SYSTEM_VOLUME, "in_progress", image["sha384"]))
                _copy_checked(remote, SOURCE_MOUNT, SYSTEM_MOUNT)
                result["device_write_performed"] = True
            if not data_done:
                _write_file(remote, f"{DATA_MOUNT}/{DATA_MARKER}",
                            marker_bytes(DATA_VOLUME, "in_progress", image["sha384"]))
                _copy_checked(remote, f"{SOURCE_MOUNT}/private/var", DATA_MOUNT)
                result["device_write_performed"] = True
                result["data_seeded"] = True
                layout_data = _ensure_bootstrap_directories(remote, DATA_MOUNT)
                result["data_bootstrap_layout"] = layout_data
                remote.run(f"/bin/rm -rf {_quote(f'{DATA_MOUNT}/{STAGE_DIR}')}")
                _write_file(remote, f"{DATA_MOUNT}/{DATA_MARKER}",
                            marker_bytes(DATA_VOLUME, "complete", image["sha384"]))
            remote.run(f"/bin/rm -rf {_quote(f'{DATA_MOUNT}/{STAGE_DIR}')}")
            if runtime_dir is not None:
                overlay = _upload_overlay(remote, Path(runtime_dir), SYSTEM_MOUNT)
                result["runtime_overlay"] = overlay
                if overlay:
                    result["device_write_performed"] = True
            if not system_done:
                _write_file(remote, f"{SYSTEM_MOUNT}/{SYSTEM_MARKER}",
                            marker_bytes(SYSTEM_VOLUME, "complete", image["sha384"]))
            if not data_done:
                _write_file(remote, f"{DATA_MOUNT}/{DATA_MARKER}",
                            marker_bytes(DATA_VOLUME, "complete", image["sha384"]))
        else:
            result["reused"] = True
    finally:
        if source_mounted:
            try:
                _unmount(remote, SOURCE_MOUNT)
            except Exception as error:
                cleanup_errors.append(f"source: {error}")
        if source_base is not None:
            try:
                _detach_image(remote, source_base)
            except Exception as error:
                cleanup_errors.append(f"hdik: {error}")
        for mount in reversed(mounted):
            try:
                _unmount(remote, mount)
            except Exception as error:
                cleanup_errors.append(f"{mount}: {error}")
    if cleanup_errors:
        raise RuntimeError("Volume cleanup failed: " + "; ".join(cleanup_errors))
    volumes_after, layout_after = _layout(remote)
    if layout_after["native_volumes"] != native_before:
        raise ValueError("Native volume layout changed after installation")
    for name in (SYSTEM_VOLUME, DATA_VOLUME):
        if name not in volumes_after:
            raise ValueError(f"Target volume disappeared after unmount: {name}")
    remote.run(f"/sbin/fsck_apfs -q -y {_quote(volumes_after[SYSTEM_VOLUME])}", timeout=1200)
    remote.run(f"/sbin/fsck_apfs -q -y {_quote(volumes_after[DATA_VOLUME])}", timeout=1200)
    result.update(completed=list(planned), native_volumes_preserved=True,
                  native_data_role_modified=False, preboot_modified=False,
                  boot_package_installed=False, device_tested=False,
                  device_write_performed=bool(result["device_write_performed"]))
    return result
