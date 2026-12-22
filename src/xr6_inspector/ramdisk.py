"""Repack the stock XR 18.7.12 RestoreRamDisk with a minimal SSH maintenance environment."""
from __future__ import annotations

import hashlib
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import trustcache, trustcache_v1
from .config import load, save

SSH_ENTRIES = (
    "bin/sh",
    "usr/local/bin/dropbear",
    "usr/local/bin/dropbearkey",
    "private/etc/dropbear/dropbear_rsa_host_key",
)
TRUST_BINARIES = ("usr/local/bin/dropbear", "usr/local/bin/dropbearkey", "bin/sh")
REPORT_NAME = "ramdisk-build.json"


def _digest(path: Path, algorithm: str = "sha256") -> str:
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            result.update(chunk)
    return result.hexdigest()


def _mount(image: Path, *, readonly: bool = False, owners_on: bool | None = None):
    owners = readonly if owners_on is None else owners_on
    command = ["hdiutil", "attach", "-nobrowse", "-owners", "on" if owners else "off", "-plist"]
    if readonly:
        command.append("-readonly")
    attached = plistlib.loads(subprocess.check_output([*command, str(image)]))
    entities = attached.get("system-entities", [])
    mounted = [row for row in entities if row.get("mount-point")]
    if len(mounted) != 1:
        raise ValueError("Maintenance ramdisk mount point or device node is not unique")
    mount_point = Path(mounted[0]["mount-point"])
    mounted_dev = mounted[0].get("dev-entry")
    if not mounted_dev:
        raise ValueError("Maintenance ramdisk has no mount device node")
    parent = re.sub(r"s\d+$", "", mounted_dev)
    if not re.fullmatch(r"/dev/disk\d+", parent):
        raise ValueError("Maintenance ramdisk device node format is invalid")
    return parent, mount_point


def _copy_tar_member(archive: tarfile.TarFile, name: str, mount: Path) -> dict:
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise ValueError(f"SSH payload is missing {name}") from exc
    if not member.isfile() or member.issym() or member.islnk():
        raise ValueError(f"SSH payload entry is not a regular file: {name}")
    output = mount / name
    output.parent.mkdir(parents=True, exist_ok=True)
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"SSH payload entry cannot be read: {name}")
    with stream, output.open("wb") as destination:
        shutil.copyfileobj(stream, destination, length=1024 * 1024)
    output.chmod(0o600 if name.endswith("host_key") else 0o755)
    return {"path": "/" + name, "bytes": output.stat().st_size,
            "sha256": _digest(output), "mode": oct(output.stat().st_mode & 0o777)}


def _launchd_job() -> bytes:
    job = {
        "Label": "local.xr6.maintenance",
        "ProgramArguments": [
            "/usr/local/bin/dropbear", "-F", "-E", "-p", "22",
            "-P", "/private/var/run/dropbear.pid",
            "-r", "/private/etc/dropbear/dropbear_rsa_host_key",
        ],
        "RunAtLoad": True,
        "KeepAlive": True,
        "UserName": "root",
        "StandardOutPath": "/dev/console",
        "StandardErrorPath": "/dev/console",
    }
    return plistlib.dumps(job, fmt=plistlib.FMT_XML, sort_keys=True)


def _valid_public_key(raw: bytes) -> bytes:
    key = raw.strip()
    if not key or b"\n" in key or b"\r" in key:
        raise ValueError("Maintenance authorization requires a single-line SSH public key")
    if not key.startswith((b"ssh-rsa ", b"ssh-ed25519 ", b"ecdsa-sha2-",
                           b"sk-ssh-ed25519@", b"sk-ecdsa-sha2-")):
        raise ValueError("Unsupported SSH public key type")
    if len(key.split()) < 2:
        raise ValueError("Malformed SSH public key")
    return key + b"\n"


def build(ramdisk_raw: Path, ssh_payload: Path, authorized_key: Path, output: Path,
          ipsw_tool: Path, img4_tool: Path, *, stock_trustcache: Path | None = None,
          trustcache_version: int = 2, codesign_tool: Path | None = None,
          tools_dir: Path | None = None, force: bool = False) -> dict:
    """Copy the stock RestoreRamDisk, inject SSH maintenance files, and repack it."""
    ramdisk_raw = Path(ramdisk_raw).expanduser().resolve()
    ssh_payload = Path(ssh_payload).expanduser().resolve()
    authorized_key = Path(authorized_key).expanduser().resolve()
    output = Path(output).expanduser().resolve()
    ipsw_tool = Path(ipsw_tool).expanduser().resolve()
    img4_tool = Path(img4_tool).expanduser().resolve()
    for path in (ramdisk_raw, ssh_payload, authorized_key, ipsw_tool, img4_tool):
        if not path.is_file():
            raise FileNotFoundError(path)
    if stock_trustcache is not None:
        stock_trustcache = Path(stock_trustcache).expanduser().resolve()
        if not stock_trustcache.is_file():
            raise FileNotFoundError(stock_trustcache)
    if trustcache_version not in (1, 2):
        raise ValueError("--trustcache-version must be 1 or 2")
    codesign = Path(codesign_tool).expanduser().resolve() if codesign_tool else Path("codesign")
    if stock_trustcache is not None and codesign_tool is not None and not codesign.is_file():
        raise FileNotFoundError(codesign)
    tools: dict[str, Path] = {}
    if tools_dir is not None:
        tools_dir = Path(tools_dir).expanduser().resolve()
        if not tools_dir.is_dir():
            raise FileNotFoundError(tools_dir)
        for name in ("xr6_fastcopy", "xr6_tools"):
            path = tools_dir / name
            if not path.is_file():
                raise FileNotFoundError(path)
            tools[name] = path
    key = _valid_public_key(authorized_key.read_bytes())
    with tarfile.open(ssh_payload, "r:gz") as archive:
        names = set(archive.getnames())
        missing = [name for name in SSH_ENTRIES if name not in names]
        if missing:
            raise ValueError(f"SSH payload is missing files: {missing}")
        for name in SSH_ENTRIES:
            member = archive.getmember(name)
            if not member.isfile() or member.issym() or member.islnk():
                raise ValueError(f"SSH payload entry is not a regular file: {name}")
    inputs = {str(path): _digest(path) for path in
              (ramdisk_raw, ssh_payload, authorized_key, ipsw_tool, img4_tool)}
    for name, path in tools.items():
        inputs[f"tool:{name}"] = _digest(path)
    if stock_trustcache is not None:
        inputs[str(stock_trustcache)] = _digest(stock_trustcache)
        if codesign_tool is not None:
            inputs[str(codesign)] = _digest(codesign)
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / REPORT_NAME
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and old.get("offline_verified") is True
            and old.get("trustcache_updated") == (stock_trustcache is not None)
            and all((output / name).is_file() and _digest(output / name) == record.get("sha256")
                    for name, record in (old.get("files") or {}).items())
            and bool(old.get("files"))):
        return {**old, "reused": True}
    for stale in ("RestoreRamDisk.dmg", "RestoreRamDisk.im4p",
                  "RestoreTrustCache.bin", "RestoreTrustCache.im4p"):
        (output / stale).unlink(missing_ok=True)
    image = output / "RestoreRamDisk.dmg"
    shutil.copyfile(ramdisk_raw, image)
    im4p = output / "RestoreRamDisk.im4p"
    files = {"RestoreRamDisk.dmg": {"bytes": image.stat().st_size, "sha256": _digest(image)}}
    injected: list[dict] = []
    removed_jobs: list[dict] = []
    tc_report: dict = {"updated": False}
    binary_sources: dict[str, Path] = {}
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        temp_root = Path(temporary)
        with tarfile.open(ssh_payload, "r:gz") as archive:
            for name in TRUST_BINARIES:
                destination = temp_root / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                member = archive.getmember(name)
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError(f"SSH payload entry cannot be read: {name}")
                with stream, destination.open("wb") as handle:
                    shutil.copyfileobj(stream, handle, length=1024 * 1024)
                binary_sources[name] = destination
        device, mount = _mount(image)
        try:
            jobs = mount / "System/Library/LaunchDaemons"
            if not jobs.is_dir():
                raise FileNotFoundError(f"Stock ramdisk lacks LaunchDaemons: {jobs}")
            for job in sorted(jobs.glob("*.plist")):
                removed_jobs.append({"path": "/" + str(job.relative_to(mount)),
                                      "sha256": _digest(job)})
                job.unlink()
            with tarfile.open(ssh_payload, "r:gz") as archive:
                for name in SSH_ENTRIES:
                    injected.append(_copy_tar_member(archive, name, mount))
            for name, source in tools.items():
                destination = mount / "usr/local/bin" / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
                destination.chmod(0o755)
                injected.append({"path": f"/usr/local/bin/{name}",
                                 "bytes": destination.stat().st_size,
                                 "sha256": _digest(destination), "mode": "0o755"})
            for user in ("root", "mobile"):
                home = mount / "private/var" / user
                ssh_dir = home / ".ssh"
                ssh_dir.mkdir(parents=True, exist_ok=True)
                if user == "root":
                    home.chmod(0o755)
                ssh_dir.chmod(0o700)
                authorized = ssh_dir / "authorized_keys"
                authorized.write_bytes(key)
                authorized.chmod(0o600)
                injected.append({"path": f"/private/var/{user}/.ssh/authorized_keys",
                                 "bytes": authorized.stat().st_size,
                                 "sha256": _digest(authorized), "mode": "0o600"})
            launchd = jobs / "local.xr6.maintenance.plist"
            launchd.write_bytes(_launchd_job())
            launchd.chmod(0o644)
            injected.append({"path": "/System/Library/LaunchDaemons/local.xr6.maintenance.plist",
                             "bytes": launchd.stat().st_size,
                             "sha256": _digest(launchd), "mode": "0o644"})
            for item in injected:
                if item["path"].endswith("local.xr6.maintenance.plist"):
                    continue
                path = mount / item["path"].lstrip("/")
                if not path.is_file() or _digest(path) != item["sha256"]:
                    raise ValueError(f"Ramdisk injection readback mismatch: {item['path']}")
        finally:
            subprocess.run(["hdiutil", "detach", device], check=True, stdout=subprocess.DEVNULL)
        if stock_trustcache is not None:
            tc_bin = output / "RestoreTrustCache.bin"
            tc_im4p = output / "RestoreTrustCache.im4p"
            binaries = {name: binary_sources[name] for name in TRUST_BINARIES}
            binaries.update(tools)
            if trustcache_version == 2:
                merged = trustcache.merge_trustcache(stock_trustcache, tc_bin, binaries,
                                                     codesign_tool=codesign)
            else:
                merged = trustcache_v1.update_v1(stock_trustcache, tc_bin, binaries,
                                                 codesign_tool=codesign)
            trustcache.pack_im4p(tc_bin, tc_im4p, str(trustcache_version),
                                 ipsw_tool, img4_tool)
            files["RestoreTrustCache.bin"] = {"bytes": tc_bin.stat().st_size,
                                              "sha256": _digest(tc_bin)}
            files["RestoreTrustCache.im4p"] = {"bytes": tc_im4p.stat().st_size,
                                               "sha256": _digest(tc_im4p)}
            tc_report = {"updated": True, "version": trustcache_version,
                         "entries": merged["entries"], "added": merged["added"],
                         "bin_sha256": merged["sha256"]}
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(image),
                    "--type", "rdsk", "--version", "1", "--compress", "none",
                    "--output", str(im4p), "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        readback = Path(temporary) / "RestoreRamDisk.dmg"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(readback)],
                       check=True, stdout=subprocess.DEVNULL)
        if _digest(readback) != _digest(image):
            raise ValueError("RestoreRamDisk IM4P readback mismatch")
    files["RestoreRamDisk.im4p"] = {"bytes": im4p.stat().st_size, "sha256": _digest(im4p)}
    result = {
        "inputs": inputs, "injected": injected, "removed_autostart_jobs": removed_jobs,
        "trustcache": tc_report, "trustcache_updated": stock_trustcache is not None,
        "tools_injected": sorted(tools), "files": files,
        "ssh_payload_sha256": _digest(ssh_payload),
        "offline_verified": True, "device_tested": False, "reused": False,
    }
    save(report_path, result)
    return result
