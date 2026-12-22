#!/usr/bin/env python3
"""Build the iOS 6.1.3 guest payload: Cydia, Cydia Substrate and a demo tweak.

The payload is a tar archive laid over the unpacked iPhone5,2 6.1.3 firmware.
It is bundled into the PortQuarry host IPA by the XR-iOS6 patch, so Cydia is
available in the emulated iOS 6 without downloading anything at first launch.
"""
from __future__ import annotations

import argparse
import bz2
import gzip
import hashlib
import io
import lzma
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

REPOSITORIES = [
    ("saurik", "https://apt.saurik.com/",
     "https://apt.saurik.com/dists/ios/main/binary-iphoneos-arm/Packages"),
]
VIRTUAL = {"firmware", "org.thebigboss.repo.icons",
           "cy+os.ios", "cy+cpu.arm", "cy+kernel.darwin", "cy+lib.corefoundation"}
ROOTS = ("cydia", "mobilesubstrate", "preferenceloader")
APT_LISTS_NAME = "apt.saurik.com_ios_main_binary-iphoneos-arm_Packages"
SOURCES_LINE = "deb http://apt.saurik.com/ ios/ main\n"
DATA_DIRECTORIES = (
    "private/var/lib/dpkg",
    "private/var/lib/dpkg/info",
    "private/var/lib/dpkg/updates",
    "private/var/lib/apt/lists/partial",
    "private/var/cache/apt/archives/partial",
    "private/var/lib/cydia",
    "private/var/log/apt",
    "private/var/mobile/Library/Caches/com.saurik.Cydia",
    "etc/apt/sources.list.d",
    "etc/apt/trusted.gpg.d",
    "Library/MobileSubstrate/DynamicLibraries",
)


def fetch(url: str) -> bytes:
    last: Exception | None = None
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "XR-iOS6/1.0"})
            with urllib.request.urlopen(request, timeout=90) as response:
                return response.read()
        except Exception as error:  # Retry transient network failures.
            last = error
            time.sleep(1 + attempt * 2)
    raise RuntimeError(f"could not download {url}: {last}")


def fields_of(stanza: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = None
    for line in stanza.replace("\r\n", "\n").split("\n"):
        if not line:
            continue
        if line[0] in " \t" and key is not None:
            fields[key] += "\n" + line
        elif ":" in line:
            key, value = line.split(":", 1)
            key = key.strip()
            fields[key] = value.strip()
    return fields


def parse_packages(text: str) -> dict[str, list[dict[str, str]]]:
    packages: dict[str, list[dict[str, str]]] = {}
    for stanza in text.replace("\r\n", "\n").split("\n\n"):
        fields = fields_of(stanza)
        if "Package" in fields and "Version" in fields:
            packages.setdefault(fields["Package"], []).append(fields)
    return packages


def version_key(version: str):
    key = []
    for piece in version.replace("~", ".").replace("-", ".").replace(":", ".").split("."):
        if piece.isdigit():
            key.append((0, int(piece)))
        elif piece:
            key.append((1, piece))
    return key


def relations(stanza: dict[str, str]):
    for field in ("Pre-Depends", "Depends"):
        for clause in stanza.get(field, "").split(","):
            clause = clause.strip()
            if not clause:
                continue
            alternatives = []
            for alternative in clause.split("|"):
                name = alternative.split("(", 1)[0].split("[", 1)[0].strip()
                if name:
                    alternatives.append(name)
            if alternatives:
                yield alternatives


def resolve(packages: dict[str, list[dict[str, str]]], roots) -> dict[str, dict[str, str]]:
    chosen: dict[str, dict[str, str]] = {}
    pending = list(roots)
    while pending:
        name = pending.pop(0)
        if name in chosen:
            continue
        if name in VIRTUAL or name.startswith(("cy+", "gsc.")):
            chosen[name] = {}
            continue
        candidates = packages.get(name)
        if not candidates:
            print(f"jailbreak payload: package {name} is not available; skipping")
            chosen[name] = {}
            continue
        stanza = max(candidates, key=lambda item: version_key(item["Version"]))
        chosen[name] = stanza
        for alternatives in relations(stanza):
            available = next(
                (name for name in alternatives
                 if name in packages or name in VIRTUAL
                 or name.startswith(("cy+", "gsc."))),
                None,
            )
            if available is None:
                print(f"jailbreak payload: no candidate for {alternatives} "
                      f"(needed by {name})")
                continue
            pending.append(available)
    return chosen


def ar_members(data: bytes):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive (not a .deb)")
    position = 8
    while position + 60 <= len(data):
        header = data[position:position + 60]
        if header[58:60] != b"`\n":
            raise ValueError("invalid ar member header")
        name = header[:16].decode("utf-8", "replace").strip()
        size = int(header[48:58].strip() or b"0")
        position += 60
        payload = data[position:position + size]
        position += size + (size & 1)
        if name.startswith("#1/"):
            length = int(name[3:])
            name = payload[:length].decode("utf-8", "replace").rstrip("\0")
            payload = payload[length:]
        yield name.rstrip("/"), payload


def decompress_tar(name: str, payload: bytes) -> bytes:
    if name.endswith(".gz"):
        return gzip.decompress(payload)
    if name.endswith((".xz", ".lzma")):
        return lzma.decompress(payload)
    if name.endswith(".bz2"):
        return bz2.decompress(payload)
    return payload


def safe_relative(name: str) -> Path:
    parts = []
    for part in Path(name).parts:
        if part in ("", ".", "/"):
            continue
        if part == "..":
            raise ValueError(f"path escapes the payload: {name}")
        parts.append(part)
    return Path(*parts)


def add_tar(payload: bytes, root: Path, installed: list[str]) -> None:
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            relative = safe_relative(member.name)
            if not relative.parts:
                continue
            destination = root / relative
            if member.isdir():
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.is_symlink() and destination.is_dir():
                    continue
                destination.mkdir(exist_ok=True)
                try:
                    os.chmod(destination, member.mode & 0o7777)
                except OSError:
                    pass
            elif member.issym():
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.is_dir() and not destination.is_symlink():
                    shutil.rmtree(destination)
                elif destination.exists() or destination.is_symlink():
                    destination.unlink()
                os.symlink(member.linkname, destination)
            elif member.islnk():
                target = root / safe_relative(member.linkname)
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists() or destination.is_symlink():
                    destination.unlink()
                try:
                    os.link(target, destination)
                except OSError:
                    shutil.copy2(target, destination)
            elif member.isfile():
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.is_symlink() or destination.is_file():
                    destination.unlink()
                elif destination.is_dir():
                    shutil.rmtree(destination)
                source = archive.extractfile(member)
                if source is None:
                    continue
                destination.write_bytes(source.read())
                os.chmod(destination, member.mode & 0o7777)
            if not member.isdir():
                installed.append("/" + relative.as_posix())


def extract_deb(deb: Path, root: Path, installed: list[str]) -> str:
    data = deb.read_bytes()
    data_tar = None
    control_tar = None
    for name, payload in ar_members(data):
        if name.startswith("data.tar"):
            data_tar = (name, payload)
        elif name.startswith("control.tar"):
            control_tar = (name, payload)
    if data_tar is None:
        raise ValueError(f"{deb.name} has no data.tar")
    add_tar(decompress_tar(*data_tar), root, installed)
    control = ""
    if control_tar is not None:
        with tarfile.open(fileobj=io.BytesIO(decompress_tar(*control_tar)), mode="r:") as archive:
            for member in archive.getmembers():
                if safe_relative(member.name).as_posix() == "control":
                    stream = archive.extractfile(member)
                    if stream is not None:
                        control = stream.read().decode("utf-8", "replace")
    return control


def status_stanza(control: str, package: str, fallback_version: str) -> str:
    lines = [line for line in control.replace("\r\n", "\n").split("\n")
             if not line.startswith("Status:")]
    text = "\n".join(lines).strip()
    if "Package:" not in text:
        text = f"Package: {package}\nVersion: {fallback_version}\n" + text
    if "Architecture:" not in text:
        text += "\nArchitecture: iphoneos-arm"
    return text + "\nStatus: install ok installed\n\n"


def pseudo_status(package: str, version: str, description: str) -> str:
    return (f"Package: {package}\nEssential: yes\nStatus: install ok installed\n"
            f"Priority: required\nSection: System\nInstalled-Size: 0\n"
            f"Architecture: iphoneos-arm\nVersion: {version}\n"
            f"Description: {description}\n"
            f"Maintainer: Jay Freeman (saurik) <saurik@saurik.com>\n"
            f"Tag: role::cydia\n\n")


def compile_demo_tweak(source: Path, destination: Path) -> None:
    xcrun = shutil.which("xcrun")
    if xcrun is None or not source.is_file():
        print("jailbreak payload: demo tweak was not compiled")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    stub = Path(tempfile.gettempdir()) / "xr6-libSystem.tbd"
    stub.write_text("""--- !tapi-tbd
tbd-version: 4
targets: [ armv7-ios ]
install-name: '/usr/lib/libSystem.B.dylib'
exports:
  - targets: [ armv7-ios ]
    symbols: [ _open, _write, _close, dyld_stub_binder, _dyld_stub_binder ]
...
""", encoding="utf8")
    command = [
        xcrun, "clang", "-target", "armv7-apple-ios6.0", "-marm", "-Os",
        "-dynamiclib", "-fno-stack-protector", "-nostdlib", "-isysroot", "/var/empty",
        str(source), str(stub), "-o", str(destination),
    ]
    subprocess.run(command, check=True)


def build_payload(output: Path, work: Path, demo_source: Path | None) -> None:
    indexes = {}
    for name, base, packages_url in REPOSITORIES:
        text = fetch(packages_url).decode("utf-8", "replace")
        indexes[name] = (base, text, parse_packages(text))
        print(f"jailbreak payload: {name}: {len(indexes[name][2])} packages")
    packages: dict[str, list[dict[str, str]]] = {}
    for _name, _base, index in indexes.values():
        for package, stanzas in index.items():
            packages.setdefault(package, []).extend(stanzas)
    chosen = resolve(packages, ROOTS)
    root = work / "root"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    for directory in DATA_DIRECTORIES:
        (root / directory).mkdir(parents=True, exist_ok=True)
    status: list[str] = []
    installed_packages = []
    for package, stanza in sorted(chosen.items()):
        if not stanza:
            continue
        base = next(base for base, _text, index in indexes.values()
                    if package in index)
        filename = stanza.get("Filename", "")
        url = urllib.parse.urljoin(base, filename)
        deb_path = work / "debs" / f"{package}.deb"
        deb_path.parent.mkdir(parents=True, exist_ok=True)
        print(f"jailbreak payload: downloading {package} {stanza.get('Version')}")
        deb_path.write_bytes(fetch(url))
        installed: list[str] = []
        control = extract_deb(deb_path, root, installed)
        status.append(status_stanza(control, package, stanza["Version"]))
        if installed:
            info = root / "private/var/lib/dpkg/info" / f"{package}.list"
            info.write_text("\n".join(installed) + "\n", encoding="utf8")
        installed_packages.append(package)
    status.extend([
        pseudo_status("firmware", "6.1.3", "almost impressive Apple frameworks"),
        pseudo_status("org.thebigboss.repo.icons", "1.0", "BigBoss repo icons"),
        pseudo_status("cy+os.ios", "6.1.3", "virtual operating system dependency"),
        pseudo_status("cy+cpu.arm", "0", "virtual CPU dependency"),
        pseudo_status("cy+model.iphone", "5.2", "virtual model dependency"),
        pseudo_status("cy+kernel.darwin", "13.0.0", "virtual kernel dependency"),
        pseudo_status("cy+lib.corefoundation", "0", "virtual CoreFoundation dependency"),
    ])
    (root / "private/var/lib/dpkg/status").write_text("".join(status), encoding="utf8")
    (root / "private/var/lib/cydia/firmware.ver").write_text("6\n", encoding="utf8")
    for relative in ("etc/apt/sources.list.d/saurik.list",
                     "etc/apt/sources.list.d/cydia.list",
                     "private/var/mobile/Library/Caches/com.saurik.Cydia/sources.list"):
        (root / relative).write_text(SOURCES_LINE, encoding="utf8")
    apt_index = None
    for base, text, _index in indexes.values():
        if base == "https://apt.saurik.com/":
            apt_index = text
            break
    if apt_index is not None:
        lists = root / "private/var/lib/apt/lists"
        (lists / APT_LISTS_NAME).write_text(apt_index, encoding="utf8")
    if demo_source is not None and demo_source.is_file():
        library = root / "Library/MobileSubstrate/DynamicLibraries"
        compile_demo_tweak(demo_source, library / "XR6Demo.dylib")
        plist = plistlib.dumps({"Filter": {}})
        (library / "XR6Demo.plist").write_bytes(plist)
    output.parent.mkdir(parents=True, exist_ok=True)
    entries = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        entries.append((path, relative))
    with tarfile.open(output, "w", format=tarfile.GNU_FORMAT) as archive:
        for path, relative in entries:
            info = archive.gettarinfo(str(path), arcname=relative.as_posix())
            if info.isdir():
                archive.addfile(info)
            elif info.issym():
                archive.addfile(info)
            elif path.is_file():
                with path.open("rb") as stream:
                    archive.addfile(info, stream)
    size = output.stat().st_size
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"jailbreak payload: {len(installed_packages)} packages, "
          f"{len(entries)} entries, {size} bytes, sha256 {digest}")
    print("jailbreak payload: packages: " + " ".join(installed_packages))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--demo-source", type=Path)
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    work = args.work or Path(tempfile.mkdtemp(prefix="xr6-payload-"))
    work.mkdir(parents=True, exist_ok=True)
    build_payload(args.output, work, args.demo_source)
    return 0


if __name__ == "__main__":
    sys.exit(main())
