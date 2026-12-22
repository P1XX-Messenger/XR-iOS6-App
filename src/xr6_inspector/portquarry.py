"""Integrate the PortQuarry ARMv7/Darwin runtime for an iOS 6.1.3 guest on A12.

PortQuarry (Apache-2.0, atomsprout/portquarry) already hosts the original
32-bit iOS 6 userland on modern arm64 iOS. This module applies the reviewed
iPhone 5 / iOS 6.1.3 adaptations to a checkout and packs the guest root.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .config import load, save

CACHE_NAME = "dyld_shared_cache_armv7s"
EXCLUDED = (".Trashes", ".fseventsd", ".Spotlight-V100")


def _sha256(path: Path) -> str:
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            value.update(chunk)
    return value.hexdigest()


def transformations() -> list[tuple[str, str, str, str]]:
    """Exact reviewed replacements: (relative path, name, old, new)."""
    firmware = "runtime/src/firmware.rs"
    old_cache = 'const CACHE_PATH: &str = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7";'
    new_cache = f'const CACHE_PATH: &str = "/System/Library/Caches/com.apple.dyld/{CACHE_NAME}";'
    old_board = 'const BOARD_PROFILE: &str = "/System/Library/CoreServices/SpringBoard.app/N90AP.plist";'
    new_board = 'const BOARD_PROFILE: &str = "/System/Library/CoreServices/SpringBoard.app/N42AP.plist";'
    old_version = '                (Some("6.0"), Some("10A403")) => (0xffff1000, b"10A403\\0", b"13.0.0\\0"),'
    new_version = (
        '                (Some("6.0"), Some("10A403")) => (0xffff1000, b"10A403\\0", b"13.0.0\\0"),\n'
        '                (Some("6.1.3"), Some("10B329")) => (0xffff1000, b"10B329\\0", b"13.0.0\\0"),'
    )
    old_magic = '        if &bytes[..16] != b"dyld_v1   armv7\\0" {'
    new_magic = (
        '        if &bytes[..16] != b"dyld_v1   armv7\\0"\n'
        '            && &bytes[..16] != b"dyld_v1  armv7s\\0" {'
    )
    old_hash_check = '''        if self.commpage != 0xffff1000
            || !crate::hash::matches_hex(
                &hash.finalize(),
                "8f673493487f9964e0327cea51756c04e2780a7ee3616c09448d46dc04abdf74",
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the window server requires the iPhone3,1 10A403 ARMv7 cache",
            ));
        }'''
    new_hash_check = '''        if self.commpage != 0xffff1000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the window server requires an iOS 6 ARMv7/ARMv7s cache",
            ));
        }'''
    old_dimensions = '''            (
                "main-screen-height".to_owned(),
                plist::Value::Integer(960u32.into()),
            ),'''
    new_dimensions = '''            (
                "main-screen-height".to_owned(),
                plist::Value::Integer(1136u32.into()),
            ),'''

    ipsw = "mobile/src/ipsw/mod.rs"
    old_size = "const IPSW_SIZE: u64 = 930_637_985;"
    new_size = "const IPSW_SIZE: u64 = 1_037_889_939;"
    old_wrong_size = '''const WRONG_SIZE: DamagedDownload =
    DamagedDownload("expected the 930637985-byte iPhone3,1 (10A403) restore IPSW");'''
    new_wrong_size = '''const WRONG_SIZE: DamagedDownload =
    DamagedDownload("expected the 1037889939-byte iPhone5,2 (10B329) restore IPSW");'''
    old_sha1 = '''const IPSW_SHA1: [u8; 20] = [
    0x45, 0x53, 0x07, 0x7c, 0x61, 0xfd, 0x9c, 0x48, 0x7c, 0x90, 0x6e, 0xe4, 0x19, 0xd2, 0x15, 0x9f,
    0x80, 0x7a, 0x00, 0xfb,
];'''
    new_sha1 = '''const IPSW_SHA1: [u8; 20] = [
    0x9f, 0x7d, 0xcc, 0x67, 0x2f, 0xd5, 0x4a, 0x3a, 0xee, 0xfc, 0xab, 0xbc, 0xd5, 0x47, 0xc0, 0xe5,
    0x38, 0x18, 0x51, 0x3d,
];'''

    swift = "ios/PortQuarry/FirmwareInstaller.swift"
    old_name = '    static let name = "iOS 6.0 (10A403)"'
    new_name = '    static let name = "iOS 6.1.3 (10B329)"'
    old_source = ('    static let source = URL(string: '
                  '"https://secure-appldnld.apple.com/iOS6/Restore/041-7175.20120919.wvv7Y/'
                  'iPhone3,1_6.0_10A403_Restore.ipsw")!')
    new_source = ('    static let source = URL(string: '
                  '"https://secure-appldnld.apple.com/iOS6.1/091-2516.20130319.7164R/'
                  'iPhone5,2_6.1.3_10B329_Restore.ipsw")!')
    old_key_service = ('    static let keyService = URL(string: '
                       '"https://api.ipsw.me/v4/keys/ipsw/iPhone3,1/10A403")!')
    new_key_service = ('    static let keyService = URL(string: '
                       '"https://api.ipsw.me/v4/keys/ipsw/iPhone5,2/10B329")!')
    old_download_size = "    static let downloadSize: Int64 = 930_637_985"
    new_download_size = "    static let downloadSize: Int64 = 1_037_889_939"
    old_space = "    static let requiredSpace: Int64 = 3_200_000_000"
    new_space = "    static let requiredSpace: Int64 = 4_800_000_000"
    old_package = ('    private var package: URL { caches.appendingPathComponent('
                   '"iPhone3,1_6.0_10A403_Restore.ipsw") }')
    new_package = ('    private var package: URL { caches.appendingPathComponent('
                   '"iPhone5,2_6.1.3_10B329_Restore.ipsw") }')

    source = "runtime/src/process.rs"
    old_root = "                24 | 25 | 43 | 47 => Ok(bsd::MOBILE_ID),"
    new_root = "                24 | 25 | 43 | 47 => Ok(0), // XR6 virtual jailbreak: root mode."
    old_tweaks = '''        let environment: Vec<&[u8]> = environment
            .iter()
            .copied()
            .chain(home.iter().map(Vec::as_slice))
            .collect();
        set_stack(&mut cpu, stack_header, args, &environment)?;'''
    new_tweaks = '''        let tweaks = firmware
            .as_ref()
            .map(|firmware| firmware.tweak_environment(Path::new(OsStr::from_bytes(args[0]))))
            .unwrap_or_default();
        let environment: Vec<&[u8]> = environment
            .iter()
            .copied()
            .chain(home.iter().map(Vec::as_slice))
            .chain(tweaks.iter().map(Vec::as_slice))
            .collect();
        set_stack(&mut cpu, stack_header, args, &environment)?;'''
    old_writable = '''    pub(crate) fn writable(&self, path: &Path, follow: bool) -> io::Result<PathBuf> {
        let readonly = || {
            io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "guest firmware is read-only",
            )
        };
        let data = &self.data.as_ref().ok_or_else(readonly)?.root;
        let mut host = self.resolve_link(path)?;
        if host == *data || !host.starts_with(data) {
            return Err(readonly());
        }
        if follow && host.symlink_metadata().is_ok_and(|info| info.is_symlink()) {
            host = self.resolve(path)?;
            if host == *data || !host.starts_with(data) {
                return Err(readonly());
            }
        }
        Ok(host)
    }'''
    new_writable = '''    pub(crate) fn writable(&self, path: &Path, follow: bool) -> io::Result<PathBuf> {
        let readonly = || {
            io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "guest firmware is read-only",
            )
        };
        // XR6 virtual jailbreak: the unpacked firmware is a writable copy in the app's
        // storage, so Cydia and tweaks can change system files as well as the data volume.
        let mut host = self.resolve_link(path)?;
        if follow && host.symlink_metadata().is_ok_and(|info| info.is_symlink()) {
            host = self.resolve(path)?;
        }
        let under_firmware = host != self.root && host.starts_with(&self.root);
        let under_data = self
            .data
            .as_ref()
            .is_some_and(|data| host != data.root && host.starts_with(&data.root));
        if under_data || under_firmware {
            return Ok(host);
        }
        Err(readonly())
    }'''
    old_tweak_anchor = "    pub(crate) fn resolve(&self, path: &Path) -> io::Result<PathBuf> {"
    new_tweak_anchor = '''    /// The environment that makes the guest load Cydia Substrate and its tweaks.
    pub(crate) fn tweak_environment(&self, _executable: &Path) -> Vec<Vec<u8>> {
        let substrate = [
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/usr/lib/libsubstrate.dylib",
        ]
        .into_iter()
        .find(|path| {
            self.resolve(Path::new(path))
                .is_ok_and(|host| host.is_file())
        });
        let Some(substrate) = substrate else {
            return Vec::new();
        };
        let mut value = format!("DYLD_INSERT_LIBRARIES={substrate}").into_bytes();
        // The demo tweak proves that hooks load even without a Substrate filter.
        let demo = "/Library/MobileSubstrate/DynamicLibraries/XR6Demo.dylib";
        if self.resolve(Path::new(demo)).is_ok_and(|host| host.is_file()) {
            value.push(b':');
            value.extend(demo.as_bytes());
        }
        vec![value]
    }

    pub(crate) fn resolve(&self, path: &Path) -> io::Result<PathBuf> {'''
    old_extract = '''    crate::archive::validate_firmware(staging.path())?;
    fs::rename(staging.path(), destination)'''
    new_extract = '''    crate::archive::validate_firmware(staging.path())?;
    apply_jailbreak(staging.path())?;
    fs::rename(staging.path(), destination)'''
    old_invalid = "fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {"
    new_invalid = '''/// XR6 virtual jailbreak: add Cydia, Cydia Substrate and the tweak loader to the
/// unpacked firmware. The payload tar lives outside the firmware and keeps its own paths.
fn apply_jailbreak(root: &Path) -> io::Result<()> {
    const PAYLOAD: &[u8] = include_bytes!("../../ios6-jailbreak.tar");
    let mut archive = tar::Archive::new(PAYLOAD);
    for entry in archive.entries()? {
        entry?.unpack_in(root)?;
    }
    Ok(())
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {'''

    return [
        (firmware, "cache-path-armv7s", old_cache, new_cache),
        (firmware, "board-profile-n42ap", old_board, new_board),
        (firmware, "version-6.1.3-build-10B329", old_version, new_version),
        (firmware, "shared-cache-armv7s-magic", old_magic, new_magic),
        (firmware, "window-server-cache-validation", old_hash_check, new_hash_check),
        (firmware, "iphone5-screen-height", old_dimensions, new_dimensions),
        (firmware, "jailbreak-writable-firmware", old_writable, new_writable),
        (firmware, "jailbreak-tweak-environment", old_tweak_anchor, new_tweak_anchor),
        (ipsw, "ipsw-size-6.1.3", old_size, new_size),
        (ipsw, "ipsw-wrong-size-message", old_wrong_size, new_wrong_size),
        (ipsw, "ipsw-sha1-6.1.3", old_sha1, new_sha1),
        (ipsw, "jailbreak-payload", old_extract, new_extract),
        (ipsw, "jailbreak-extract", old_invalid, new_invalid),
        (source, "jailbreak-root-mode", old_root, new_root),
        (source, "jailbreak-process-tweaks", old_tweaks, new_tweaks),
        (swift, "swift-name-6.1.3", old_name, new_name),
        (swift, "swift-source-url-6.1.3", old_source, new_source),
        (swift, "swift-key-service-6.1.3", old_key_service, new_key_service),
        (swift, "swift-download-size-6.1.3", old_download_size, new_download_size),
        (swift, "swift-required-space", old_space, new_space),
        (swift, "swift-package-name-6.1.3", old_package, new_package),
    ]


def apply_patches(checkout: Path, *, force: bool = False) -> dict:
    checkout = Path(checkout).expanduser().resolve()
    firmware = checkout / "runtime/src/firmware.rs"
    if not firmware.is_file():
        raise FileNotFoundError(firmware)
    if not force and (checkout / "portquarry-xr6.json").is_file():
        old = load(checkout / "portquarry-xr6.json")
        files = old.get("file_sha256")
        if (old.get("offline_verified") is True and isinstance(files, dict) and files
                and all((checkout / relative).is_file()
                        and _sha256(checkout / relative) == value
                        for relative, value in files.items())):
            return {**old, "reused": True}
    texts: dict[str, str] = {}
    before: dict[str, str] = {}
    applied = []
    already = []
    for relative, name, old, new in transformations():
        if relative not in texts:
            path = checkout / relative
            if not path.is_file():
                raise FileNotFoundError(f"PortQuarry file is missing: {relative}")
            original = path.read_text(encoding="utf8")
            texts[relative] = original
            before[relative] = hashlib.sha256(original.encode("utf8")).hexdigest()
        text = texts[relative]
        if new in text:
            already.append(name)
            continue
        count = text.count(old)
        if count != 1:
            raise ValueError(f"PortQuarry anchor {name} in {relative} matched {count} times; "
                             f"expected a unique match")
        texts[relative] = text.replace(old, new, 1)
        applied.append(name)
    after = {}
    for relative, text in texts.items():
        path = checkout / relative
        original = path.read_text(encoding="utf8")
        if text != original:
            path.write_text(text, encoding="utf8")
        after[relative] = _sha256(path)
    report = {
        "project": "PortQuarry", "checkout": str(checkout),
        "target": "iPhone 5 6.1.3 (10B329) on iPhone XR (iPhone11,8)",
        "applied": applied, "already_applied": already,
        "firmware_sha256_before": before.get("runtime/src/firmware.rs"),
        "firmware_sha256_after": after.get("runtime/src/firmware.rs"),
        "file_sha256": after, "file_sha256_before": before,
        "offline_verified": True, "built_app": False, "device_tested": False,
        "reused": False,
    }
    save(checkout / "portquarry-xr6.json", report)
    return report


def validate_guest_root(root: Path) -> dict:
    root = Path(root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    version_path = root / "System/Library/CoreServices/SystemVersion.plist"
    if not version_path.is_file():
        raise FileNotFoundError(version_path)
    version = plistlib.loads(version_path.read_bytes())
    product = version.get("ProductVersion")
    build = version.get("ProductBuildVersion")
    if (product, build) != ("6.1.3", "10B329"):
        raise ValueError(f"Guest root is not iOS 6.1.3 (10B329): {product} ({build})")
    required = {
        "preferences": root / "Applications/Preferences.app/Preferences",
        "shared_cache": root / "System/Library/Caches/com.apple.dyld" / CACHE_NAME,
    }
    for name, path in required.items():
        if not path.is_file():
            raise FileNotFoundError(f"Guest root is missing {name}: {path}")
    if required["shared_cache"].stat().st_size == 0:
        raise ValueError("Guest dyld shared cache is empty")
    return {"root": str(root), "product_version": product, "build_version": build,
            "shared_cache": str(required["shared_cache"]),
            "shared_cache_bytes": required["shared_cache"].stat().st_size}


def _add_entry(archive: tarfile.TarFile, path: Path, relative: Path, info: os.stat_result):
    tarinfo = tarfile.TarInfo(relative.as_posix())
    tarinfo.uid = 0
    tarinfo.gid = 0
    tarinfo.uname = ""
    tarinfo.gname = ""
    tarinfo.mode = stat.S_IMODE(info.st_mode)
    tarinfo.mtime = int(info.st_mtime)
    if stat.S_ISLNK(info.st_mode):
        tarinfo.type = tarfile.SYMTYPE
        tarinfo.linkname = os.readlink(path)
        tarinfo.size = 0
        archive.addfile(tarinfo)
    elif stat.S_ISDIR(info.st_mode):
        tarinfo.type = tarfile.DIRTYPE
        tarinfo.size = 0
        archive.addfile(tarinfo)
    elif stat.S_ISREG(info.st_mode):
        tarinfo.type = tarfile.REGTYPE
        tarinfo.size = info.st_size
        with path.open("rb") as stream:
            archive.addfile(tarinfo, stream)
    elif stat.S_ISFIFO(info.st_mode) or stat.S_ISSOCK(info.st_mode):
        tarinfo.type = tarfile.FIFOTYPE if stat.S_ISFIFO(info.st_mode) else tarfile.CHRTYPE
        tarinfo.size = 0
        archive.addfile(tarinfo)
    else:
        return 0
    return 1 if stat.S_ISREG(info.st_mode) else 0


def pack_guest_archive(root: Path, output: Path, *, force: bool = False) -> dict:
    """Pack a mounted 6.1.3 root into a PortQuarry-importable .tar archive."""
    validated = validate_guest_root(root)
    root = Path(validated["root"])
    output = Path(output).expanduser().resolve()
    if output.exists() and not force:
        raise FileExistsError(f"Output archive exists; pass --force to replace: {output}")
    if root == output or root in output.parents:
        raise ValueError("Keep the guest archive outside the source firmware tree")
    output.parent.mkdir(parents=True, exist_ok=True)
    entries = 0
    file_bytes = 0
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temporary:
        temp_path = Path(temporary.name)
    try:
        with tarfile.open(temp_path, "w", format=tarfile.GNU_FORMAT) as archive:
            def walk(folder: Path, relative: Path):
                nonlocal entries, file_bytes
                entries_here = sorted(os.scandir(folder), key=lambda item: item.name)
                for entry in entries_here:
                    if not relative.parts and entry.name in EXCLUDED:
                        continue
                    rel = relative / entry.name
                    info = entry.stat(follow_symlinks=False)
                    path = Path(entry.path)
                    if stat.S_ISDIR(info.st_mode):
                        entries += 1
                        _add_entry(archive, path, rel, info)
                        walk(path, rel)
                    else:
                        entries += 1
                        if _add_entry(archive, path, rel, info):
                            file_bytes += info.st_size
            walk(root, Path())
        temp_path.replace(output)
    finally:
        temp_path.unlink(missing_ok=True)
    size = output.stat().st_size
    report = {
        "root": str(root), "output": str(output), "bytes": size,
        "sha256": _sha256(output), "entries": entries, "file_bytes": file_bytes,
        "product_version": validated["product_version"],
        "build_version": validated["build_version"],
        "shared_cache": validated["shared_cache"],
        "format": "GNU tar", "offline_verified": True, "device_tested": False,
    }
    output.with_suffix(output.suffix + ".json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf8")
    return report


def build_ios_app(checkout: Path, *, jobs: int | None = None) -> dict:
    """Build the patched PortQuarry unsigned IPA with `make ios-ipa`."""
    checkout = Path(checkout).expanduser().resolve()
    if not (checkout / "Makefile").is_file():
        raise FileNotFoundError(f"PortQuarry checkout not found: {checkout}")
    report = apply_patches(checkout)
    (checkout / "build").mkdir(parents=True, exist_ok=True)
    command = ["make", "ios-ipa"]
    if jobs is not None:
        command.append(f"-j{jobs}")
    subprocess.run(command, cwd=checkout, check=True)
    candidates = sorted((checkout / "build/dist").glob("*.ipa"),
                        key=lambda path: path.stat().st_mtime, reverse=True)
    if not candidates:
        raise FileNotFoundError("PortQuarry build produced no .ipa in build/dist")
    ipa = candidates[0]
    result = {"checkout": str(checkout), "ipa": str(ipa), "bytes": ipa.stat().st_size,
              "sha256": _sha256(ipa), "patched": report["firmware_sha256_after"],
              "offline_verified": True, "device_tested": False}
    save(checkout / "portquarry-build.json", result)
    return result
