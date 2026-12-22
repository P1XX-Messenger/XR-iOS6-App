# XR-iOS6 port plan

## Goal

Run the original iOS 6.1.3 (10B329) iPhone 5 userland on the iPhone XR
(`iPhone11,8`, N841AP, A12 Bionic, arm64e) while keeping the native
iOS 18.7.12 (22H390) system intact.

## Hardware fact that shapes the port

The A12 is **AArch64-only**. Its `ID_AA64PFR0_EL1` reports no AArch32 at EL0,
and there is no A32/T32 decoder. A 64-bit XNU kernel therefore cannot run
32-bit iOS 6 tasks natively the way the A9 Skeuse hybrid does. The port must
execute the 32-bit userland in software.

Two routes are provided:

1. **PortQuarry runtime (primary for A12)** — a patched PortQuarry app on
   native iOS 18.7.12 runs the original 6.1.3 userland with its Rust ARMv7
   interpreter and Darwin compatibility layer. No tethered boot is needed.
2. **XR6 boot kit (XR-iOS26-style workflow)** — verifies and extracts the two
   official IPSWs, prepares a maintenance ramdisk and ticketed boot candidate,
   builds arm64 maintenance tools, patches the KernelCache, boots the pwned-DFU
   maintenance environment, and creates/populates `XR6-System` and `XR6-Data`.
   A boot-time runtime host remains the device-dependent part.

## Source inputs

| Role | Device | OS | Build | Use |
| --- | --- | --- | --- | --- |
| `xr` | iPhone XR (`iPhone11,8`, N841AP) | 18.7.12 | 22H390 | native system, kernel/kexts, boot chain, ticket |
| `phone5` | iPhone 5 (`iPhone5,1`/`iPhone5,2`, N41AP/N42AP) | 6.1.3 | 10B329 | 32-bit armv7s root image, dyld shared cache, userland |

Only official IPSWs are used. No IPSW, ticket, or firmware is stored here.

## PortQuarry route

- The checkout is expected at `runtime/portquarry` (Apache-2.0, atomsprout).
- `runtime-patch` applies exact reviewed changes to the checkout:
  - `runtime/src/firmware.rs`: `CACHE_PATH` → `dyld_shared_cache_armv7s`;
    accept `dyld_v1  armv7s` cache magic; remove the iPhone 4 10A403 cache
    hash lock; `BOARD_PROFILE` → `SpringBoard.app/N42AP.plist`; accept
    `ProductVersion 6.1.3` / `ProductBuildVersion 10B329`; screen height
    960 → 1136.
  - `mobile/src/ipsw/mod.rs`: IPSW size 1,037,889,939 bytes; SHA-1
    `9f7dcc672fd54a3aeefcabbcd547c0e53818513d`; iPhone5,2 10B329 messages.
  - `ios/PortQuarry/FirmwareInstaller.swift`: download the official
    `iPhone5,2_6.1.3_10B329_Restore.ipsw` from Apple, use
    `api.ipsw.me/v4/keys/ipsw/iPhone5,2/10B329`, update the 1,037,889,939-byte
    download size, 4.8 GB free-space check, and iPhone 5 package name.
- `guest-archive` remains for offline import: it validates a mounted 6.1.3 root
  and packs a GNU tar archive with `Preferences`, the armv7s shared cache, and
  preserved symlinks/modes, excluding `.Trashes`, `.fseventsd`, and
  `.Spotlight-V100`.
- `runtime-app` runs `make ios-ipa` in the patched checkout (needs Xcode,
  XcodeGen, Rust and `aarch64-apple-ios` targets). The workflow
  `.github/workflows/build-ipa.yml` builds and uploads the unsigned IPA; the
  public mirror
  [P1XX-Messenger/XR-iOS6-App](https://github.com/P1XX-Messenger/XR-iOS6-App)
  publishes it as release
  [`ipa-8`](https://github.com/P1XX-Messenger/XR-iOS6-App/releases/tag/ipa-8).
- The app downloads and extracts the official IPSW on the XR, then runs the
  original 6.1.3 userland. Native iOS 18.7.12 remains the host OS.
- The bundle seeds a virtual jailbreak: root uid 0, a writable extracted
  firmware, Cydia 1.1.30 with apt lists and a dpkg status, and
  `DYLD_INSERT_LIBRARIES` injection of MobileSubstrate and the tweaks in
  `/Library/MobileSubstrate/DynamicLibraries`. Cydia's own package install
  needs `fork`/`execve`, which PortQuarry does not implement yet.

## XR6 boot kit route

| Stage | Command | Output |
| --- | --- | --- |
| Verify | `verify [--full]` | `inventory.json` / `verified.json` with roles, CRC, SHA-256 |
| Extract | `extract` | `stock-root/phone5/OS.dmg`, `stock-boot-inputs/xr/*.im4p`, `iBSS.raw`, `RestoreRamDisk.dmg` |
| Userland audit | `userland --root DIR` | `userland-inventory.json` (Mach-O bitness, architectures, key components) |
| Compatibility plan | `compat` | `compat-plan.json` with runtime-provided, offline-ready, and open items |
| Volume plan | `volumes` | `volume-plan.json` (sizes and manifest-verified source image) |
| Build tools | `build-tools` | signed arm64 `xr6_fastcopy`, `xr6_tools` |
| Kernel patch | `patch-kernel [--group ...]` | `KernelCache.macho`, `KernelCache.im4p`, `kernel-patch.json` |
| Maintenance ramdisk | `ramdisk --tools-dir ...` | `RestoreRamDisk.im4p`, optional `RestoreTrustCache.im4p`, `ramdisk-build.json` |
| Candidate | `candidate --profile maintenance --ticket ...` | ticketed IMG4 containers and `candidate.json` |
| Boot | `boot [--execute]` | dry-run proof or `transport-result.json` |
| Volume deploy | `populate-volumes --execute` | APFS `XR6-System`, `XR6-Data`, `system-deploy.json` |
| Ticket | `fetch-ticket` | `private-tickets/<ECID>/<nonce-prefix>/ticket.im4m` |
| Device check | `device` | read-only native 18.7.12 identity report |

## Volume deploy details

`populate-volumes` works over maintenance USB SSH and:

- verifies the XR ECID and `N841` DeviceTree target with `xr6_tools identity`;
- discovers volumes with `apfs.util -p` and requires the native XR volumes to
  remain at `disk1s1..s8`;
- creates missing `XR6-System` and `XR6-Data` with
  `newfs_apfs -A -v <name> /dev/disk1`;
- mounts both, uploads and SHA-384-verifies the original iPhone 5 `OS.dmg` to
  `XR6-Data/.xr6_stage/`, attaches it with `hdik`, mounts the root read-only
  (`mount_apfs` or `mount_hfs`), and copies with `xr6_fastcopy --sync-tree`;
- copies the source `private/var` template to Data, applies generic iOS 6
  bootstrap directories (`keybags`, `PersonaVolumes`, `Users`, `db`, `Logs`,
  `mobile/tmp`, `root/.ssh`), and removes the staging directory;
- optionally uploads a `--runtime-dir` overlay into `XR6-System` with
  per-file SHA-256 and `mtree` verification;
- unmounts with `xr6_fastcopy --umount`, runs `fsck_apfs`, and verifies the
  native volumes did not move.

Completion markers `.xr6-install-state.json` and `.xr6-data-state.json` make
repeat runs resume; an existing target without a marker is never overwritten.

## Kernelcache patching

`patch-kernel` unpacks `KernelCache.im4p` with `img4`, parses the 64-bit
Mach-O (including fileset entries and symbol tables), and applies the JSON
recipe groups. The default recipe is
[`src/xr6_inspector/patches/xr-18.7.12-6.1.3.json`](../src/xr6_inspector/patches/xr-18.7.12-6.1.3.json):

- default group `amfi`: optional symbolic `_cs_enforcement_enabled` and
  `_amfi_get_out_of_my_way` patches;
- optional `sandbox`: an example `_sandbox_check` entry hook.

All anchors are marked unverified on device. Missing optional symbols are
reported in `kernel-patch.json`; required symbols or mismatched `expect` bytes
fail the build.

## Open items that still need hardware/runtime work

- PortQuarry's 6.1.3 patch, archive, and app build have not yet been run on
  this XR.
- Kernel patch anchors need checking against the real 18.7.12 KernelCache.
- Boot-time runtime integration (display, touch, launchd, SpringBoard) and the
  XR6 volumes remain to be tested.
- A genuine SEP-backed keybag/first user session, activation/lockdown, and
  baseband/telephony are still open.
- AArch32 hardware execution does not exist on A12; all 32-bit execution is
  software translation.
