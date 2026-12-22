# Validation status

This document separates what is exercised by offline tests, what is modelled
offline only, and what still requires a Mac and a real iPhone XR.

## Hardware status

**No on-device boot, install, PortQuarry app run, or activation has been
validated as part of this repository's checks.** No iPhone XR was used to
produce these results. The port routes are implemented code paths, not
observed hardware behaviour. The patched unsigned IPA was built by GitHub
Actions (release `ipa-8`), with Cydia, Cydia Substrate and the demo tweak
bundled, but it has not been installed or run on a device.

## Offline tests

The GitHub Actions workflow runs the test suite on macOS with Python 3.11.
Synthetic fixtures are created in temporary directories; no IPSWs, firmware,
tickets, or device-bound binaries are needed.

| Area | Test coverage | Notes |
| --- | --- | --- |
| IPSW audit | synthetic IPSW ZIP + `BuildManifest.plist`; role detection, CRC/SHA-256 checkpointing | real manifests not run |
| Image extraction | SHA-1/256/384 manifest checks; plain DMG extraction; baseline IM4P and fake `img4` raw unpacking | `.aea` via `ipsw` not covered |
| Mach-O audit | thin 32/64-bit and fat headers; armv7s/arm64e names; bitness | malformed headers rejected |
| Userland inventory | synthetic root with SpringBoard, launchd, dyld, libSystem, frameworks, launchd units, SystemVersion.plist | no real 6.1.3 root scanned |
| Compatibility plan | task statuses, runtime-provided/offline-ready/open lists, inventory observations | runtime build not exercised |
| Volume plan | synthetic manifest + root image; digest verification; sizes | device layout/space not verified |
| TrustCache | v1/v2 merge with fake `codesign`; missing-CDHash detection | real codesign output not tested |
| Ticket metadata/fetch | synthetic DER IM4M parser; fake `irecovery`/`tsschecker`; nonce checks and reuse | real TSS/DFU path not covered |
| Maintenance ramdisk | HFS+ DMG attach/inject/detach, IM4P readback, SSH payload, tools injection, TrustCache merge with fake `ipsw`/`img4` on macOS; skipped without `hdiutil` | stock XR 18.7.12 ramdisk layout not verified |
| Boot candidate | maintenance/disk profiles with fake `img4`; ticketed/unticketed; payload/ticket readback; tamper detection | real IMG4 layout not verified |
| Boot transport | dry-run validation and profile mismatch | `--execute` needs pwned-DFU XR |
| Device check | fake `idevice_id`/`ideviceinfo` matching baseline | real device not tested |
| Kernelcache patcher | synthetic 64-bit Mach-O + symbol table; symbol/pattern/offset patches; wildcard patterns; missing-optional skip; fake IMG4 repack/readback | real XR KernelCache not scanned |
| Kernel recipe | JSON load and symbolic group selection | anchors marked `verified_on_device: false` |
| PortQuarry integration | exact firmware/ipsw/Swift replacement anchors; idempotent multi-file patch report; synthetic guest archive validation, symlink/mode/ownership and excluded paths | patched checkout/app built in CI (release `ipa-8`), not run locally; in-app IPA download not tested |
| IPA workflow | public runs 51154407418 and 51154407314 built and signed the patched unsigned app on a `macos-15-intel` runner; 46 offline tests passed; artifacts and release `ipa-8` published | installed app and in-app IPSW download not tested on the XR |
| Virtual jailbreak payload | 323-package saurik index resolved 28 packages including Cydia 1.1.30 and MobileSubstrate 0.9.6301; dpkg status, apt lists and sources seeded; the ARMv7 demo tweak compiled against a libSystem stub | not launched on a device; Cydia install/refresh spawns `cydo`/`dpkg` and PortQuarry has no fork/exec |
| System deploy | marker/mount/hdik parsing; dry-run populate with fake remote; tampered root rejection | full execute path needs maintenance SSH |
| SSH remote helpers | option list; fake `idevice_id` single/multiple selection | no live SSH connection |
| Maintenance tools C build | not covered by unit tests | requires macOS, Xcode, `ldid`; compile with `build-tools` |

## Not yet verified against real inputs

- Real BuildManifest component names, board IDs (`n841ap`, `n41ap`, `n42ap`),
  variants, and filenames for XR 18.7.12 and iPhone 5 6.1.3.
- The actual XR 18.7.12 boot sequence accepted by iBoot.
- The stock RestoreRamDisk layout and its TrustCache version.
- Whether AMFI accepts the merged Dropbear/tool CDHashes on this ramdisk.
- Whether `img4` accepts the exact repackaging arguments used by `ramdisk`,
  `kernel-patch`, and `candidate`.
- The installed PortQuarry app on the XR, the imported 6.1.3 archive, the
  armv7s shared cache, SpringBoard, graphics and touch. The app build itself
  succeeded in CI; only the on-device run is unverified.
- Cydia launching from the emulated Home screen, tweak loading through
  `DYLD_INSERT_LIBRARIES` and MobileSubstrate, the demo tweak file
  `/var/mobile/xr6-tweak-loaded.txt`, and the seeded package lists. Cydia's
  package installation and source refresh need `fork`/`execve`, which
  PortQuarry does not implement yet.
- The kernel patch anchors (`_cs_enforcement_enabled`, `_sandbox_check`, etc.)
  in the selected KernelCache.
- `newfs_apfs`/`hdik`/`xr6_fastcopy`/`xr6_tools` behaviour on the XR.
- SEP/keybag, activation, baseband/telephony, and performance.

## Commands to run when hardware is available

1. `./xr6.sh device` on the normally booted XR — expect `iPhone11,8`,
   18.7.12, 22H390.
2. `./xr6.sh full` — verify/extract/plan offline; inspect `extract.json`,
   `volume-plan.json`, and `compat-plan.json`.
3. PortQuarry route: download
   [`XR6-iOS613-unsigned.ipa`](https://github.com/P1XX-Messenger/XR-iOS6-App/releases/download/ipa-8/XR6-iOS613-unsigned.ipa),
   sideload it, tap **Download iOS 6.1.3**, and test Home/Settings/touch.
   Check that Cydia appears on the Home screen and that
   `/var/mobile/xr6-tweak-loaded.txt` exists after an app launches. Installing
   a package from Cydia is expected to fail until process spawning exists.
   (To rebuild locally: clone, run `scripts/build_jailbreak_payload.py`, then
   `runtime-patch`, `guest-archive`, `runtime-app`.)
4. `./xr6.sh build-tools`; inspect the signed tools and `build.json`.
5. `./xr6.sh patch-kernel`; inspect `kernel-patch.json` applied/skipped lists.
6. Build/inject/load the maintenance ramdisk; `fetch-ticket`; build and boot
   the maintenance candidate.
7. `./xr6.sh populate-volumes ... --execute` over maintenance SSH; inspect
   `system-deploy.json` and run `fsck_apfs` results.
8. Only after all checks, try the disk boot candidate. Keep backups.

## Known failure-report behavior

- `boot` dry run validates the ticketed candidate and prints proof; it does
  not check a live device or current nonce.
- Any boot `--execute` stops on identity, pwn marker, or ApNonce mismatch
  before uploading images.
- Unticketed candidates are never claimed bootable.
- `populate-volumes` refuses to overwrite an existing target without markers.
- `kernel-patch` reports missing optional symbols; it does not silently skip
  required anchors or mismatched `expect` bytes.
- `device` is a read-only native baseline check, not a 6.1.3 check.
