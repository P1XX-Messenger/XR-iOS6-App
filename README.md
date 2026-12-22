# XR-iOS6

**iOS 6.1.3 (10B329) compatibility port for the iPhone XR (iPhone11,8 / N841AP, A12).**

This is a source-only verifier and deployment kit for running the original
32-bit iOS 6.1.3 userland on the A12 iPhone XR, starting from the native
iOS 18.7.12 (22H390) system. It follows the structure of `XR-iOS26`, retargeted
from iOS 26.0.1 to iOS 6.1.3.

The A12 CPU is **AArch64-only** (no AArch32 execution at any exception level).
The practical port therefore has two parts:

1. **PortQuarry runtime route** — the patched PortQuarry iOS app runs the
   original iPhone 5 6.1.3 userland inside its arm64 host on the XR. This is
   the working route for A12 hardware and needs no tethered boot.
2. **XR6 boot kit** — the XR-iOS26-style offline toolchain: IPSW verification,
   extraction, rootfs packs, kernelcache patches, arm64 maintenance helpers,
   an SSH ramdisk, ticketed boot candidates, guarded pwned-DFU boot, and
   on-device creation/population of `XR6-System` and `XR6-Data`.

**Status: all offline and deployment code paths are implemented, and the patched
unsigned PortQuarry app has been built by GitHub Actions (release
[`ipa-8`](https://github.com/P1XX-Messenger/XR-iOS6-App/releases/tag/ipa-8)).
It now bundles a virtual jailbreak (Cydia, Cydia Substrate and a demo tweak).
No on-device validation has been performed yet.** The IPA has not been installed
or run on a real XR, and the kernel patch anchors and boot stages still need
testing on hardware. See [docs/VALIDATION.md](docs/VALIDATION.md).

The repository contains no IPSWs, firmware, signing tickets, device-bound
boot images, Apple apps, or host binaries. Provide two official IPSWs of your
own:

- **iPhone XR — iOS 18.7.12 (22H390)**: native baseline.
- **iPhone 5 (iPhone5,1 / iPhone5,2) — iOS 6.1.3 (10B329)**: 32-bit userland source.

## What is included

- `xr6.sh` — top-level interactive CLI (Python standard library only)
- `src/xr6_inspector/` — IPSW audit/CRC/SHA-256 resume, image extraction,
  Mach-O/userland inventory, compatibility planning, volume planning,
  TrustCache v1/v2 merging, IM4M ticket parsing/fetching, HFS+ maintenance
  ramdisk repacking, ticketed boot candidate assembly, guarded USB boot
  transport, Mach-O kernelcache patching, kernel patch recipes, on-device tool
  compilation, SSH volume deployment, and PortQuarry integration
- `device/` — arm64 C sources for `xr6_fastcopy` and `xr6_tools` (identity and
  SHA helpers), compiled for the maintenance environment
- `scripts/` — `build_jailbreak_payload.py` (downloads Cydia, MobileSubstrate and
  their dependencies into `mobile/ios6-jailbreak.tar`) and `xr6_demo_tweak.c` (the
  sample tweak bundled for checking injection)
- `docs/` — port plan, runtime contract, validation status
- `tests/` — offline synthetic tests (no firmware or device required)
- `bin/` — optional local drop point for `ipsw`, `img4`, `tsschecker`

External tools required by each stage are listed in
[THIRD_PARTY.md](THIRD_PARTY.md).

## Quick start

```
./xr6.sh
```

If the checkout does not preserve the executable bit, use `sh xr6.sh` or
`chmod +x xr6.sh` once.

Main commands:

```
./xr6.sh configure --firmware-dir /path/to/official-ipsws
./xr6.sh verify --full
./xr6.sh full --ipsw-tool /path/to/ipsw --img4-tool /path/to/img4
./xr6.sh userland --root /path/to/mounted/ios6-root
./xr6.sh compat
```

### Route 1: PortQuarry runtime on the XR

PortQuarry (Apache-2.0) is the arm64 iOS host that already runs the iPhone 4
iOS 6.0 userland with a Rust ARMv7 interpreter and Darwin compatibility layer.
This repository applies the reviewed iPhone 5 / 6.1.3 changes to a checkout,
including the app's own downloader (official `iPhone5,2_6.1.3_10B329` IPSW,
1,037,889,939 bytes, root key from `api.ipsw.me`).

```
git clone https://github.com/atomsprout/portquarry runtime/portquarry
python scripts/build_jailbreak_payload.py \
    --output runtime/portquarry/mobile/ios6-jailbreak.tar \
    --demo-source scripts/xr6_demo_tweak.c
./xr6.sh runtime-patch
./xr6.sh runtime-app          # runs: make ios-ipa (needs Xcode, XcodeGen, Rust)
```

The GitHub Actions workflow [.github/workflows/build-ipa.yml](.github/workflows/build-ipa.yml)
does the same and uploads `XR6-iOS613-unsigned-ipa` as an artifact. The public
mirror [P1XX-Messenger/XR-iOS6-App](https://github.com/P1XX-Messenger/XR-iOS6-App)
builds it and publishes the unsigned IPA as a release:

- [XR6-iOS613-unsigned.ipa (release ipa-8)](https://github.com/P1XX-Messenger/XR-iOS6-App/releases/download/ipa-8/XR6-iOS613-unsigned.ipa)
  (11,832,684 bytes, SHA-256 `0463c0d18c7dc4738392a373d01e6dc26a2d4692af530cc6a4972dc38d7fe0bd`)

Sideload the unsigned IPA with your normal signing tool (Sideloadly, AltStore,
SideStore) and open it on the XR. Tap **Download iOS 6.1.3**: the app downloads
the official iPhone 5 6.1.3 IPSW from Apple, looks up its root key, decrypts and
unpacks it on the phone (keep about 4.8 GB free), and starts the original
userland. If `api.ipsw.me` is unavailable, the app offers a manual 72-hex root
key prompt.

The patch changes the shared cache to `dyld_shared_cache_armv7s`, accepts its
magic, removes the iPhone 4 10A403 cache-hash lock, selects the N42AP board
profile, accepts `6.1.3 / 10B329`, and sets the 640×1136 screen height. It also
updates the in-app IPSW URL, size, SHA-1 and key service from 6.0/iPhone3,1 to
6.1.3/iPhone5,2. Native iOS 18.7.12 stays untouched; this route needs no
local IPSW and no tethered boot.

#### Virtual jailbreak (Cydia and tweaks)

The app bundles `mobile/ios6-jailbreak.tar` (built by
`scripts/build_jailbreak_payload.py` from apt.saurik.com) and adds it to the
unpacked firmware before the first launch:

- **Cydia 1.1.30** and its dependencies are installed under `/Applications` and
  `/usr`, with a seeded `/var/lib/dpkg/status`, cached apt.saurik.com package
  lists and a sources list. Cydia appears on the emulated iOS 6 Home screen.
- **Root mode:** `getuid`, `geteuid`, `getgid` and `getegid` return 0, and the
  guest may write anywhere in its extracted firmware copy as well as `/var`.
- **Tweak injection:** every guest process (SpringBoard and apps) starts with
  `DYLD_INSERT_LIBRARIES` pointing at
  `/Library/MobileSubstrate/MobileSubstrate.dylib` (or
  `/usr/lib/libsubstrate.dylib`). MobileSubstrate then loads the tweaks in
  `/Library/MobileSubstrate/DynamicLibraries` that match each process's filter
  plist. The bundled `XR6Demo.dylib` is always injected and writes
  `/var/mobile/xr6-tweak-loaded.txt` when it runs.
- **Limits:** PortQuarry still returns `EPERM` for `fork`/`vfork` and has no
  `execve` or `posix_spawn`, so Cydia can open and show the bundled package
  lists, but installing or refreshing packages from inside Cydia (which spawns
  `cydo`/`dpkg`/`apt-get`) is not wired yet. `preferenceloader` is not in the
  saurik index; preference bundles are not registered in Settings. Firmware
  writes persist in the app's extracted copy and are reset by reinstalling iOS
  6.1.3; there is no overlay or rollback. None of this has been run on a real
  device yet.

`./xr6.sh guest-archive --root /path/to/mounted/ios6-root --output ios6-root.tar`
remains available for offline import of a mounted root archive.

### Route 2: XR6 boot kit and volumes

```
./xr6.sh extract --img4-tool /path/to/img4 --ipsw-tool /path/to/ipsw
./xr6.sh build-tools                         # builds arm64 device/xr6_*.c on macOS
./xr6.sh ramdisk --ssh-payload /path/to/arm64-ssh.tar.gz \
    --authorized-key /path/to/id_rsa.pub \
    --stock-trustcache /path/to/RestoreTrustCache.bin \
    --tools-dir workspace/xr6-inspector/tools \
    --ipsw-tool /path/to/ipsw --img4-tool /path/to/img4
./xr6.sh patch-kernel --img4-tool /path/to/img4 --ipsw-tool /path/to/ipsw
./xr6.sh fetch-ticket --irecovery-tool /path/to/irecovery \
    --tsschecker /path/to/tsschecker
./xr6.sh candidate --profile maintenance --ticket /path/to/current.im4m \
    --img4-tool /path/to/img4
./xr6.sh boot --candidate workspace/xr6-inspector/boot-candidate-maintenance \
    --execute --loader /path/to/usbliter8ctl --irecovery-tool /path/to/irecovery
./xr6.sh populate-volumes --root-image workspace/xr6-inspector/stock-root/phone5/OS.dmg \
    --ssh-key /path/to/id_rsa --ecid 0x<XR-ECID> \
    --runtime-dir /path/to/runtime-files --execute
```

Stages:

- **Verify** — each IPSW is checked for its role (`iPhone11,8` 18.7.12 / 22H390
  and `iPhone5,1`/`iPhone5,2` 6.1.3 / 10B329); `--full` adds SHA-256 and ZIP CRC
  with fingerprinted resume checkpoints.
- **Extract** — extracts the iPhone 5 `OS.dmg` and the XR boot components
  (`iBSS`, `iBEC`, `DeviceTree`, `KernelCache`, `RestoreTrustCache`,
  `RestoreRamDisk`, and optional `GFX`, `ANE`, `SIO`, `ISP`, `AOP`, `RestoreSEP`),
  verifying each against its BuildManifest digest (SHA-1/256/384).
- **Build tools** — compiles `xr6_fastcopy` (tree copy/umount) and `xr6_tools`
  (identity + SHA-256/384) as signed arm64 iOS binaries.
- **Kernel patch** — unpacks `KernelCache.im4p` with `img4`, parses the Mach-O
  fileset/symbol table, applies a JSON recipe (`src/xr6_inspector/patches/xr-18.7.12-6.1.3.json`,
  default AMFI group, optional groups via `--group`), repacks with `ipsw`, and
  verifies readback. Missing optional symbols are reported, not hidden.
- **Maintenance ramdisk** — repacks the stock XR `RestoreRamDisk`, injects the
  arm64 SSH payload, authorized keys, maintenance launchd job, and the built
  tools, optionally merges the Dropbear/tool CDHashes into the stock v1/v2
  RestoreTrustCache, and packs/verifies `RestoreRamDisk.im4p`.
- **Candidate and boot** — assembles a ticketed IMG4 boot candidate with
  `img4` and a current XR IM4M; `boot --execute` checks the pwned-DFU identity,
  pwn marker and ApNonce, hands off `iBSS.raw` with `usbliter8ctl`, then uploads
  the ticketed images with `irecovery`.
- **Populate volumes** — over maintenance USB SSH, creates `XR6-System` and
  `XR6-Data` with `newfs_apfs`, uploads and verifies the original root DMG,
  mounts it with `hdik`, copies with `xr6_fastcopy`, seeds generic Data
  directories with `mtree`, optionally injects a runtime directory, unmounts,
  and runs `fsck_apfs`. Native volumes are preserved; no activation/persona
  files are fabricated.

The interactive menu lists these as `9`, `K`, `5`, `A`, `G`, `J` beside the
existing actions.

## Current limits

- **No on-device test has been performed here.** Do not treat a successful
  offline run as proof that the XR shows SpringBoard.
- The PortQuarry route has a built unsigned IPA (release `ipa-8`) with Cydia,
  MobileSubstrate and the demo tweak, but it has not yet been installed or
  tested on an XR with 6.1.3; its shared cache, SpringBoard, graphics, Cydia
  launch, tweak loading, and hardware compatibility still need on-device checks.
  Cydia's package install and refresh need process spawning, which PortQuarry
  does not implement yet.
- The kernel patch recipe uses symbolic anchors and is marked
  `verified_on_device: false`; run `patch-kernel` against the real extracted
  XR 18.7.12 KernelCache and inspect `kernel-patch.json`.
- The XR boot kit's boot-time runtime host is still experimental; the
  PortQuarry route is the immediate way to run the 6.1.3 userland on A12.
- The maintenance ramdisk needs a user-supplied arm64 SSH payload tar and a
  matching SSH key; the tools need `clang`, `ldid`, and the iOS SDK on macOS.
- Boot is tethered through pwned DFU (`usbliter8`) after every restart.
- Activation still depends on Apple validation; no activation records or
  bypass are included.
- Volumes and kernelcache layouts are assumptions derived from the public
  XR-iOS26 workflow; verify `volume-plan.json` and `system-deploy.json` on
  real hardware.

## Documentation

- [Port plan](docs/PORT_PLAN.md) — architecture, routes, stages, assumptions
- [Compatibility runtime contract](docs/COMPAT_RUNTIME.md) — A12 AArch32 absence,
  PortQuarry host and boot-host boundary
- [Validation status](docs/VALIDATION.md) — tests, supported fixtures, and what
  still needs a Mac and a real XR

## License

MIT. See [LICENSE](LICENSE). PortQuarry and third-party tools keep their own
licenses; see [THIRD_PARTY.md](THIRD_PARTY.md).
