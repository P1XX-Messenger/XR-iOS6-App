# Third-party tools and provenance

This repository distributes source code and documentation only. It does not
contain Apple firmware, IPSWs, signing tickets, device-bound boot images,
Apple applications, or uploaded host binaries.

The CLI expects these external tools for their respective stages:

- `ipsw` — extracts/decrypts `.aea` IPSW images and packs IM4P containers
- `img4` — unpacks payloads, embeds tickets, and reads back containers
- `irecovery` — queries DFU/Recovery state and uploads boot images
- `tsschecker` — requests a device-bound IM4M from Apple's TSS service
- `usbliter8ctl` — hands off the pwned iBSS and boots the target DFU device
- `hdiutil` — attaches and detaches the stock RestoreRamDisk on macOS
- `codesign` — reads CDHashes for the maintenance TrustCache
- `idevice_id` / `ideviceinfo` — read-only native device identity check
- `ldid`, `clang`, `lipo`, `xcrun` — only if you rebuild the reference device helpers
- `ssh` / `iproxy` — optional host-side SSH helpers

For `ramdisk`, you must supply your own arm64 SSH payload tar.gz containing:

- `bin/sh`
- `usr/local/bin/dropbear`
- `usr/local/bin/dropbearkey`
- `private/etc/dropbear/dropbear_rsa_host_key`

The `xr6.sh` wrapper uses only the Python standard library. No Python
packages are vendored. The `bin/` directory may hold local `ipsw`, `img4`,
and `tsschecker` executables; the CLI checks there before `PATH`. Those
executables are ignored by Git and are not part of the source tree.

The architecture and naming follow the public
[XR-iOS26](https://github.com/Peterdobby/XR-iOS26) project by Peterdobby
(MIT License, Copyright (c) Peterdobby), adapted for an iOS 6.1.3 port.
Workflow structure and small utility patterns are adapted from that
project; the compatibility-port logic, tests, and documentation are new.

The A12 runtime route targets
[PortQuarry](https://github.com/atomsprout/portquarry) by atomsprout
(Apache License 2.0). PortQuarry is **not bundled** in this repository:
`runtime-patch` edits a local checkout, and `guest-archive`/`runtime-app`
build the guest archive and unsigned IPA. PortQuarry's own
THIRD-PARTY-NOTICES.txt applies to its build. Its iPhone 4 6.0 firmware
detection is patched locally for iPhone 5 6.1.3 (10B329), armv7s shared cache,
N42AP board profile, and 640×1136 display; those changes are unverified on
hardware.

`device/xr6_fastcopy.c` and the identity portion of `device/xr6_tools.c` are
adapted from XR-iOS26 helpers (MIT, Copyright (c) Peterdobby).
