# Runtime directory

Place the PortQuarry checkout here for the A12 userland route:

```sh
git clone https://github.com/atomsprout/portquarry runtime/portquarry
python scripts/build_jailbreak_payload.py \
    --output runtime/portquarry/mobile/ios6-jailbreak.tar \
    --demo-source scripts/xr6_demo_tweak.c
./xr6.sh runtime-patch
```

Then build the patched host and pack the 6.1.3 guest root:

```sh
./xr6.sh guest-archive --root /path/to/mounted/ios6-root --output ios6-root.tar
./xr6.sh runtime-app
```

A prebuilt unsigned IPA is published by the public mirror:
[`XR6-iOS613-unsigned.ipa`](https://github.com/P1XX-Messenger/XR-iOS6-App/releases/download/ipa-8/XR6-iOS613-unsigned.ipa).
It bundles Cydia 1.1.30, Cydia Substrate and a demo tweak as a virtual
jailbreak: the guest runs as uid 0, its extracted firmware is writable, and
every guest process gets `DYLD_INSERT_LIBRARIES` to load MobileSubstrate and
the tweaks in `/Library/MobileSubstrate/DynamicLibraries`. It has not been
tested on a real XR yet. Cydia's own package installation and refresh need
process spawning, which PortQuarry does not implement; the seeded lists are
still shown.

Requirements for `runtime-app`: macOS, Xcode, XcodeGen, Rust with the
`aarch64-apple-ios` and `aarch64-apple-ios-sim` targets. `runtime-patch`
edits `runtime/src/firmware.rs` in the checkout and writes
`portquarry-xr6.json` beside it. PortQuarry is licensed under Apache-2.0 and
is not bundled in this repository.
