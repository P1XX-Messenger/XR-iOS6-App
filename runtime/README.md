# Runtime directory

Place the PortQuarry checkout here for the A12 userland route:

```sh
git clone https://github.com/atomsprout/portquarry runtime/portquarry
./xr6.sh runtime-patch
```

Then build the patched host and pack the 6.1.3 guest root:

```sh
./xr6.sh guest-archive --root /path/to/mounted/ios6-root --output ios6-root.tar
./xr6.sh runtime-app
```

A prebuilt unsigned IPA is published by the public mirror:
[`XR6-iOS613-unsigned.ipa`](https://github.com/P1XX-Messenger/XR-iOS6-App/releases/download/ipa-5/XR6-iOS613-unsigned.ipa).
It has not been tested on a real XR yet.

Requirements for `runtime-app`: macOS, Xcode, XcodeGen, Rust with the
`aarch64-apple-ios` and `aarch64-apple-ios-sim` targets. `runtime-patch`
edits `runtime/src/firmware.rs` in the checkout and writes
`portquarry-xr6.json` beside it. PortQuarry is licensed under Apache-2.0 and
is not bundled in this repository.
