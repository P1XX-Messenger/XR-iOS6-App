# Compatibility runtime contract

## A12 execution fact

- The A12 Bionic is **AArch64-only**: `ID_AA64PFR0_EL1` reports no AArch32,
  and the CPU has no A32/T32 decoder. There is no EL0 AArch32 fallback.
- iOS 6.1.3 is a 32-bit `armv7s` userland with 32-bit Mach-O binaries, a
  32-bit dyld, and 32-bit frameworks.
- Therefore the native iOS 18.7.12 arm64e kernel stays in place; the 32-bit
  guest runs under a **software ARMv7/Thumb-2 translator** and Darwin
  compatibility layer in a 64-bit arm64e host process.

## Runtime route: patched PortQuarry

PortQuarry (atomsprout/portquarry, Apache-2.0) is an arm64 iOS host that
runs the original iOS 6 userland with a Rust ARMv7 CPU core (interpreter,
optional JIT) and a Darwin compatibility layer. The XR6 changes in
`runtime/src/firmware.rs` are:

- `CACHE_PATH = /System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7s`
- shared cache magic accepts `dyld_v1  armv7s` as well as `dyld_v1   armv7`
- the iPhone 4 10A403 cache hash lock is removed; the cache is still read and
  mapped through the same checksum/region validation
- `BOARD_PROFILE = SpringBoard.app/N42AP.plist`
- `Firmware::read` accepts `ProductVersion 6.1.3` / `ProductBuildVersion 10B329`
- board capabilities advertise a 640×1136 screen at 2× scale
- the variable `commpage` remains `0xffff1000`, and the guest build string is
  `10B329`

The patched app's in-app downloader fetches the official iPhone5,2 6.1.3 IPSW
(1,037,889,939 bytes) from Apple, gets the root key from
`api.ipsw.me/v4/keys/ipsw/iPhone5,2/10B329`, decrypts and unpacks it on the
XR, then starts the guest. A manually supplied `.tar` archive remains supported
for offline import.

The app keeps the extracted guest root read-only and its guest data writable
inside app storage; native iOS 18.7.12 remains the boot OS, and no XR6 volumes
are needed for this route.

Limits:

- The CPU is still software-translated; performance and instruction coverage
  depend on PortQuarry.
- PortQuarry's existing hardware shims target iPhone 4-era peripherals; the
  iPhone 5 6.1.3 userland may call different drivers or frameworks.
- The patched build, the imported archive, and SpringBoard on the XR are not
  yet validated on device.
- No SEP-backed iOS 6 keybag, activation, baseband, or telephony is promised.

## Boot-kit route boundary

The XR6 boot kit keeps a native XR 18.7.12 kernel and asks a future boot-time
compatibility host inside the maintenance/installed environment to run the
32-bit userland. Its contract:

1. `XR6-System` (read-only APFS) contains the original 6.1.3 root copied from
   the iPhone 5 `OS.dmg` by `xr6_fastcopy`.
2. `XR6-Data` (read-write APFS) starts from the source `/private/var` template
   plus generic bootstrap directories; it never copies another device's
   activation, persona, keybag, or user-session files.
3. `--runtime-dir` can add the 64-bit host and launchd plist into
   `XR6-System` with per-file SHA-256 and ownership/mode checks.
4. The maintenance ramdisk supplies USB SSH and `xr6_tools`/`xr6_fastcopy`;
   it is not itself the final desktop.
5. A device ticket must match the current pwned-DFU ApNonce and XR target.

The boot-time host is not included in the PortQuarry route; that route is the
immediate A12 userland host.

## Signing and verification

- `ramdisk` optionally merges Dropbear, `xr6_fastcopy`, `xr6_tools`, and the
  payload shell CDHashes into a stock TrustCache v1 or v2 and packs it with
  `ipsw`; readback is verified with `img4`.
- `candidate` embeds the XR IM4M into each ticketed IMG4 container with
  `img4` and verifies the embedded ticket and payload by extraction.
- `boot --execute` checks the live CPID/BDID/ECID, pwn marker, and ApNonce
  before uploading images.
- Activation remains external; Apple's server validation is not bypassed.
