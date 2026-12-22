"""Open work items and observations for the iOS 6.1.3 compatibility port."""
from __future__ import annotations

from pathlib import Path

from .config import save

TASKS = (
    {
        "id": "kernel-32bit-abi", "area": "kernel", "status": "runtime-provided",
        "title": "Host the 32-bit userland in userspace; keep the native 64-bit XR kernel",
        "detail": "The A12 has no AArch32 execution state, so 32-bit XNU tasks are not available. "
                  "The native iOS 18.7.12 arm64e kernel stays in place, and the patched PortQuarry "
                  "host translates ARMv7/Thumb-2 userland instructions.",
    },
    {
        "id": "aarch32-el0", "area": "cpu", "status": "runtime-provided",
        "title": "Use software ARMv7 execution because A12 is AArch64-only",
        "detail": "A12 ID_AA64PFR0_EL1 reports AArch64-only; PortQuarry's ARMv7 interpreter "
                  "(with optional JIT via the iOS host) supplies the guest execution state.",
    },
    {
        "id": "dyld-shared-cache", "area": "userland", "status": "runtime-provided",
        "title": "Load the iOS 6.1.3 armv7s dyld shared cache",
        "detail": "The XR6 PortQuarry patch selects dyld_shared_cache_armv7s, accepts the armv7s "
                  "cache magic, and removes the iPhone 4 10A403 cache hash lock.",
    },
    {
        "id": "launchd", "area": "userland", "status": "runtime-provided",
        "title": "Start the 6.1.3 userland session through the compatibility host",
        "detail": "PortQuarry launches the original iOS 6 launchd/SpringBoard processes inside its "
                  "Darwin compatibility layer; the native XR launchd is not replaced.",
    },
    {
        "id": "springboard", "area": "graphics", "status": "runtime-provided",
        "title": "Run 6.1.3 SpringBoard with the 640x1136 iPhone 5 display profile",
        "detail": "The XR6 patch selects the N42AP board profile and 1136-pixel screen height; "
                  "PortQuarry renders the guest window and forwards touch from the XR host.",
    },
    {
        "id": "kexts", "area": "kernel", "status": "runtime-provided",
        "title": "Keep native XR kernel kexts; emulate hardware in the userspace runtime",
        "detail": "No 32-bit iOS 6 kext is loaded into the arm64e XR kernel. PortQuarry supplies "
                  "the guest-facing hardware interfaces from the host process.",
    },
    {
        "id": "root-filesystem", "area": "storage", "status": "offline-ready",
        "title": "Assemble the 6.1.3 root and data layout",
        "detail": "PortQuarry imports the packed 6.1.3 root archive into app storage; for the "
                  "boot kit, system_deploy copies the original root DMG over xr6_fastcopy into "
                  "APFS XR6-System and seeds XR6-Data. Device layout remains unverified.",
    },
    {
        "id": "sep-keybag", "area": "security", "status": "open",
        "title": "Bridge 6.1.3 keybag/activation and user-session behavior to modern SEP",
        "detail": "PortQuarry supplies its own keychain/data-protection compatibility path; a "
                  "genuine SEP-backed iOS 6 keybag and first user session remain open work.",
    },
    {
        "id": "gpu-touch-wallpaper", "area": "graphics", "status": "runtime-provided",
        "title": "Use the runtime's software graphics and host touch",
        "detail": "The XR host supplies touch and renders the guest framebuffer; the 640x1136 "
                  "profile matches iPhone 5. Hardware GPU acceleration on the XR remains to be checked.",
    },
    {
        "id": "activation", "area": "services", "status": "open",
        "title": "Activation and lockdown compatibility",
        "detail": "No activation records are included. The 6.1.3 activation/lockdown path against "
                  "the XR's modern baseband/SEP stack still needs device validation.",
    },
    {
        "id": "baseband", "area": "services", "status": "open",
        "title": "Baseband/telephony compatibility (not required for first desktop bring-up)",
        "detail": "The A12 baseband stack is modern and differs from iOS 6 telephony services.",
    },
)

COMPLETED_OFFLINE = (
    "ipsw-verification",
    "root-and-baseline-extraction",
    "userland-inventory",
    "compatibility-plan",
    "volume-plan",
    "maintenance-ramdisk-repack",
    "maintenance-tools-build",
    "ticketed-candidate-validation",
    "system-deploy",
    "kernel-patch-engine",
    "portquarry-xr6-patches",
    "guest-archive",
)


def generate(inventory: dict | None, report_path: Path) -> dict:
    observations = []
    if inventory is None:
        observations.append("No userland inventory was provided; run "
                            "`userland --root <mounted 6.1.3 root>` first.")
    else:
        mach_o = inventory.get("mach_o") or {}
        observations.append(
            f"Userland scan: {mach_o.get('total', 0)} Mach-O files, "
            f"{mach_o.get('bits_32', 0)} 32-bit, {mach_o.get('bits_64', 0)} 64-bit, "
            f"{mach_o.get('fat', 0)} fat, {len(inventory.get('architectures') or {})} architectures.")
        if inventory.get("arm64_binary_count"):
            observations.append(
                f"{inventory['arm64_binary_count']} ARM64 Mach-O file(s) present; "
                "a stock 6.1.3 root should contain only 32-bit binaries.")
        for field, message in (
                ("springboard_present", "SpringBoard binary is missing from the scanned root."),
                ("launchd_present", "launchd binary is missing from the scanned root."),
                ("dyld_present", "usr/lib/dyld is missing from the scanned root."),
                ("libsystem_present", "libSystem is missing from the scanned root.")):
            if not inventory.get(field):
                observations.append(message)
        version = inventory.get("system_version") or {}
        if version:
            observations.append(
                f"Scanned root reports {version.get('ProductVersion')} "
                f"({version.get('ProductBuildVersion')}).")
    report = {
        "project": "XR-iOS6",
        "goal": "iOS 6.1.3 (10B329) compatibility port for the iPhone XR (iPhone11,8 / N841AP)",
        "design": "Native iOS 18.7.12 system and arm64e XR kernel with the original 6.1.3 "
                  "userland executed by the patched PortQuarry ARMv7/Darwin host",
        "tasks": list(TASKS),
        "completed_offline": list(COMPLETED_OFFLINE),
        "open_task_ids": [task["id"] for task in TASKS if task["status"] == "open"],
        "runtime_provided_ids": [task["id"] for task in TASKS
                                 if task["status"] == "runtime-provided"],
        "observations": observations,
        "readiness": {
            "offline_tooling": True,
            "userland_audited": inventory is not None,
            "runtime_implemented": True,
            "runtime_patched_for_6_1_3": True,
            "runtime_built": False,
            "kernel_compat_verified": False,
            "hardware_boot_verified": False,
            "activation_verified": False,
        },
        "hardware_verified": False,
        "device_tested": False,
    }
    save(report_path, report)
    return report
