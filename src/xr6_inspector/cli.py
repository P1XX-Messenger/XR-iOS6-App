"""Command-line interface for XR-iOS6.

Runs offline verification, extraction, inventory, planning, ramdisk repacking,
candidate assembly, and guarded pwned-DFU boot transport for the iPhone XR
iOS 6.1.3 compatibility port.
"""
from __future__ import annotations

import argparse
import logging
import shlex
import subprocess
import sys
import zipfile
from pathlib import Path

from . import (boot_candidate, boot_transport, compat_plan, device_check,
               firmware_audit, image_extract, kernelcache, portquarry,
               ramdisk, ssh_remote, system_deploy, ticket_fetch, ticket_meta,
               tool_build, userland_inventory, volume_check, volume_plan,
               workflow)
from .config import TARGETS, active_config, load, save, settings
from .env_check import _which, check
from .logging_utils import setup

MENU = """
  iOS 6.1.3 for iPhone XR (N841AP)  ·  Interactive CLI
  M  Make Custom · Verify IPSWs, extract inputs, and write plans
  E  Extract     · iOS 6.1.3 root and XR 18.7.12 boot inputs
  C  Candidate   · Assemble an offline boot candidate
  B  Boot        · Validate or upload a boot candidate
  T  Fetch Ticket · Request an XR 18.7.12 ticket for the DFU nonce
  1  Check environment and disk space
  2  Configure workspace and two official IPSWs
  8  Verify local IPSWs
  U  Inventory Userland · Scan a mounted iOS 6.1.3 root
  P  Compatibility Plan · Show open port work and observations
  V  Volume Plan · Size XR6-System and XR6-Data
  R  Ramdisk     · Repack an SSH maintenance ramdisk
  D  Device      · Read-only XR 18.7.12 identity check
  9  Build Tools · Compile the arm64 maintenance helpers
  K  Kernel Patch · Patch and repack the XR 18.7.12 KernelCache
  5  Populate Volumes · Create and fill XR6-System and XR6-Data
  A  Runtime App · Patch and build the PortQuarry host IPA
  G  Guest Archive · Pack a mounted iOS 6.1.3 root for the runtime
  J  Runtime Patch · Apply the reviewed iPhone 5 6.1.3 patches to PortQuarry
  0  Exit
"""

ACTIONS = (
    "menu", "configure", "env", "verify", "extract", "userland", "compat",
    "volumes", "ramdisk", "candidate", "boot", "fetch-ticket", "device", "full",
    "build-tools", "patch-kernel", "populate-volumes", "runtime-patch",
    "guest-archive", "runtime-app",
)
MENU_ACTIONS = {
    "m": "full", "e": "extract", "c": "candidate", "b": "boot", "t": "fetch-ticket",
    "1": "env", "2": "configure", "8": "verify", "u": "userland", "p": "compat",
    "v": "volumes", "r": "ramdisk", "d": "device", "9": "build-tools",
    "k": "patch-kernel", "5": "populate-volumes", "a": "runtime-app",
    "g": "guest-archive", "j": "runtime-patch",
}


def ask_path(title: str, default: Path | None = None) -> Path:
    value = input(f"{title}" + (f" [{default}]" if default else "") + " > ").strip()
    if not value:
        if default:
            return Path(default).expanduser().resolve()
        raise ValueError("Path cannot be empty")
    if value.startswith(("'", '"')) or "\\" in value:
        parts = shlex.split(value)
        if len(parts) != 1:
            raise ValueError("Enter one path at a time")
        value = parts[0]
    return Path(value).expanduser().resolve()


def ask_yes(prompt: str) -> bool:
    return input(f"{prompt} [y/N] > ").strip().lower() in ("y", "yes")


def menu_tool_path(name: str, path: Path) -> Path:
    if path.is_file():
        print(f"{name}: {path}")
        return path
    selected = ask_path(f"Path to {name} executable")
    if not selected.is_file():
        raise FileNotFoundError(f"{name} not found: {selected}")
    return selected


def _tool(explicit: Path | None, name: str, *, required: bool = True) -> Path | None:
    if explicit is not None:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"{name} executable not found: {path}")
        return path
    found = _which(name)
    if found == "not found":
        if required:
            raise FileNotFoundError(f"{name} executable not found; install it or pass --{name}-tool")
        return None
    return Path(found)


def _cfg(required: bool = True) -> dict:
    cfg = settings(active_config())
    if required and not cfg:
        raise ValueError("Configure the two official IPSWs first (menu option 2)")
    return cfg


def _log(cfg: dict) -> logging.Logger:
    return setup(Path(cfg["workspace"]) / "xr6-inspector")


def _ssh_key(cfg: dict, explicit: Path | None) -> Path:
    if explicit is not None:
        key = Path(explicit).expanduser().resolve()
        if not key.is_file():
            raise FileNotFoundError(key)
        return key
    candidates = [
        Path(cfg["workspace"]) / "xr6-inspector/private/maintenance_rsa",
        Path.home() / ".ssh/id_rsa",
    ]
    for key in candidates:
        if key.is_file():
            return key
    raise ValueError("Provide --ssh-key for maintenance USB SSH")


def _expected_ecid(args, root: Path) -> int:
    if args.ecid is not None:
        return args.ecid
    candidates = []
    if args.ticket is not None:
        candidates.append(Path(args.ticket).expanduser())
    tickets = root / "private-tickets"
    if tickets.is_dir():
        candidates.extend(sorted(tickets.rglob("ticket.im4m")))
    ecids = set()
    for path in candidates:
        if path.is_file():
            ecids.add(ticket_meta.inspect_ticket(path)["ECID"])
    if len(ecids) == 1:
        return ecids.pop()
    if not ecids:
        raise ValueError("Provide --ecid, --ticket, or fetch a ticket first")
    raise ValueError(f"Multiple ticket ECIDs were found: {sorted(ecids)}; specify --ecid")


def configure(config_path: Path, source: Path) -> None:
    try:
        previous = settings(config_path)
    except ValueError:
        previous = {}
    defaults = {**firmware_audit.discover(source.expanduser()), **previous}
    while True:
        folder = ask_path("Workspace directory (not an executable)",
                          Path(defaults["workspace"]) if defaults.get("workspace") else None)
        if folder.exists() and not folder.is_dir():
            print(f"Please select a directory, not a file: {folder}")
            continue
        if not folder.parent.is_dir():
            print(f"Parent directory does not exist: {folder.parent}")
            continue
        break
    config = dict(previous)
    config["workspace"] = str(folder)
    for key, (name, version, build, _ids) in TARGETS.items():
        while True:
            default = Path(defaults[key]) if defaults.get(key) else None
            path = ask_path(f"{name} {version} ({build})", default)
            try:
                if not path.is_file() or path.suffix.lower() != ".ipsw":
                    raise ValueError("Select a local .ipsw file")
                if firmware_audit.inventory(path)["role"] != key:
                    raise ValueError("Firmware model does not match this prompt")
            except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
                print(f"Try again: {exc}")
                continue
            config[key] = str(path)
            break
    Path(config["workspace"]).joinpath("xr6-inspector").mkdir(parents=True, exist_ok=True)
    save(config_path, config)
    print(f"Configuration saved to {config_path}")


def dispatch(args, menu: bool = False) -> int:
    action = args.action
    if action == "configure":
        configure(active_config(), (args.source or Path.cwd()).expanduser())
        return 0
    if action == "env":
        cfg = settings(active_config())
        folder = Path(cfg["workspace"]) if cfg else Path.cwd()
        for key, value in check(folder).items():
            print(f"{key:14} {value}")
        return 0
    if action == "verify":
        cfg = _cfg()
        log = _log(cfg)
        report = firmware_audit.audit(cfg, log, full=args.full, force=args.force)
        for key, item in report.items():
            line = (f"{key}: {item['version']} ({item['build']}) role={item['role']} "
                    f"entries={len(item['entries'])}")
            if args.full:
                line += f" sha256={item.get('sha256')} crc_ok={item.get('crc_ok')}"
            print(line)
        return 0
    if action == "extract":
        cfg = _cfg()
        log = _log(cfg)
        img4 = _tool(args.img4_tool, "img4")
        ipsw_tool = _tool(args.ipsw_tool, "ipsw", required=False)
        summary = workflow.extract_inputs(cfg, log, ipsw_tool=ipsw_tool, img4_tool=img4,
                                           force=args.force)
        print(f"Extracted root image: {summary['root']['output']} "
              f"({summary['root']['bytes']} bytes)")
        print(f"Extracted {len(summary['baseline']['components'])} XR boot components; "
              f"optional missing: {[item['key'] for item in summary['baseline']['missing_optional']]}")
        return 0
    if action == "userland":
        cfg = _cfg()
        root_dir = args.root
        if root_dir is None and menu:
            root_dir = ask_path("Mounted iOS 6.1.3 root directory")
        if root_dir is None:
            raise ValueError("Specify --root for the mounted iOS 6.1.3 root")
        report = userland_inventory.scan(root_dir)
        output = args.output or Path(cfg["workspace"]) / "xr6-inspector/userland-inventory.json"
        output = Path(output).expanduser().resolve()
        save(output, report)
        mach_o = report["mach_o"]
        print(f"Scanned {report['files_scanned']} files: {mach_o['total']} Mach-O, "
              f"{mach_o['bits_32']} 32-bit, {mach_o['bits_64']} 64-bit, "
              f"{mach_o['fat']} fat, {mach_o['invalid']} invalid")
        print(f"Architectures: {report['architectures']}")
        print(f"SpringBoard={report['springboard_present']} launchd={report['launchd_present']} "
              f"dyld={report['dyld_present']} libSystem={report['libsystem_present']}")
        for warning in report["warnings"]:
            print(f"Warning: {warning}")
        print(f"Report saved to {output}")
        return 0
    if action == "compat":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        inventory_path = args.inventory or root / "userland-inventory.json"
        inventory = load(inventory_path) if inventory_path.is_file() else None
        report_path = Path(args.output or root / "compat-plan.json").expanduser().resolve()
        report = compat_plan.generate(inventory, report_path)
        for observation in report["observations"]:
            print(observation)
        print(f"Runtime-provided items: {', '.join(report['runtime_provided_ids'])}")
        print(f"Open work items: {', '.join(report['open_task_ids'])}")
        print(f"Hardware verified: {report['readiness']['hardware_boot_verified']}. "
              f"Report: {report_path}")
        return 0
    if action == "volumes":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        root_image = args.root_image or root / "stock-root/phone5/OS.dmg"
        report_path = Path(args.output or root / "volume-plan.json").expanduser().resolve()
        report = volume_plan.plan_volumes(
            cfg, Path(root_image), report_path, data_bytes=args.data_bytes,
            system_bytes=args.system_bytes, board=args.board)
        for name, item in report["volumes"].items():
            print(f"{name}: {item['bytes']} bytes ({item['role']}, "
                  f"estimated={item['estimated']}, filesystem={item['filesystem']})")
        print(f"Total planned: {report['total_planned_bytes']} bytes; source image verified "
              f"against the iPhone 5 manifest.")
        print(f"Read-only plan; device layout and free space are not verified. "
              f"Report: {report_path}")
        return 0
    if action == "ramdisk":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        ramdisk_raw = args.ramdisk_raw or root / "stock-boot-inputs/xr/RestoreRamDisk.dmg"
        ssh_payload = args.ssh_payload
        authorized = args.authorized_key
        if ssh_payload is None and menu:
            ssh_payload = ask_path("arm64 SSH payload tar.gz")
        if authorized is None and menu:
            authorized = ask_path("SSH public key")
        if ssh_payload is None or authorized is None:
            raise ValueError("Specify --ssh-payload and --authorized-key")
        ipsw_tool = _tool(args.ipsw_tool, "ipsw")
        img4_tool = _tool(args.img4_tool, "img4")
        output = Path(args.output or root / "ramdisk").expanduser().resolve()
        stock_tc = args.stock_trustcache
        if menu and stock_tc is None and ask_yes(
                "Merge Dropbear CDHashes into a stock RestoreTrustCache now?"):
            stock_tc = ask_path("Stock RestoreTrustCache.bin")
        tools_dir = args.tools_dir or (root / "tools" if (root / "tools").is_dir() else None)
        result = ramdisk.build(
            Path(ramdisk_raw), Path(ssh_payload), Path(authorized), output,
            ipsw_tool, img4_tool,
            stock_trustcache=Path(stock_tc) if stock_tc else None,
            trustcache_version=args.trustcache_version,
            codesign_tool=args.codesign_tool,
            tools_dir=Path(tools_dir) if tools_dir else None,
            force=args.force)
        print(f"Ramdisk built: {len(result['injected'])} injected entries, "
              f"{len(result['removed_autostart_jobs'])} autostart jobs replaced, "
              f"tools={result.get('tools_injected', [])}, "
              f"trustcache_updated={result['trustcache_updated']}, reused={result['reused']}")
        if not result["trustcache_updated"]:
            print("Note: no stock TrustCache merge was performed; Dropbear may be untrusted by AMFI.")
        print(f"Output: {output}")
        return 0
    if action == "candidate":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        profile = args.profile
        stock_dir = Path(args.stock_dir or root / "stock-boot-inputs/xr")
        output_dir = Path(args.output or root / f"boot-candidate-{profile}").expanduser().resolve()
        overrides = args.overrides
        if overrides is None:
            default = root / "ramdisk"
            overrides = default if default.is_dir() else None
        img4_tool = _tool(args.img4_tool, "img4")
        ticket = args.ticket
        fetch_now = args.fetch_ticket
        if menu and ticket is None and not fetch_now:
            fetch_now = ask_yes("Fetch a fresh XR 18.7.12 ticket for the current pwned DFU nonce?")
        if fetch_now:
            irecovery = _tool(args.irecovery_tool, "irecovery")
            tsschecker = _tool(args.tsschecker, "tsschecker")
            fresh = ticket_fetch.fetch(cfg, irecovery, tsschecker,
                                       root / "private-tickets", force=args.force)
            ticket = Path(fresh["ticket"])
            print(f"Ticket: {ticket} (reused={fresh['reused']})")
        result = boot_candidate.build_candidate(
            Path(stock_dir), output_dir, img4_tool, profile=profile,
            ticket=Path(ticket) if ticket is not None else None,
            overrides_dir=Path(overrides) if overrides is not None else None,
            force=args.force)
        print(f"Boot candidate ({profile}) "
              f"{'ticketed' if result['ticketed'] else 'unticketed; a ticket is required before boot'}: "
              f"{len(result['files'])} root files, sequence={result['sequence']}, "
              f"reused={result['reused']}")
        print(f"Output: {output_dir}")
        return 0
    if action == "fetch-ticket":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        irecovery = _tool(args.irecovery_tool, "irecovery")
        tsschecker = _tool(args.tsschecker, "tsschecker")
        result = ticket_fetch.fetch(cfg, irecovery, tsschecker,
                                    root / "private-tickets", force=args.force)
        print(f"Current XR ticket saved locally: {result['ticket']} "
              f"(ECID {result['ecid']}, reused={result['reused']})")
        return 0
    if action == "device":
        result = device_check.inspect()
        cfg = settings(active_config())
        if cfg:
            save(Path(cfg["workspace"]) / "xr6-inspector/device-baseline.json", result)
        for key, value in result.items():
            print(f"{key:14} {value}")
        if not result["ready"]:
            raise ValueError(result["reason"])
        return 0
    if action == "boot":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        profile = args.profile
        candidate = args.candidate or root / f"boot-candidate-{profile}"
        candidate = Path(candidate).expanduser().resolve()
        if candidate.name == "candidate.json":
            candidate = candidate.parent
        do_exec = args.execute or (
            menu and ask_yes(f"Execute the {profile} boot candidate on the XR in pwned DFU?"))
        loader = (Path(args.loader) if args.loader
                  else Path(_which("usbliter8ctl")))
        irecovery = (Path(args.irecovery_tool) if args.irecovery_tool
                     else Path(_which("irecovery")))
        boot_fn = (boot_transport.boot_maintenance if profile == "maintenance"
                   else boot_transport.boot_disk)
        result = boot_fn(candidate, loader, irecovery, execute=do_exec,
                         observe_seconds=args.observe_seconds)
        if result.get("dry_run"):
            print(f"Dry run passed for {profile} candidate {candidate}: "
                  f"target ECID {result['target']['ECID']:016X}, "
                  f"ticket {result['ticket_sha256'][:16]}..., sequence={result['sequence']}")
        else:
            print(f"Boot images uploaded; boot_result={result['boot_result']}. "
                  f"Check the device console.")
        return 0
    if action == "build-tools":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        output = Path(args.output or root / "tools").expanduser().resolve()
        result = tool_build.build_tools(None, output, force=args.force)
        print(f"Built {len(result['files'])} arm64 maintenance tools in {output} "
              f"(reused={result['reused']})")
        return 0
    if action == "patch-kernel":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        kernel_im4p = Path(args.kernel_im4p or root / "stock-boot-inputs/xr/KernelCache.im4p")
        recipe = Path(args.recipe or kernelcache.DEFAULT_RECIPE)
        output = Path(args.output or root / "ramdisk").expanduser().resolve()
        img4 = _tool(args.img4_tool, "img4")
        ipsw_tool = _tool(args.ipsw_tool, "ipsw")
        result = kernelcache.patch_im4p(
            kernel_im4p, output, recipe, img4, ipsw_tool,
            groups=args.group, force=args.force)
        report = result["report"]
        print(f"Kernel patched: applied={len(report['patches_applied'])}, "
              f"skipped={len(report['patches_skipped'])}; "
              f"output={output / 'KernelCache.im4p'} reused={result['reused']}")
        for item in report["patches_skipped"]:
            print(f"  skipped {item['id']}: {item['reason']}")
        return 0
    if action == "populate-volumes":
        cfg = _cfg()
        root = Path(cfg["workspace"]) / "xr6-inspector"
        root_image = Path(args.root_image or root / "stock-root/phone5/OS.dmg")
        if menu and not args.execute and ask_yes(
                "Create/populate XR6-System and XR6-Data over maintenance USB SSH?"):
            args.execute = True
        if not args.execute:
            plan = system_deploy.plan(cfg, root_image)
            print(f"Dry run: would create/populate {plan['planned_volumes']} from "
                  f"{plan['root_image']['path']}; run with --execute over maintenance USB SSH.")
            return 0
        key = _ssh_key(cfg, args.ssh_key)
        ecid = _expected_ecid(args, root)
        with ssh_remote.USBRemote(key, udid=args.udid) as remote:
            result = system_deploy.populate(
                cfg, remote, ecid, root_image=root_image, execute=True,
                runtime_dir=args.runtime_dir, force=args.force)
        save(root / "system-deploy.json", result)
        print(f"Volumes populated: created={result['created']}, completed={result['completed']}, "
              f"data_seeded={result['data_seeded']}, "
              f"runtime_files={len(result.get('runtime_overlay', []))}, reused={result['reused']}")
        print(f"Native volumes preserved. Report: {root / 'system-deploy.json'}")
        return 0
    if action == "runtime-patch":
        checkout = Path(args.checkout or
                        Path(__file__).resolve().parents[2] / "runtime/portquarry"
                        ).expanduser().resolve()
        result = portquarry.apply_patches(checkout, force=args.force)
        print(f"PortQuarry patched for 6.1.3: applied={result['applied']}, "
              f"already={result['already_applied']}, reused={result.get('reused', False)}")
        return 0
    if action == "guest-archive":
        if args.root is None and menu:
            args.root = ask_path("Mounted iOS 6.1.3 root directory")
        if args.root is None:
            raise ValueError("Specify --root pointing at a mounted iOS 6.1.3 root")
        cfg = settings(active_config())
        default = (Path(cfg["workspace"]) / "xr6-inspector/ios6-root.tar"
                   if cfg else Path.cwd() / "ios6-root.tar")
        output = Path(args.output or default).expanduser().resolve()
        result = portquarry.pack_guest_archive(args.root, output, force=args.force)
        print(f"Guest archive ready: {output} ({result['entries']} entries, "
              f"{result['bytes']} bytes)")
        return 0
    if action == "runtime-app":
        checkout = Path(args.checkout or
                        Path(__file__).resolve().parents[2] / "runtime/portquarry"
                        ).expanduser().resolve()
        result = portquarry.build_ios_app(checkout)
        print(f"PortQuarry XR6 IPA built: {result['ipa']} ({result['bytes']} bytes); "
              f"sign and sideload it on the XR.")
        return 0
    if action == "full":
        cfg = _cfg()
        log = _log(cfg)
        img4 = _tool(args.img4_tool, "img4")
        ipsw_tool = _tool(args.ipsw_tool, "ipsw", required=False)
        summary = workflow.full(cfg, log, ipsw_tool=ipsw_tool, img4_tool=img4,
                                force=args.force, data_bytes=args.data_bytes,
                                system_bytes=args.system_bytes)
        print(f"Offline full workflow passed: IPSWs={summary['verified_roles']}, "
              f"root={summary['root_image']}")
        print(f"Baseline components={summary['baseline']}, optional missing="
              f"{[item['key'] for item in summary['missing_optional']]}")
        planned = {name: item["bytes"] for name, item in summary["volumes"]["volumes"].items()}
        print(f"Planned volumes={planned}")
        print("No device writes were performed. Hardware boot remains unverified; "
              "see docs/VALIDATION.md.")
        return 0
    raise ValueError(f"Unsupported action: {action}")

def interactive(args) -> int:
    while True:
        print(MENU)
        choice = input("Select > ").strip().lower()
        if choice == "0":
            return 0
        if choice not in MENU_ACTIONS:
            print("Choose M, E, C, B, T, 1, 2, 8, U, P, V, R, D, 9, K, 5, A, G, J, or 0")
            continue
        namespace = argparse.Namespace(**vars(args))
        namespace.action = MENU_ACTIONS[choice]
        if namespace.action == "verify" and not args.full:
            namespace.full = ask_yes("Compute SHA-256 and verify ZIP CRC for both IPSWs?")
        try:
            dispatch(namespace, menu=True)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError,
                zipfile.BadZipFile) as exc:
            print(f"Error: {exc}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="iOS 6.1.3 for iPhone XR (N841AP) CLI")
    parser.add_argument("action", nargs="?", default="menu", choices=ACTIONS)
    parser.add_argument("--firmware-dir", "--source", dest="source", type=Path,
                        help="Directory containing the two official IPSWs")
    parser.add_argument("--root", type=Path, help="Mounted iOS 6.1.3 root for userland inventory")
    parser.add_argument("--inventory", type=Path, help="Existing userland-inventory.json")
    parser.add_argument("--root-image", type=Path, help="Extracted iOS 6.1.3 OS.dmg")
    parser.add_argument("--data-bytes", type=int, default=volume_plan.DEFAULT_DATA_BYTES,
                        help="Planned XR6-Data size in bytes (default 4 GiB)")
    parser.add_argument("--system-bytes", type=int, help="Explicit XR6-System size in bytes")
    parser.add_argument("--board", choices=["n41ap", "n42ap"], help="iPhone 5 board for root digest")
    parser.add_argument("--profile", choices=boot_candidate.PROFILES, default="maintenance",
                        help="Boot candidate profile")
    parser.add_argument("--candidate", type=Path, help="Boot candidate directory or candidate.json")
    parser.add_argument("--stock-dir", type=Path, help="Extracted XR 18.7.12 boot input directory")
    parser.add_argument("--overrides", type=Path, help="Directory with override .im4p boot inputs")
    parser.add_argument("--ticket", type=Path, help="Local XR IM4M ticket for the current nonce")
    parser.add_argument("--fetch-ticket", action="store_true",
                        help="Request a fresh XR 18.7.12 ticket from pwned DFU")
    parser.add_argument("--ramdisk-raw", type=Path, help="Stock RestoreRamDisk.dmg for ramdisk")
    parser.add_argument("--ssh-payload", type=Path, help="arm64 SSH payload tar.gz")
    parser.add_argument("--authorized-key", type=Path, help="SSH public key to authorize")
    parser.add_argument("--tools-dir", type=Path, help="Directory with xr6_fastcopy and xr6_tools")
    parser.add_argument("--stock-trustcache", type=Path, help="Stock RestoreTrustCache.bin to merge")
    parser.add_argument("--trustcache-version", type=int, choices=[1, 2], default=2,
                        help="Stock RestoreTrustCache format version")
    parser.add_argument("--codesign-tool", type=Path, help="codesign executable for CDHashes")
    parser.add_argument("--loader", type=Path, help="usbliter8ctl executable")
    parser.add_argument("--kernel-im4p", type=Path, help="XR KernelCache.im4p to patch")
    parser.add_argument("--recipe", type=Path, help="Kernel patch recipe JSON")
    parser.add_argument("--group", action="append", help="Kernel patch group; repeatable or 'all'")
    parser.add_argument("--checkout", type=Path, help="PortQuarry source checkout")
    parser.add_argument("--ssh-key", type=Path, help="Private SSH key for maintenance SSH")
    parser.add_argument("--udid", type=str, help="Explicit USB device UDID")
    parser.add_argument("--ecid", type=lambda value: int(value, 0), help="Expected XR ECID")
    parser.add_argument("--runtime-dir", type=Path, help="Files to inject into XR6-System")
    parser.add_argument("--observe-seconds", type=int, default=90,
                        help="Wait after uploading boot images before returning")
    parser.add_argument("--ipsw-tool", type=Path, help="Local ipsw executable")
    parser.add_argument("--img4-tool", type=Path, help="Local img4 executable")
    parser.add_argument("--irecovery-tool", type=Path, help="Local irecovery executable")
    parser.add_argument("--tsschecker", type=Path, help="Local tsschecker executable")
    parser.add_argument("--output", type=Path, help="Report or output directory")
    parser.add_argument("--force", action="store_true", help="Ignore cached reports")
    parser.add_argument("--full", action="store_true", help="Verify SHA-256 and ZIP CRC")
    parser.add_argument("--execute", action="store_true",
                        help="Perform device writes or boot; default is dry-run")
    args = parser.parse_args(argv)
    try:
        if args.action == "menu":
            return interactive(args)
        return dispatch(args, menu=False)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError,
            zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
