"""USB SSH transport to a booted XR maintenance ramdisk."""
from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from .env_check import _which


def build_ssh_options(key: Path, port: int = 2223) -> list[str]:
    return [
        "-F", "/dev/null", "-T",
        "-c", "aes128-ctr", "-o", "Compression=no",
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
        "-i", str(key), "-p", str(port), "root@127.0.0.1",
    ]


def select_usb_device(timeout: int = 90) -> str:
    """Select the sole USB-connected device after the maintenance RAM boot."""
    tool = _which("idevice_id")
    if tool == "not found":
        raise FileNotFoundError("idevice_id is missing; install libimobiledevice")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = subprocess.run([tool, "-l"], capture_output=True, text=True, timeout=8)
        if result.returncode == 0:
            devices = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            if len(devices) > 1:
                raise ValueError(f"Multiple USB devices are connected: {devices}")
            if len(devices) == 1:
                return devices[0]
        time.sleep(2)
    raise TimeoutError("No USB mux device appeared after maintenance boot; check ramdisk UART output")


class USBRemote:
    """iproxied root SSH channel to the maintenance environment."""

    def __init__(self, key: Path, port: int = 2223, *, udid: str | None = None,
                 timeout: int = 60):
        key = Path(key).expanduser().resolve()
        if not key.is_file():
            raise FileNotFoundError(key)
        if udid is not None and (not udid or any(ch.isspace() for ch in udid)):
            raise ValueError("Invalid explicit USB device UDID")
        self.key = key
        self.port = port
        self.udid = udid
        self.timeout = timeout
        self.options = build_ssh_options(key, port)
        self.proxy: subprocess.Popen | None = None
        self.ssh = shutil.which("ssh")
        if not self.ssh:
            raise FileNotFoundError("ssh not found")

    def __enter__(self):
        iproxy = shutil.which("iproxy")
        if not iproxy:
            raise FileNotFoundError("iproxy not found; install libusbmuxd")
        udid = self.udid or select_usb_device(timeout=self.timeout)
        self.proxy = subprocess.Popen([iproxy, "-u", udid, f"{self.port}:22"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        last_error = "no SSH response"
        try:
            for _ in range(30):
                try:
                    probe = subprocess.run([self.ssh, *self.options, "echo XR6_SSH_READY"],
                                           capture_output=True, text=True, timeout=12)
                except subprocess.TimeoutExpired:
                    last_error = "SSH connection attempt timed out"
                    continue
                if probe.returncode == 0 and "XR6_SSH_READY" in probe.stdout:
                    return self
                last_error = probe.stderr.strip() or f"SSH exit code {probe.returncode}"
                if self.proxy.poll() is not None:
                    break
                time.sleep(1)
            raise TimeoutError(f"Maintenance USB SSH unavailable for {udid}: {last_error}")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_exc):
        if self.proxy is not None:
            self.proxy.terminate()
            try:
                self.proxy.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proxy.kill()
                self.proxy.wait()
            self.proxy = None

    def run_bytes(self, command: str, data: bytes | None = None, timeout: int = 60) -> bytes:
        process = subprocess.run([self.ssh, *self.options, command], input=data,
                                 capture_output=True, timeout=timeout)
        if process.returncode:
            raise RuntimeError(f"Maintenance command failed ({process.returncode}): {command}\n"
                               + process.stderr.decode(errors="replace"))
        return process.stdout

    def run(self, command: str, data: bytes | None = None, timeout: int = 60) -> str:
        return self.run_bytes(command, data, timeout).decode(errors="replace")

    def run_file(self, command: str, source: Path, *, timeout: int = 600) -> str:
        """Stream a local regular file to an SSH command's stdin."""
        with Path(source).open("rb") as stream:
            process = subprocess.run([self.ssh, *self.options, command], stdin=stream,
                                     capture_output=True, timeout=timeout)
        if process.returncode:
            raise RuntimeError(f"USB SSH file transfer failed ({process.returncode}): {command}\n"
                               + process.stderr.decode(errors="replace"))
        return process.stdout.decode(errors="replace")
