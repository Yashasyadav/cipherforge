import os
import platform
import re
import secrets
import shutil
import subprocess
from typing import Any, Callable, Optional


WINDOWS_DEVICE_PATTERN = re.compile(r"^(?:\\\\\.\\PHYSICALDRIVE\d+|PhysicalDrive\d+)$", re.IGNORECASE)
LINUX_DEVICE_PATTERN = re.compile(r"^/dev/(?:sd[a-z]+|nvme\d+n\d+)$")


class SecurityCheckError(Exception):
    """Base exception for CipherForge security guardrails."""


class DestructiveOperationAborted(SecurityCheckError):
    """Raised when a destructive action is not confirmed."""


class InvalidDevicePath(SecurityCheckError):
    """Raised when a device path fails validation."""


class ProtectedTargetError(SecurityCheckError):
    """Raised when an operation targets a protected path or disk."""


def secure_random_bytes(length: int) -> bytes:
    if length <= 0:
        raise ValueError("length must be greater than zero")
    return secrets.token_bytes(length)


def secure_random_string(length: int = 32, alphabet: str = "abcdefghijklmnopqrstuvwxyz0123456789") -> str:
    if length <= 0:
        raise ValueError("length must be greater than zero")
    if not alphabet:
        raise ValueError("alphabet must not be empty")
    return "".join(secrets.choice(alphabet) for _ in range(length))


def cleanup_memory(*buffers: Any) -> None:
    for buffer in buffers:
        if buffer is None:
            continue
        if isinstance(buffer, bytearray):
            for index in range(len(buffer)):
                buffer[index] = 0
        elif isinstance(buffer, memoryview) and not buffer.readonly:
            buffer[:] = b"\x00" * len(buffer)
        elif isinstance(buffer, list):
            for index in range(len(buffer)):
                buffer[index] = 0
        elif isinstance(buffer, dict):
            for key in list(buffer.keys()):
                buffer[key] = None
        elif isinstance(buffer, set):
            buffer.clear()
        elif hasattr(buffer, "clear") and callable(buffer.clear):
            try:
                buffer.clear()
            except Exception:
                continue


def validate_target_path(path: str, allow_files: bool = True, allow_directories: bool = True) -> str:
    if not path:
        raise ValueError("A target path is required")
    normalized = os.path.abspath(path)
    if not os.path.exists(normalized):
        raise FileNotFoundError(f"Target path does not exist: {normalized}")
    if os.path.isfile(normalized) and not allow_files:
        raise ProtectedTargetError(f"File targets are not allowed: {normalized}")
    if os.path.isdir(normalized) and not allow_directories:
        raise ProtectedTargetError(f"Directory targets are not allowed: {normalized}")
    return normalized


def validate_device_path(device: str) -> str:
    if not device:
        raise InvalidDevicePath("Device path is required")

    normalized = device.strip()
    if platform.system() == "Windows":
        if not WINDOWS_DEVICE_PATTERN.match(normalized):
            raise InvalidDevicePath(f"Unsupported Windows device path: {device}")
        if not normalized.upper().startswith("\\\\.\\"):
            normalized = f"\\\\.\\{normalized}"
        return normalized.upper()

    if not LINUX_DEVICE_PATTERN.match(normalized):
        raise InvalidDevicePath(f"Unsupported Linux device path: {device}")
    return normalized


def get_current_os_disk() -> str:
    if platform.system() == "Windows":
        return _get_windows_os_disk()
    return _get_linux_os_disk()


def is_system_drive(device: str) -> bool:
    try:
        normalized = validate_device_path(device)
    except InvalidDevicePath:
        return False
    return normalized == get_current_os_disk()


def prevent_system_drive_wipe(device: str) -> str:
    normalized = validate_device_path(device)
    if is_system_drive(normalized):
        raise ProtectedTargetError(f"Refusing to wipe the currently running OS disk: {normalized}")
    return normalized


def validate_safe_delete_path(path: str) -> str:
    normalized = validate_target_path(path)
    protected = {
        os.path.abspath(os.sep),
        os.path.abspath(os.environ.get("SystemDrive", "C:\\")),
        os.path.abspath(os.path.expanduser("~")),
    }
    if normalized in protected:
        raise ProtectedTargetError(f"Refusing destructive operation against protected path: {normalized}")
    return normalized


def confirm_destructive_operation(
    target: str,
    operation: str = "wipe",
    confirm_cb: Optional[Callable[[str], bool]] = None,
) -> bool:
    prompt = f"Confirm destructive {operation} for {target}"
    if confirm_cb:
        confirmed = bool(confirm_cb(prompt))
    else:
        response = input(f"{prompt} [yes/NO]: ").strip().lower()
        confirmed = response == "yes"
    if not confirmed:
        raise DestructiveOperationAborted(f"User aborted destructive {operation} for {target}")
    return True


def run_with_exception_logging(func: Callable[..., Any], *args: Any, on_error: Optional[Callable[[Exception], None]] = None, **kwargs: Any) -> Any:
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        if on_error:
            on_error(exc)
        raise


def _get_linux_os_disk() -> str:
    if shutil.which("findmnt"):
        outcome = subprocess.run(["findmnt", "-n", "-o", "SOURCE", "/"], capture_output=True, text=True, timeout=15, check=False)
        source = outcome.stdout.strip()
        if source:
            return re.sub(r"p?\d+$", "", source)
    return "/dev/sda"


def _get_windows_os_disk() -> str:
    if not shutil.which("wmic"):
        return "\\\\.\\PHYSICALDRIVE0"

    os_drive = os.environ.get("SystemDrive", "C:").rstrip("\\")
    logical = subprocess.run(
        ["wmic", "path", "Win32_LogicalDiskToPartition", "get", "Antecedent,Dependent"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    for line in logical.stdout.splitlines():
        if f'DeviceID="{os_drive}"' in line:
            match = re.search(r"Disk #(?P<disk>\d+), Partition #(?P<partition>\d+)", line)
            if match:
                return f"\\\\.\\PHYSICALDRIVE{match.group('disk')}"
    return "\\\\.\\PHYSICALDRIVE0"
