import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from cipherforge.system.detect_drives import detect_drives
from cipherforge.utils.logger import OperationLogger


@dataclass
class DiskWipeResult:
    device: str
    algorithm: str
    started_at: float
    completed_at: float = 0.0
    status: str = "PENDING"
    bytes_written: int = 0
    verification: str = "NOT_RUN"
    commands: List[List[str]] = field(default_factory=list)
    device_info: Dict[str, str] = field(default_factory=dict)


class DiskWipeEngine:
    """Enterprise-oriented raw disk wipe engine.

    Supported device patterns:
    Linux: /dev/sda, /dev/sdb, /dev/nvme0n1
    Windows: \\.\PHYSICALDRIVE0, \\.\PHYSICALDRIVE1
    """

    ALGORITHM_PASSES = {
        "gutmann": 35,
        "dod": 3,
        "nist": 1,
    }

    def __init__(
        self,
        progress_cb: Optional[Callable[[float], None]] = None,
        status_cb: Optional[Callable[[str, bool], None]] = None,
        confirm_cb: Optional[Callable[[str, Dict[str, str]], bool]] = None,
    ):
        self.progress_cb = progress_cb
        self.logger = OperationLogger(status_cb)
        self.confirm_cb = confirm_cb

    def _log(self, message: str, is_error: bool = False) -> None:
        self.logger.log(message, is_error)

    def detect_devices(self) -> List[Dict[str, str]]:
        devices = []
        current_os_device = self._get_current_os_device()

        for entry in detect_drives():
            device = entry.get("device", "")
            if self._is_supported_device(device):
                device_info = dict(entry)
                device_info["is_current_os_disk"] = str(device == current_os_device)
                devices.append(device_info)

        self._log(f"Detected {len(devices)} supported wipe targets.")
        return devices

    def wipe_device(self, device: str, method: str) -> DiskWipeResult:
        normalized_method = method.lower().strip()
        if normalized_method not in self.ALGORITHM_PASSES:
            raise ValueError(f"Unsupported wipe method: {method}")

        device_info = self._get_device_info(device)
        self._validate_device(device)
        self._require_confirmation(device, device_info)
        self._log_device_info(device_info)

        result = DiskWipeResult(
            device=device,
            algorithm=normalized_method,
            started_at=time.time(),
            device_info=device_info,
        )
        self._log(f"Starting secure disk wipe on {device} using {normalized_method.upper()}.")

        if platform.system() == "Windows":
            result.commands = self._build_windows_commands(device, normalized_method)
            self._execute_windows_wipe(result)
        else:
            result.commands = self._build_linux_commands(device, normalized_method)
            self._execute_linux_wipe(result)

        result.completed_at = time.time()
        result.status = "SUCCESS"
        result.verification = self.verify_wipe(device)
        self._log(f"Disk wipe completed for {device}. Verification: {result.verification}")
        if self.progress_cb:
            self.progress_cb(100)
        return result

    def verify_wipe(self, device: str) -> str:
        try:
            if platform.system() == "Windows":
                command = ["wmic", "diskdrive", "where", f"DeviceID='{device.replace('\\', '\\\\')}'", "get", "Status,Model,Size", "/format:list"]
                outcome = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
                if outcome.returncode == 0:
                    self._log(f"Verification probe completed for {device} via WMIC.")
                    return "COMMAND_COMPLETED"
                return "COMMAND_FAILED"

            with open(device, "rb", buffering=0) as handle:
                sample = handle.read(4096)
            if not sample:
                return "NO_DATA_READ"
            if all(byte == 0x00 for byte in sample):
                return "ZERO_PATTERN_CONFIRMED"
            return "NON_ZERO_SAMPLE"
        except Exception as exc:
            self._log(f"Verification failed for {device}: {exc}", is_error=True)
            return "VERIFICATION_ERROR"

    def _is_supported_device(self, device: str) -> bool:
        if platform.system() == "Windows":
            return device.upper() in {r"\\.\PHYSICALDRIVE0", r"\\.\PHYSICALDRIVE1"}
        return device in {"/dev/sda", "/dev/sdb", "/dev/nvme0n1"}

    def _get_device_info(self, device: str) -> Dict[str, str]:
        for entry in self.detect_devices():
            if entry.get("device") == device:
                return entry
        return {"device": device, "size": "Unknown", "type": "Unknown", "is_current_os_disk": "Unknown"}

    def _log_device_info(self, device_info: Dict[str, str]) -> None:
        self._log(
            "Preparing device wipe: "
            f"device={device_info.get('device')} | "
            f"size={device_info.get('size')} | "
            f"type={device_info.get('type')} | "
            f"is_current_os_disk={device_info.get('is_current_os_disk')}"
        )

    def _validate_device(self, device: str) -> None:
        if not self._is_supported_device(device):
            raise PermissionError(f"Unsupported or unsafe device target: {device}")

        current_os_device = self._get_current_os_device()
        if current_os_device and device == current_os_device:
            raise PermissionError(f"Refusing to wipe the currently running OS disk: {device}")

        if platform.system() == "Windows" and device.upper() == r"\\.\PHYSICALDRIVE0":
            raise PermissionError("Refusing to wipe PhysicalDrive0 in the live OS because it is typically the system disk")

    def _require_confirmation(self, device: str, device_info: Dict[str, str]) -> None:
        prompt = f"Confirm destructive wipe for {device} ({device_info.get('size', 'Unknown')})"
        if self.confirm_cb:
            confirmed = self.confirm_cb(prompt, device_info)
        else:
            response = input(f"{prompt} [yes/NO]: ").strip().lower()
            confirmed = response == "yes"
        if not confirmed:
            raise PermissionError(f"Wipe operation aborted by user confirmation guard for {device}")

    def _get_current_os_device(self) -> str:
        if platform.system() == "Windows":
            return self._get_windows_os_device()
        return self._get_linux_os_device()

    def _get_linux_os_device(self) -> str:
        if shutil.which("findmnt"):
            outcome = subprocess.run(["findmnt", "-n", "-o", "SOURCE", "/"], capture_output=True, text=True, timeout=15, check=False)
            source = outcome.stdout.strip()
            if source:
                source = re.sub(r"p?\d+$", "", source)
                return source
        return "/dev/sda"

    def _get_windows_os_device(self) -> str:
        if not shutil.which("wmic"):
            return r"\\.\PHYSICALDRIVE0"

        os_drive = os.environ.get("SystemDrive", "C:").rstrip("\\")
        logical = subprocess.run(["wmic", "path", "Win32_LogicalDiskToPartition", "get", "Antecedent,Dependent"], capture_output=True, text=True, timeout=20, check=False)
        partition_device = ""
        for line in logical.stdout.splitlines():
            if f'DeviceID="{os_drive}"' in line:
                match = re.search(r'Disk #(?P<disk>\d+), Partition #(?P<partition>\d+)', line)
                if match:
                    partition_device = match.group("disk")
                    break
        if partition_device:
            return rf"\\.\PHYSICALDRIVE{partition_device}"
        return r"\\.\PHYSICALDRIVE0"

    def _build_linux_commands(self, device: str, method: str) -> List[List[str]]:
        if method == "nist":
            return [["dd", "if=/dev/zero", f"of={device}", "bs=16M", "status=progress", "conv=fsync"]]
        if method == "dod":
            return [["shred", "-n", "2", "-z", "-v", device]]
        return [["shred", "-n", "35", "-z", "-v", device]]

    def _build_windows_commands(self, device: str, method: str) -> List[List[str]]:
        # diskpart clean all performs a full zero-fill pass; additional passes are represented as repeated invocations.
        pass_count = self.ALGORITHM_PASSES[method]
        commands: List[List[str]] = [["wmic", "diskdrive", "where", f"DeviceID='{device.replace('\\', '\\\\')}'", "get", "DeviceID,Model,Size,Status"]]
        for _ in range(pass_count):
            commands.append(["diskpart", "/s", "__DISKPART_SCRIPT__"])
        return commands

    def _execute_linux_wipe(self, result: DiskWipeResult) -> None:
        total = len(result.commands)
        for index, command in enumerate(result.commands, start=1):
            self._log(f"Executing Linux wipe command: {' '.join(command)}")
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in process.stdout or []:
                text = line.strip()
                if text:
                    self._log(f"  {text}")
            return_code = process.wait()
            if return_code != 0:
                raise RuntimeError(f"Linux wipe command failed for {result.device}: {' '.join(command)}")
            if self.progress_cb and total:
                self.progress_cb((index / total) * 100)

    def _execute_windows_wipe(self, result: DiskWipeResult) -> None:
        total = len(result.commands)
        for index, command in enumerate(result.commands, start=1):
            if command[0].lower() == "wmic":
                self._log(f"Executing Windows device probe: {' '.join(command)}")
                probe = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
                if probe.stdout.strip():
                    self._log(probe.stdout.strip())
                if probe.returncode != 0:
                    raise RuntimeError(f"Device probe failed for {result.device}")
            else:
                script_path = self._create_diskpart_script(result.device)
                exec_command = ["diskpart", "/s", script_path]
                try:
                    self._log(f"Executing Windows wipe command: {' '.join(exec_command)}")
                    process = subprocess.run(exec_command, capture_output=True, text=True, timeout=None, check=False)
                    output = (process.stdout or "") + (process.stderr or "")
                    if output.strip():
                        self._log(output.strip())
                    if process.returncode != 0:
                        raise RuntimeError(f"diskpart wipe failed for {result.device}")
                finally:
                    if os.path.exists(script_path):
                        os.remove(script_path)
            if self.progress_cb and total:
                self.progress_cb((index / total) * 100)

    def _create_diskpart_script(self, device: str) -> str:
        match = re.search(r"PHYSICALDRIVE(?P<index>\d+)$", device.upper())
        if not match:
            raise ValueError(f"Unable to derive disk index from {device}")
        disk_index = match.group("index")
        content = f"select disk {disk_index}\nclean all\n"
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8") as handle:
            handle.write(content)
            return handle.name
