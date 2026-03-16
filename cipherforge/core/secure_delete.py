import glob
import os
import platform
import random
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

from cipherforge.core.free_space_wipe import FreeSpaceWiper
from cipherforge.system.detect_drives import detect_drives
from cipherforge.utils.encryption import encrypt_file_in_place
from cipherforge.utils.logger import OperationLogger


def _secure_random_name(length: int = 16) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    chooser = random.SystemRandom()
    return "".join(chooser.choice(alphabet) for _ in range(length))


@dataclass
class DeleteOperationResult:
    path: str
    method: str
    start_ts: float
    end_ts: float = 0.0
    deletion_type: str = "N/A"
    target_name: str = ""
    op_status: str = "PENDING"
    ver_status: str = "N/A"
    total_ops: int = 0
    completed: int = 0
    ancillary_actions: str = "Free Space Wipe, System Trace Cleanup"
    metadata: Dict[str, str] = field(default_factory=dict)


class SecureDeleteService:
    gutmann_patterns = [
        b"\x55", b"\xAA", b"\x92", b"\x49", b"\x24", b"\x00", b"\x11", b"\x22", b"\x33", b"\x44",
        b"\x55", b"\x66", b"\x77", b"\x88", b"\x99", b"\xAA", b"\xBB", b"\xCC", b"\xDD", b"\xEE",
        b"\xFF", b"\x92", b"\x49", b"\x24", b"\x6D", b"\xB6", b"\xDB", b"\x6D", b"\xB6", b"\xDB",
    ]

    def __init__(
        self,
        path: str,
        passes: int = 32,
        method: str = "gutmann",
        progress_cb: Optional[Callable[[float], None]] = None,
        status_cb: Optional[Callable[[str, bool], None]] = None,
    ):
        self.path = path
        self.passes = passes
        self.method = method.lower()
        self.chunk = 1024 * 1024
        self.progress_cb = progress_cb
        self.logger = OperationLogger(status_cb)
        self.os_type = platform.system()
        self.result = DeleteOperationResult(path=path, method=self.method, start_ts=time.time(), target_name=os.path.basename(path))
        self.free_space_wiper = FreeSpaceWiper(self.logger)

    def _log(self, msg: str, is_error: bool = False) -> None:
        self.logger.log(msg, is_error)

    def _prog(self) -> None:
        if self.progress_cb and self.result.total_ops > 0:
            percent = min(100.0, (self.result.completed / self.result.total_ops) * 100)
            self.progress_cb(percent)

    def get_passes(self) -> int:
        return {"gutmann": self.passes, "dod": 3, "nist": 2}.get(self.method, 32)

    def _safety_check(self) -> None:
        abs_path = os.path.abspath(self.path)
        protected = {
            os.path.abspath(os.sep),
            os.path.abspath(os.environ.get("SystemDrive", "C:\\")),
            os.path.abspath(os.path.expanduser("~")),
        }
        if abs_path in protected:
            raise PermissionError(f"Refusing to wipe protected system path: {abs_path}")

        for drive in detect_drives():
            device = drive["device"]
            if device.startswith("\\\\.\\PHYSICALDRIVE0") or device in {"/dev/sda", "/dev/nvme0n1"}:
                self._log(f"Safety notice: {device} appears to be a system-critical drive.", is_error=True)

    def encrypt_file(self, path: str) -> None:
        try:
            key = encrypt_file_in_place(path)
            key = b"\x00" * len(key)
            del key
            self._log("File encrypted prior to overwrite.")
        except Exception as exc:
            self._log(f"Encryption failed: {exc}", is_error=True)

    def _overwrite(self, path: str, pattern: bytes, length: int) -> None:
        try:
            with open(path, "r+b") as handle:
                handle.seek(0)
                written = 0
                if not pattern:
                    while written < length:
                        to_write = min(self.chunk, length - written)
                        handle.write(os.urandom(to_write))
                        written += to_write
                else:
                    chunk = pattern * (self.chunk // len(pattern) + 1)
                    while written < length:
                        to_write = min(self.chunk, length - written)
                        handle.write(chunk[:to_write])
                        written += to_write
                handle.flush()
                os.fsync(handle.fileno())
        except Exception as exc:
            self._log(f"Overwrite failed for {os.path.basename(path)}: {exc}", is_error=True)

    def rename_and_delete(self, path: str) -> None:
        try:
            directory, _ = os.path.split(path)
            new_path = os.path.join(directory, _secure_random_name())
            os.rename(path, new_path)
            if self.os_type == "Linux" and shutil.which("shred"):
                subprocess.run(["shred", "-n", "1", "-u", new_path], check=True, capture_output=True)
            else:
                open(new_path, "w", encoding="utf-8").close()
                os.remove(new_path)
        except Exception:
            if os.path.exists(path):
                os.remove(path)

    def verify(self, path: str) -> str:
        if not os.path.exists(path):
            self._log(f"Verified removal of: {self.result.target_name}")
            return "Verified"
        self._log(f"Verification failed: {self.result.target_name} still exists.", is_error=True)
        return "Failed"

    def gutmann_overwrite(self, path: str) -> None:
        if not os.path.isfile(path):
            return
        length = os.path.getsize(path)
        self._log(f"Starting Gutmann {self.passes}-pass overwrite...")
        patterns = ([b""] * 4 + self.gutmann_patterns + [b""] * 4)[: self.passes]
        for index, pattern in enumerate(patterns, start=1):
            self._log(f"  Pass {index}/{self.passes}")
            self._overwrite(path, pattern, length)
            self.result.completed += 1
            self._prog()
        self.rename_and_delete(path)
        self.result.ver_status = self.verify(path)

    def dod_overwrite(self, path: str) -> None:
        if not os.path.isfile(path):
            return
        length = os.path.getsize(path)
        self._log("Starting DoD 5220.22-M 3-pass overwrite...")
        for index, (pattern, name) in enumerate([(b"\x00", "Zeros"), (b"\xFF", "Ones"), (b"", "Random")], start=1):
            self._log(f"  Pass {index}/3: Writing {name}")
            self._overwrite(path, pattern, length)
            self.result.completed += 1
            self._prog()
        self.rename_and_delete(path)
        self.result.ver_status = self.verify(path)

    def nist_overwrite(self, path: str) -> None:
        if not os.path.isfile(path):
            return
        length = os.path.getsize(path)
        self._log("Starting NIST 800-88 2-pass overwrite...")
        self._log("  Pass 1/2: Writing Zeros")
        self._overwrite(path, b"\x00", length)
        self.result.completed += 1
        self._prog()

        self._log("  Pass 2/2: Verifying overwrite")
        try:
            with open(path, "rb") as handle:
                verified = all(chunk == b"\x00" * len(chunk) for chunk in iter(lambda: handle.read(self.chunk), b""))
            if not verified:
                raise IOError("Read-back verification failed; not all bytes were zeroed.")
            self._log("  Verification successful.")
        except Exception as exc:
            self._log(f"NIST verification step failed: {exc}", is_error=True)

        self.result.completed += 1
        self._prog()
        self.rename_and_delete(path)
        self.result.ver_status = self.verify(path)

    def delete_file(self, path: str) -> None:
        if os.path.isfile(path):
            self.encrypt_file(path)
            self.result.completed += 1
            self._prog()
            if self.method == "dod":
                self.dod_overwrite(path)
            elif self.method == "nist":
                self.nist_overwrite(path)
            else:
                self.gutmann_overwrite(path)

    def delete_folder(self, folder: str) -> None:
        files_to_delete = [os.path.join(root, file_name) for root, _, files in os.walk(folder) for file_name in files]
        for index, file_path in enumerate(files_to_delete, start=1):
            self._log(f"Sanitizing file {index}/{len(files_to_delete)}: {os.path.basename(file_path)}")
            self.delete_file(file_path)
        try:
            self._log(f"Removing empty directory structure: {folder}")
            shutil.rmtree(folder)
            self.result.ver_status = self.verify(folder)
        except Exception as exc:
            self._log(f"Could not remove folder structure: {exc}", is_error=True)
            self.result.ver_status = "Failed"

    def clear_system_traces(self) -> None:
        self._log("--- Clearing System Traces ---")
        if self.os_type == "Windows":
            try:
                recent_path = os.path.join(os.getenv("APPDATA", ""), "Microsoft", "Windows", "Recent")
                for item in glob.glob(os.path.join(recent_path, "*")):
                    if os.path.isfile(item):
                        os.remove(item)
                for path in [
                    os.path.join(os.getenv("APPDATA", ""), "Microsoft", "Windows", "Recent", "AutomaticDestinations"),
                    os.path.join(os.getenv("APPDATA", ""), "Microsoft", "Windows", "Recent", "CustomDestinations"),
                ]:
                    for item in glob.glob(os.path.join(path, "*")):
                        if os.path.isfile(item):
                            os.remove(item)
                self._log("Windows trace cleanup completed.")
            except Exception as exc:
                self._log(f"Could not clear all Windows traces: {exc}", is_error=True)
        else:
            try:
                home = os.path.expanduser("~")
                for path in [
                    os.path.join(home, ".local", "share", "Trash", "files"),
                    os.path.join(home, ".local", "share", "Trash", "info"),
                ]:
                    if os.path.isdir(path):
                        shutil.rmtree(path)
                        os.makedirs(path)
                recent_file = os.path.join(home, ".local", "share", "recently-used.xbel")
                if os.path.exists(recent_file):
                    os.remove(recent_file)
                self._log("Linux trace cleanup completed.")
            except Exception as exc:
                self._log(f"Could not clear all Linux traces: {exc}", is_error=True)
        self.result.completed += 1
        self._prog()

    def execute(self) -> DeleteOperationResult:
        self.result.start_ts = time.time()
        self._safety_check()
        passes = self.get_passes()

        if os.path.isfile(self.path):
            self.result.deletion_type = "File Deletion"
            self.result.total_ops = 1 + passes + 2
            self.delete_file(self.path)
        elif os.path.isdir(self.path):
            self.result.deletion_type = "Folder Deletion"
            file_count = sum(len(files) for _, _, files in os.walk(self.path))
            self.result.total_ops = file_count * (1 + passes) + 2
            self.delete_folder(self.path)
        else:
            self._log(f"Target path does not exist or is not a file/folder: {self.path}", is_error=True)
            self.result.op_status = "FAILED"
            return self.result

        self.free_space_wiper.wipe(os.path.abspath(self.path))
        self.result.completed += 1
        self._prog()
        self.clear_system_traces()
        self.result.end_ts = time.time()
        self.result.op_status = "SUCCESS"
        self.result.completed = self.result.total_ops
        self._prog()
        self._log("Secure deletion process complete.")
        return self.result
