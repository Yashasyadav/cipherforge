import json
import os
import platform
import shutil
import subprocess
from typing import Dict, List

try:
    import psutil
except ImportError:
    psutil = None


def _bytes_to_human(size_bytes: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    value = float(size_bytes)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f}{unit}"
        value /= 1024
    return f"{size_bytes}B"


def _windows_drive_type(device: str) -> str:
    if psutil:
        for part in psutil.disk_partitions(all=False):
            if part.device.upper().startswith(device.upper()):
                if "removable" in part.opts.lower():
                    return "Removable"
                return "Fixed"
    return "Unknown"


def _detect_windows() -> List[Dict[str, str]]:
    drives: List[Dict[str, str]] = []
    letters = [f"{chr(code)}:\\" for code in range(ord("C"), ord("Z") + 1) if os.path.exists(f"{chr(code)}:\\")]
    usage_map = {}
    if psutil:
        for letter in letters:
            try:
                usage_map[letter] = psutil.disk_usage(letter)
            except OSError:
                continue

    for letter in letters:
        usage = usage_map.get(letter)
        drives.append(
            {
                "device": letter.rstrip("\\"),
                "size": _bytes_to_human(usage.total) if usage else "Unknown",
                "type": _windows_drive_type(letter),
            }
        )

    if shutil.which("wmic"):
        try:
            result = subprocess.run(
                ["wmic", "diskdrive", "get", "DeviceID,MediaType,Size", "/format:csv"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in result.stdout.splitlines():
                parts = [part.strip() for part in line.split(",") if part.strip()]
                if len(parts) >= 4 and parts[1].startswith("\\\\.\\PHYSICALDRIVE"):
                    drives.append(
                        {
                            "device": parts[1],
                            "size": _bytes_to_human(int(parts[3])) if parts[3].isdigit() else "Unknown",
                            "type": parts[2] or "Disk",
                        }
                    )
        except Exception:
            pass

    return drives


def _detect_linux() -> List[Dict[str, str]]:
    if shutil.which("lsblk"):
        try:
            result = subprocess.run(
                ["lsblk", "-b", "-d", "-J", "-o", "NAME,SIZE,ROTA,TYPE,MODEL"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            payload = json.loads(result.stdout or "{}")
            devices = []
            for item in payload.get("blockdevices", []):
                if item.get("type") != "disk":
                    continue
                devices.append(
                    {
                        "device": f"/dev/{item['name']}",
                        "size": _bytes_to_human(int(item.get("size", 0))),
                        "type": "HDD" if item.get("rota") else "SSD",
                    }
                )
            if devices:
                return devices
        except Exception:
            pass

    return [
        {"device": "/dev/sda", "size": "Unknown", "type": "Disk"},
        {"device": "/dev/sdb", "size": "Unknown", "type": "Disk"},
        {"device": "/dev/nvme0n1", "size": "Unknown", "type": "Disk"},
    ]


def get_all_drives() -> List[Dict[str, str]]:
    if platform.system() == "Windows":
        return _detect_windows()
    return _detect_linux()


def detect_drives() -> List[Dict[str, str]]:
    return get_all_drives()
