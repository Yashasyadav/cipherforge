import json
import os
import platform
import re
import shutil
import subprocess
from typing import Dict, List

from cipherforge.system.detect_drives import get_all_drives


def _bytes_to_human(size_bytes: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    value = float(size_bytes)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f}{unit}"
        value /= 1024
    return f"{size_bytes}B"


def detect_storage_devices() -> List[Dict[str, str]]:
    if platform.system() != "Linux":
        return get_all_drives()

    devices = _detect_linux_devices()
    return devices or get_all_drives()


def _detect_linux_devices() -> List[Dict[str, str]]:
    blkid_types = _collect_blkid_types()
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
                device = f"/dev/{item['name']}"
                devices.append(
                    {
                        "device": device,
                        "size": _bytes_to_human(int(item.get("size", 0))),
                        "type": "HDD" if item.get("rota") else "SSD",
                        "model": (item.get("model") or "").strip() or "Unknown",
                        "filesystem": blkid_types.get(device, "Unknown"),
                    }
                )
            if devices:
                return devices
        except Exception:
            pass

    if shutil.which("fdisk"):
        try:
            result = subprocess.run(["fdisk", "-l"], capture_output=True, text=True, timeout=15, check=False)
            devices = []
            for line in result.stdout.splitlines():
                if line.startswith("Disk /dev/"):
                    device = line.split(":", 1)[0].replace("Disk ", "").strip()
                    size = line.split(":", 1)[1].split(",")[0].strip() if ":" in line else "Unknown"
                    devices.append(
                        {
                            "device": device,
                            "size": size,
                            "type": "Disk",
                            "model": "Unknown",
                            "filesystem": blkid_types.get(device, "Unknown"),
                        }
                    )
            return devices
        except Exception:
            pass

    return []


def _collect_blkid_types() -> Dict[str, str]:
    if not shutil.which("blkid"):
        return {}
    mapping: Dict[str, str] = {}
    try:
        result = subprocess.run(["blkid"], capture_output=True, text=True, timeout=15, check=False)
        for line in result.stdout.splitlines():
            match = re.match(r"^(?P<device>/dev/[^:]+):.*TYPE=\"(?P<type>[^\"]+)\"", line)
            if match:
                mapping[match.group("device")] = match.group("type")
    except Exception:
        return {}
    return mapping
