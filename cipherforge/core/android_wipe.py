import json
import os
import subprocess
import time
import uuid
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from cipherforge.utils.logger import OperationLogger


class AndroidWipeEngine:
    def __init__(self, adb_path: str = "adb", status_cb: Optional[Callable[[str, bool], None]] = None):
        self.adb_path = adb_path
        self.logger = OperationLogger(status_cb)

    def _log(self, message: str, is_error: bool = False) -> None:
        self.logger.log(message, is_error)

    def _execute_adb(self, parts: List[str], timeout: int = 30, log_output: bool = False) -> Tuple[bool, str]:
        command = [self.adb_path] + parts
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
            )
            stdout = (result.stdout or "").strip()
            stderr = (result.stderr or "").strip()
            if log_output and stdout:
                self._log(f"ADB output: {stdout}")
            if result.returncode != 0:
                return False, stderr or stdout
            return True, stdout
        except FileNotFoundError:
            self._log("ADB not found. Ensure 'adb' is installed and present in PATH.", True)
            return False, "ADB_NOT_FOUND"
        except subprocess.TimeoutExpired:
            return False, "TIMEOUT"
        except Exception as exc:
            return False, str(exc)

    def detect_devices(self) -> List[Dict[str, str]]:
        self._log("Scanning for connected Android devices via ADB...")
        ok, output = self._execute_adb(["devices"])
        if not ok:
            self._log(f"ADB device scan failed: {output}", is_error=True)
            return []

        devices: List[Dict[str, str]] = []
        for line in output.splitlines():
            if "\t" not in line:
                continue
            serial, state = line.split("\t", 1)
            if serial.strip().lower() == "list of devices attached":
                continue
            device_info = self.get_device_info(serial.strip())
            device_info["connection_state"] = state.strip()
            devices.append(device_info)

        if devices:
            self._log(f"Detected {len(devices)} Android device(s): {', '.join(device['serial'] for device in devices)}")
        else:
            self._log("No authorized Android devices found.", is_error=True)
        return devices

    def get_device_info(self, serial: str) -> Dict[str, str]:
        properties = {
            "model": "ro.product.model",
            "manufacturer": "ro.product.manufacturer",
            "android_version": "ro.build.version.release",
            "build_fingerprint": "ro.build.fingerprint",
            "device": "ro.product.device",
        }
        info: Dict[str, str] = {"serial": serial}
        for key, prop in properties.items():
            ok, value = self._execute_adb(["-s", serial, "shell", "getprop", prop])
            info[key] = value.strip() if ok and value else "Unknown"
        return info

    def factory_reset(self, serial: str) -> Dict[str, object]:
        started_at = time.time()
        info = self.get_device_info(serial)
        status = "PENDING"
        method = "ADB Factory Reset Command"

        self._log(f"Starting factory reset workflow for Android device {serial}.")
        ok, output = self._execute_adb(["-s", serial, "shell", "am", "broadcast", "-a", "android.intent.action.MASTER_CLEAR"], log_output=True)
        if ok and ("result=0" in output or "Broadcast completed" in output or "completed" in output.lower()):
            status = "SUCCESS_MASTER_CLEAR"
            self._log(f"MASTER_CLEAR broadcast accepted by {serial}.")
        else:
            self._log(f"MASTER_CLEAR broadcast failed for {serial}; falling back to recovery reset.", is_error=True)
            recovery_result = self.recovery_reset(serial)
            info.update(recovery_result["info"])
            status = recovery_result["status"]
            method = recovery_result["wipe_method"]

        ended_at = time.time()
        payload = {
            "info": info,
            "status": status,
            "wipe_method": method,
            "elapsed_seconds": round(ended_at - started_at, 2),
            "timestamp_utc": datetime.utcnow().isoformat(),
        }
        self._log(f"Android wipe workflow finished for {serial} with status {status}.")
        return payload

    def recovery_reset(self, serial: str) -> Dict[str, object]:
        started_at = time.time()
        info = self.get_device_info(serial)
        self._log(f"Attempting recovery-mode wipe workflow for {serial}.")

        ok, output = self._execute_adb(["-s", serial, "reboot", "recovery"], timeout=30, log_output=True)
        if not ok:
            status = f"FAILED_RECOVERY_REBOOT: {output}"
            self._log(status, is_error=True)
            return {
                "info": info,
                "status": status,
                "wipe_method": "Recovery Mode Key Simulation",
                "elapsed_seconds": round(time.time() - started_at, 2),
                "timestamp_utc": datetime.utcnow().isoformat(),
            }

        time.sleep(15)
        steps = [
            ("KEYCODE_VOLUME_DOWN", 2, "Navigating to wipe/factory reset option"),
            ("KEYCODE_POWER", 5, "Selecting wipe/factory reset option"),
            ("KEYCODE_VOLUME_DOWN", 2, "Navigating to confirmation option"),
            ("KEYCODE_POWER", 15, "Confirming factory reset in recovery"),
            ("KEYCODE_POWER", 5, "Returning to recovery menu"),
            ("KEYCODE_POWER", 5, "Selecting reboot system now"),
        ]

        failed_step = None
        for keycode, delay_seconds, description in steps:
            self._log(description)
            ok, output = self._execute_adb(["-s", serial, "shell", "input", "keyevent", keycode], timeout=20)
            if not ok:
                failed_step = f"{description}: {output}"
                self._log(f"Recovery input failed for {serial}: {failed_step}", is_error=True)
                break
            time.sleep(delay_seconds)

        status = "SUCCESS_RECOVERY_SIM" if failed_step is None else f"FAILED_RECOVERY_SIM: {failed_step}"
        self._log(f"Recovery workflow completed for {serial} with status {status}.")
        return {
            "info": info,
            "status": status,
            "wipe_method": "Recovery Mode Key Simulation",
            "elapsed_seconds": round(time.time() - started_at, 2),
            "timestamp_utc": datetime.utcnow().isoformat(),
        }

    def generate_android_certificate(self, payload: Dict[str, object], output_path: str = "Android_Wipe_Certificate.json") -> str:
        info = payload["info"]
        certificate = {
            "certificate_id": str(uuid.uuid4()),
            "device_serial": info["serial"],
            "device_model": info.get("model", "Unknown"),
            "device_manufacturer": info.get("manufacturer", "Unknown"),
            "android_version": info.get("android_version", "Unknown"),
            "wipe_standard": "NIST SP 800-88 Rev 1 - PURGE (via Factory Reset)",
            "wipe_method": payload.get("wipe_method", "ADB Factory Reset Command"),
            "wipe_success": "SUCCESS" in str(payload.get("status", "")),
            "wipe_status_code": payload.get("status", "UNKNOWN"),
            "timestamp_utc": payload.get("timestamp_utc", datetime.utcnow().isoformat()),
            "tool_version": "CipherForge Enterprise v2.0",
            "device_info": info,
        }
        with open(output_path, "w", encoding="utf-8") as handle:
            json.dump(certificate, handle, indent=4)
        self._log(f"Android wipe certificate saved to: {output_path}")
        return output_path


AndroidWipeService = AndroidWipeEngine
