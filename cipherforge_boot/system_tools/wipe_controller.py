import os
from typing import Any, Callable, Dict, List, Optional

from cipherforge.ai.risk_analyzer import analyze_risk
from cipherforge.ai.sensitive_detector import detect_sensitive_data
from cipherforge.ai.text_extractor import extract_text
from cipherforge.certificates.certificate_generator import CertificateGenerator
from cipherforge.core.android_wipe import AndroidWipeEngine
from cipherforge.core.disk_wipe_engine import DiskWipeEngine
from cipherforge.core.secure_delete import SecureDeleteService
from cipherforge_boot.system_tools.disk_detection import detect_storage_devices


class BootWipeController:
    def __init__(
        self,
        status_cb: Optional[Callable[[str, bool], None]] = None,
        progress_cb: Optional[Callable[[float], None]] = None,
        confirm_cb: Optional[Callable[[str, Dict[str, str]], bool]] = None,
    ):
        self.status_cb = status_cb
        self.progress_cb = progress_cb
        self.confirm_cb = confirm_cb
        self.certificate_generator = CertificateGenerator()
        self.android_engine = AndroidWipeEngine(status_cb=status_cb)

    def _log(self, message: str, is_error: bool = False) -> None:
        if self.status_cb:
            self.status_cb(message, is_error)

    def detect_devices(self) -> List[Dict[str, str]]:
        devices = detect_storage_devices()
        self._log(f"Detected {len(devices)} storage device(s) in boot mode.")
        return devices

    def detect_android_devices(self) -> List[Dict[str, str]]:
        return self.android_engine.detect_devices()

    def run_device_wipe(self, device: str, algorithm: str):
        engine = DiskWipeEngine(progress_cb=self.progress_cb, status_cb=self.status_cb, confirm_cb=self.confirm_cb)
        return engine.wipe_device(device, method=algorithm)

    def run_file_shredder(self, path: str, method: str):
        deleter = SecureDeleteService(path, method=method, progress_cb=self.progress_cb, status_cb=self.status_cb)
        return deleter.execute()

    def run_android_wipe(self, serial: str) -> Dict[str, object]:
        payload = self.android_engine.factory_reset(serial)
        self.android_engine.generate_android_certificate(payload)
        return payload

    def scan_path_for_sensitive_data(self, path: str) -> Dict[str, object]:
        aggregate = {
            "aadhaar_numbers": 0,
            "pan_numbers": 0,
            "passport_numbers": 0,
            "credit_cards": 0,
            "ifsc_codes": 0,
            "upi_ids": 0,
            "security_keyword_count": 0,
            "security_keywords": [],
            "sensitive_filename_count": 0,
            "sensitive_files": [],
        }
        scanned_files = []

        for file_path in self._collect_targets(path):
            scanned_files.append(file_path)
            detection = detect_sensitive_data(extract_text(file_path), filename=os.path.basename(file_path))
            aggregate["aadhaar_numbers"] += int(detection.get("aadhaar_numbers", 0))
            aggregate["pan_numbers"] += int(detection.get("pan_numbers", 0))
            aggregate["passport_numbers"] += int(detection.get("passport_numbers", 0))
            aggregate["credit_cards"] += int(detection.get("credit_cards", 0))
            aggregate["ifsc_codes"] += int(detection.get("ifsc_codes", 0))
            aggregate["upi_ids"] += int(detection.get("upi_ids", 0))
            aggregate["security_keyword_count"] += int(detection.get("security_keyword_count", 0))
            aggregate["sensitive_filename_count"] += int(detection.get("sensitive_filename_count", 0))
            aggregate["security_keywords"] = sorted(set(aggregate["security_keywords"] + list(detection.get("security_keywords", []))))
            aggregate["sensitive_files"] = sorted(set(aggregate["sensitive_files"] + list(detection.get("sensitive_files", []))))

        report = analyze_risk(aggregate)
        report["target_path"] = path
        report["scanned_files"] = scanned_files
        return report

    def _collect_targets(self, path: str) -> List[str]:
        if os.path.isfile(path):
            return [path]
        targets: List[str] = []
        for root, _, files in os.walk(path):
            for file_name in files:
                targets.append(os.path.join(root, file_name))
        return targets
