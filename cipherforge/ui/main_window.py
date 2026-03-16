import os
import threading
from datetime import datetime
from queue import Queue
from typing import Any, Dict, List, Optional

import customtkinter as ctk
from tkinter import filedialog, messagebox

from cipherforge.ai import (
    classify_text,
    evaluate_risk,
    extract_text_result,
    scan_directory as ai_scan_directory,
    scan_image_result,
)
from cipherforge.certificates.certificate_generator import CertificateGenerator
from cipherforge.core.android_wipe import AndroidWipeEngine
from cipherforge.core.disk_wipe_engine import DiskWipeEngine
from cipherforge.core.secure_delete import SecureDeleteService
from cipherforge.system.filesystem_scanner import list_directory
from cipherforge.system.privilege_check import is_admin_or_root
from cipherforge.ui.android_panel import AndroidPanel
from cipherforge.ui.progress_console import ProgressConsole
from cipherforge.ui.wipe_controls import WipeControls

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("green")

BACKGROUND = "#0a0a0a"
PRIMARY_COLOR = "#00ffc8"
ACCENT_COLOR = "#0066cc"
TEXT_ANALYSIS_TYPES = {"txt", "pdf", "docx"}
IMAGE_ANALYSIS_TYPES = {"png", "jpg", "jpeg", "bmp", "tif", "tiff", "webp"}
HIGH_RISK_APPROVER_USERNAME_ENV = "CIPHERFORGE_APPROVER_USERNAME"
HIGH_RISK_APPROVER_PASSWORD_ENV = "CIPHERFORGE_APPROVER_PASSWORD"
DEFAULT_HIGH_RISK_USERNAME = "admin"
DEFAULT_HIGH_RISK_PASSWORD = "cipherforge"


class SecureWipeApp(ctk.CTk):
    def __init__(self, services: Optional[Dict[str, Any]] = None):
        super().__init__()
        self.title("CipherForge - Unified Sanitization Suite")
        self.state('zoomed')
        self.configure(fg_color=BACKGROUND)
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=2)
        self.grid_rowconfigure(0, weight=1)

        self.log_queue = Queue()
        self.is_animating = False
        self.is_deleting = False
        self.is_wiping = False
        self.deleter = None
        self.last_local_payload = None
        self.last_android_certificate = None
        self.last_scan_report: Dict[str, Any] | None = None
        self.last_high_risk_approval: Dict[str, Any] | None = None

        services = services or {}
        self.certificate_generator = services.get("certificate_generator") or CertificateGenerator()
        self.android_service = services.get("android_wipe") or AndroidWipeEngine(status_cb=self.log_status)
        self.disk_wipe_engine_cls = services.get("disk_wipe_engine_cls") or DiskWipeEngine
        self.secure_delete_service_cls = services.get("secure_delete_service_cls") or SecureDeleteService

        self.controls = WipeControls(self, self)
        self.controls.grid(row=0, column=0, sticky="nsew", padx=(10, 5), pady=10)

        right = ctk.CTkFrame(self, fg_color="#1e1e1e", corner_radius=10)
        right.grid(row=0, column=1, sticky="nsew", padx=(5, 10), pady=10)
        right.grid_rowconfigure(2, weight=1)
        right.grid_columnconfigure(0, weight=1)

        cert_frame = ctk.CTkFrame(right, fg_color="#282828", corner_radius=10)
        cert_frame.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 10))
        cert_frame.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkLabel(cert_frame, text="Certificates", font=ctk.CTkFont(size=18, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, columnspan=2, sticky="w", padx=15, pady=(10, 5))
        self.cert_btn = ctk.CTkButton(cert_frame, text="Download PDF Audit", command=self.generate_certificate_ui, height=45, fg_color=ACCENT_COLOR, hover_color="#004d99", state="disabled")
        self.cert_btn.grid(row=1, column=0, padx=(15, 5), pady=(0, 15), sticky="ew")
        self.json_btn = ctk.CTkButton(cert_frame, text="Download JSON Proof", command=self.download_verification_json, height=45, fg_color="#555555", hover_color="#444444", state="disabled")
        self.json_btn.grid(row=1, column=1, padx=(5, 15), pady=(0, 15), sticky="ew")

        self.android_panel = AndroidPanel(right, self)
        self.android_panel.grid(row=1, column=0, sticky="ew", padx=20, pady=10)

        self.progress_console = ProgressConsole(right)
        self.progress_console.grid(row=2, column=0, sticky="nsew", padx=20, pady=(10, 20))

        self.log_status(f"CipherForge Enterprise v2.0 Booted. OS: {os.name}")
        self.refresh_android_devices()
        self.after(100, self.process_log_queue)
        self._check_privileges()

    def _check_privileges(self) -> None:
        if not is_admin_or_root():
            messagebox.showwarning("Privilege Warning", "Not running with admin/root privileges. Some wipe features may be limited.")

    def log_status(self, message: str, is_error: bool = False) -> None:
        prefix = "[ERROR]" if is_error else "[INFO]"
        self.log_queue.put(f"{prefix} {message}")

    def process_log_queue(self) -> None:
        if not self.is_animating and not self.log_queue.empty():
            message = self.log_queue.get_nowait()
            self.is_animating = True
            ts = datetime.now().strftime("%H:%M:%S")
            self.progress_console.append_log(f"\n[{ts}] ")
            self._animate(message)
        self.after(100, self.process_log_queue)

    def _animate(self, message: str, index: int = 0) -> None:
        if index < len(message):
            self.progress_console.append_log(message[index])
            self.after(5, lambda: self._animate(message, index + 1))
        else:
            self.is_animating = False

    def update_progress(self, value: float) -> None:
        self.progress_console.set_progress(value)

    def start_file_shredder(self) -> None:
        if self.is_deleting:
            self.log_status("A local deletion process is already running.", is_error=True)
            return
        path = self.controls.get_selected_path()
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "A valid target file or folder is required.")
            return

        self.last_scan_report = None
        self.last_high_risk_approval = None

        try:
            self.progress_console.reset("Running AI pre-wipe review...")
            scan_report = self.run_sensitive_scan(path)
            self.last_scan_report = scan_report
            self._log_ai_summary(scan_report)
            if scan_report.get("risk_level") == "HIGH":
                approval = self.show_sensitive_report(scan_report)
                if not approval.get("approved"):
                    self.log_status("Wipe cancelled after high-risk AI review.")
                    self.progress_console.reset("Deletion cancelled after AI review.")
                    return
                self.last_high_risk_approval = approval
                self.log_status(f"High-risk AI review approved by {approval.get('approved_by', 'authorized user')}. Proceeding to wipe engine.")
            else:
                self.log_status(
                    f"AI review completed with {scan_report.get('risk_level', 'LOW')} risk. Proceeding to wipe engine."
                )
        except Exception as exc:
            self.log_status(f"AI pre-wipe scan failed: {exc}", is_error=True)
            if not messagebox.askyesno("Scan Warning", f"AI pre-wipe scan failed:\n\n{exc}\n\nProceed with wipe anyway?"):
                self.progress_console.reset("Deletion cancelled.")
                return

        try:
            preview = list_directory(path) if os.path.isdir(path) else None
            if preview and len(preview['files']) + len(preview['directories']) == 0:
                self.log_status("Selected folder is empty; proceeding with directory removal only.")
        except Exception:
            pass

        self.is_deleting = True
        self.last_local_payload = None
        self.cert_btn.configure(state="disabled")
        self.json_btn.configure(state="disabled")
        self.progress_console.reset("Starting file shredder...")
        self.deleter = self.secure_delete_service_cls(path, method=self.controls.get_file_method(), progress_cb=self.update_progress, status_cb=self.log_status)
        threading.Thread(target=self._run_file_shredder, daemon=True).start()

    def _run_file_shredder(self) -> None:
        try:
            result = self.deleter.execute()
            self.last_local_payload = self.certificate_generator.build_local_audit_payload(
                result,
                ai_review=self.last_scan_report,
                approval=self.last_high_risk_approval,
            )
        except Exception as exc:
            self.log_status(f"CRITICAL ERROR during deletion: {exc}", is_error=True)
            self.last_local_payload = None
        finally:
            self.after(0, self.on_file_shredder_complete)

    def on_file_shredder_complete(self) -> None:
        self.is_deleting = False
        if self.last_local_payload and self.last_local_payload['operation']['status'] == 'SUCCESS':
            self.progress_console.progress_label.configure(text="Operation Complete. Certificate ready.", text_color="#00C853")
            self.cert_btn.configure(state="normal")
            self.json_btn.configure(state="normal")
        else:
            self.progress_console.progress_label.configure(text="Operation Failed. Check logs for details.", text_color="#F44336")

    def start_device_wipe(self) -> None:
        device = self.controls.get_selected_device()
        algorithm = self.controls.get_device_algorithm()
        if not device or device == "No device":
            self.log_status("No valid device selected for wiping.", is_error=True)
            return
        if not messagebox.askyesno("Confirm Device Wipe", f"This will destroy the selected device:\n\n{device}\n\nProceed?"):
            return
        self.progress_console.reset("Starting device wipe...")
        threading.Thread(target=self._run_device_wipe, args=(device, algorithm), daemon=True).start()

    def _run_device_wipe(self, device: str, algorithm: str) -> None:
        try:
            engine = self.disk_wipe_engine_cls(progress_cb=self.update_progress, status_cb=self.log_status)
            result = engine.wipe_device(device, method=algorithm)
            self.log_status(f"Device wipe completed for {result.device}.")
            self.after(0, lambda: self.progress_console.progress_label.configure(text=f"Device wipe complete: {device}", text_color="#00C853"))
        except Exception as exc:
            self.log_status(f"Device wipe failed: {exc}", is_error=True)
            self.after(0, lambda: self.progress_console.progress_label.configure(text="Device wipe failed.", text_color="#F44336"))

    def refresh_android_devices(self) -> None:
        devices = self.android_service.detect_devices()
        self.android_panel.set_devices([device.get("serial", "Unknown") for device in devices])

    def start_android_wipe(self) -> None:
        if self.is_wiping:
            self.log_status("An Android wipe is already in progress.", is_error=True)
            return
        serial = self.android_panel.get_selected_device()
        if not serial or serial == "No device":
            self.log_status("No valid Android target selected.", is_error=True)
            return
        if not messagebox.askyesno("Confirm Android Wipe", f"This will factory reset device:\n\n{serial}\n\nProceed?"):
            return
        self.is_wiping = True
        threading.Thread(target=self._run_android_wipe, args=(serial,), daemon=True).start()

    def _run_android_wipe(self, serial: str) -> None:
        try:
            payload = self.android_service.factory_reset(serial)
            path = self.android_service.generate_android_certificate(payload)
            self.last_android_certificate = path
        finally:
            self.is_wiping = False

    def generate_certificate_ui(self) -> None:
        if not self.last_local_payload:
            messagebox.showerror("Error", "Certificate can only be generated after a successful operation.")
            return
        base_name = f"CipherForge_Audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        filename = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF Documents", "*.pdf")], initialfile=base_name)
        if not filename:
            return
        try:
            saved_path, pdf_hash = self.certificate_generator.save_pdf_certificate(self.last_local_payload, filename)
            self.last_local_payload['signature']['pdf_hash'] = pdf_hash
            messagebox.showinfo("Success", f"PDF certificate saved successfully to:\n{saved_path}")
        except Exception as exc:
            messagebox.showerror("PDF Generation Error", str(exc))

    def download_verification_json(self) -> None:
        if not self.last_local_payload:
            messagebox.showerror("Error", "Verification data is only available after a successful operation.")
            return
        base_name = f"CipherForge_Verify_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        filename = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON Files", "*.json")], initialfile=base_name)
        if not filename:
            return
        verification_data = self.certificate_generator.build_verification_data(self.last_local_payload)
        self.certificate_generator.save_verification_json(verification_data, filename)
        self.log_status(f"Verification JSON proof saved to: {filename}")
        messagebox.showinfo("Success", "Verification JSON saved successfully!")

    def run_sensitive_scan(self, path: str) -> Dict[str, Any]:
        self.log_status(f"AI pre-wipe scan started for: {path}")
        self.log_status("Step 1/5: Running filesystem scan.")
        scanned_records = ai_scan_directory(path)
        scanned_files = [record["path"] for record in scanned_records]
        self.log_status(f"Filesystem scan completed. {len(scanned_files)} file(s) discovered.")

        text_results = []
        image_results = []
        text_findings = []
        image_findings = []

        self.log_status("Step 2/5: Extracting text from supported files.")
        for record in scanned_records:
            file_path = record["path"]
            file_type = str(record.get("type", "")).lower()
            filename = os.path.basename(file_path)

            if file_type in TEXT_ANALYSIS_TYPES:
                extraction = extract_text_result(file_path)
                for warning in extraction.warnings:
                    self.log_status(f"AI text extraction note for {filename}: {warning}")
                if extraction.text.strip():
                    self.log_status(f"Step 3/5: Classifying text in {filename}.")
                    text_result = classify_text(extraction.text, path=file_path)
                    text_result.warnings.extend(extraction.warnings)
                    text_results.append(text_result)
                    if text_result.entities_detected:
                        labels = ", ".join(item["type"] for item in text_result.entities_detected)
                        self.log_status(f"AI decision: text classifier flagged {filename} for {labels}.")
                        text_findings.append(
                            {
                                "path": file_path,
                                "entities_detected": text_result.entities_detected,
                                "risk_score": text_result.risk_score,
                                "keywords": text_result.keywords,
                            }
                        )

            if file_type in IMAGE_ANALYSIS_TYPES:
                self.log_status(f"Step 4/5: Running YOLO image scan on {filename}.")
                image_result = scan_image_result(file_path)
                image_results.append(image_result)
                for warning in image_result.warnings:
                    self.log_status(f"AI image scan note for {filename}: {warning}")
                if image_result.objects_detected:
                    labels = ", ".join(item["label"] for item in image_result.objects_detected)
                    self.log_status(f"AI decision: image scanner flagged {filename} for {labels}.")
                    image_findings.append(
                        {
                            "path": file_path,
                            "objects_detected": image_result.objects_detected,
                        }
                    )

        self.log_status("Step 5/5: Evaluating combined AI risk.")
        risk_report = evaluate_risk(text_results=text_results, image_results=image_results)
        risk_report["scanned_files"] = scanned_files
        risk_report["flagged_files"] = sorted(
            {item["path"] for item in text_findings} | {item["path"] for item in image_findings}
        )
        risk_report["text_findings"] = text_findings
        risk_report["image_findings"] = image_findings
        risk_report["issues_found"] = [
            item["reason"] for item in risk_report.get("contributions", [])
        ] or ["No sensitive AI indicators detected."]
        return risk_report

    def _log_ai_summary(self, report: Dict[str, Any]) -> None:
        self.log_status(
            f"AI risk evaluation complete. Score={report.get('risk_score', 0)} | Level={report.get('risk_level', 'LOW')} | Recommendation={report.get('recommendation', 'Allow wipe to proceed')}"
        )
        for contribution in report.get("contributions", []):
            self.log_status(
                f"AI decision: {contribution.get('source', 'ai')} added {contribution.get('score', 0)} risk because {contribution.get('reason', 'no reason provided')}"
            )

    def _get_high_risk_approver_credentials(self) -> tuple[str, str, bool]:
        username = os.environ.get(HIGH_RISK_APPROVER_USERNAME_ENV, DEFAULT_HIGH_RISK_USERNAME)
        password = os.environ.get(HIGH_RISK_APPROVER_PASSWORD_ENV, DEFAULT_HIGH_RISK_PASSWORD)
        using_defaults = (
            HIGH_RISK_APPROVER_USERNAME_ENV not in os.environ and HIGH_RISK_APPROVER_PASSWORD_ENV not in os.environ
        )
        return username, password, using_defaults

    def show_sensitive_report(self, report: Dict[str, Any]) -> Dict[str, Any]:
        dialog = ctk.CTkToplevel(self)
        dialog.title("High Risk AI Warning")
        dialog.geometry("820x690")
        dialog.grab_set()
        dialog.transient(self)
        dialog.grid_columnconfigure(0, weight=1)
        dialog.grid_rowconfigure(2, weight=1)

        issues = report.get("issues_found", []) or ["High-risk content detected"]
        flagged_files = report.get("flagged_files", []) or report.get("scanned_files", [])
        risk_level = report.get("risk_level", "LOW")
        risk_score = report.get("risk_score", 0)
        recommendation = report.get("recommendation", "Block wipe until user authorization")
        configured_username, configured_password, using_defaults = self._get_high_risk_approver_credentials()

        approval = {"approved": False, "approved_by": "", "approved_at": ""}
        username_var = ctk.StringVar(value=configured_username if using_defaults else "")
        password_var = ctk.StringVar()
        error_var = ctk.StringVar(value="")

        ctk.CTkLabel(dialog, text="High Risk AI Assessment", font=ctk.CTkFont(size=24, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, sticky="w", padx=20, pady=(20, 8))
        ctk.CTkLabel(dialog, text="CipherForge detected sensitive or suspicious content. Authorization is required before the wipe engine can continue.", font=ctk.CTkFont(size=14), justify="left", wraplength=720).grid(row=1, column=0, sticky="w", padx=20)

        content = ctk.CTkFrame(dialog, fg_color="#1b1b1b", corner_radius=12)
        content.grid(row=2, column=0, sticky="nsew", padx=20, pady=15)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(1, weight=1)

        summary = ctk.CTkFrame(content, fg_color="#242424", corner_radius=10)
        summary.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 10))
        summary.grid_columnconfigure((0, 1, 2), weight=1)
        risk_color = "#F44336" if risk_level == "HIGH" else "#FFB300" if risk_level == "MEDIUM" else "#00C853"
        ctk.CTkLabel(summary, text=f"Risk Level\n{risk_level}", font=ctk.CTkFont(size=18, weight="bold"), text_color=risk_color, justify="center").grid(row=0, column=0, padx=10, pady=12)
        ctk.CTkLabel(summary, text=f"Risk Score\n{risk_score}", font=ctk.CTkFont(size=18, weight="bold"), justify="center").grid(row=0, column=1, padx=10, pady=12)
        ctk.CTkLabel(summary, text=f"Flagged Files\n{len(flagged_files)}", font=ctk.CTkFont(size=18, weight="bold"), justify="center").grid(row=0, column=2, padx=10, pady=12)

        findings_box = ctk.CTkTextbox(content, height=220, fg_color="#101010")
        findings_box.grid(row=1, column=0, sticky="nsew", padx=16, pady=10)
        findings_box.insert("1.0", "\n".join(f"- {issue}" for issue in issues))
        findings_box.configure(state="disabled")

        auth_frame = ctk.CTkFrame(content, fg_color="#242424", corner_radius=10)
        auth_frame.grid(row=2, column=0, sticky="ew", padx=16, pady=(8, 12))
        auth_frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(auth_frame, text="Recommendation", font=ctk.CTkFont(size=15, weight="bold"), text_color="#FFB300").grid(row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(12, 4))
        ctk.CTkLabel(auth_frame, text=recommendation, wraplength=680, justify="left").grid(row=1, column=0, columnspan=2, sticky="w", padx=14, pady=(0, 12))
        ctk.CTkLabel(auth_frame, text="Approver Username", font=ctk.CTkFont(size=13, weight="bold")).grid(row=2, column=0, sticky="w", padx=14, pady=(0, 4))
        username_entry = ctk.CTkEntry(auth_frame, textvariable=username_var, placeholder_text="Enter approver username")
        username_entry.grid(row=2, column=1, sticky="ew", padx=(0, 14), pady=(0, 8))
        ctk.CTkLabel(auth_frame, text="Approver Password", font=ctk.CTkFont(size=13, weight="bold")).grid(row=3, column=0, sticky="w", padx=14, pady=(0, 4))
        password_entry = ctk.CTkEntry(auth_frame, textvariable=password_var, placeholder_text="Enter approver password", show="*")
        password_entry.grid(row=3, column=1, sticky="ew", padx=(0, 14), pady=(0, 8))

        note_text = "Use the configured high-risk approver credentials before continuing."
        if using_defaults:
            note_text = (
                f"Demo approver credentials are active for this session. Username: {DEFAULT_HIGH_RISK_USERNAME} | "
                f"Password: {DEFAULT_HIGH_RISK_PASSWORD}. Set {HIGH_RISK_APPROVER_USERNAME_ENV} and "
                f"{HIGH_RISK_APPROVER_PASSWORD_ENV} to replace them."
            )
        ctk.CTkLabel(auth_frame, text=note_text, wraplength=680, justify="left", text_color="#9aa0a6").grid(row=4, column=0, columnspan=2, sticky="w", padx=14, pady=(0, 4))
        ctk.CTkLabel(auth_frame, textvariable=error_var, text_color="#ff6b6b", wraplength=680, justify="left").grid(row=5, column=0, columnspan=2, sticky="w", padx=14, pady=(0, 12))

        button_row = ctk.CTkFrame(dialog, fg_color="transparent")
        button_row.grid(row=3, column=0, sticky="ew", padx=20, pady=(0, 20))
        button_row.grid_columnconfigure((0, 1, 2), weight=1)

        def show_files() -> None:
            messagebox.showinfo("Flagged Files", "\n".join(flagged_files) if flagged_files else "No files were flagged.", parent=dialog)

        def close_cancel() -> None:
            approval.update({"approved": False, "approved_by": "", "approved_at": ""})
            dialog.destroy()

        def authorize_and_continue() -> None:
            username = username_var.get().strip()
            password = password_var.get()
            if not username or not password:
                error_var.set("Enter the approver username and password to authorize this high-risk wipe.")
                return
            if username != configured_username or password != configured_password:
                error_var.set("Invalid approver credentials. The wipe remains blocked.")
                password_var.set("")
                password_entry.focus_set()
                return
            approval.update(
                {
                    "approved": True,
                    "approved_by": username,
                    "approved_at": datetime.utcnow().isoformat(),
                }
            )
            dialog.destroy()

        dialog.protocol("WM_DELETE_WINDOW", close_cancel)
        ctk.CTkButton(button_row, text="View files", command=show_files).grid(row=0, column=0, padx=(0, 5), sticky="ew")
        ctk.CTkButton(button_row, text="Authorize and wipe", command=authorize_and_continue, fg_color="#D32F2F", hover_color="#B71C1C").grid(row=0, column=1, padx=5, sticky="ew")
        ctk.CTkButton(button_row, text="Cancel", command=close_cancel, fg_color="#555555", hover_color="#444444").grid(row=0, column=2, padx=(5, 0), sticky="ew")

        password_entry.bind("<Return>", lambda _event: authorize_and_continue())
        username_entry.focus_set()
        self.wait_window(dialog)
        return approval
