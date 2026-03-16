import os
import threading
from datetime import datetime
from queue import Queue

import customtkinter as ctk
from tkinter import filedialog, messagebox

from system_tools.wipe_controller import BootWipeController

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("green")

PRIMARY_COLOR = "#00ffc8"
ACCENT_COLOR = "#0066cc"
DANGER_COLOR = "#D32F2F"
BACKGROUND = "#0e0e0e"
PANEL = "#1a1a1a"
SURFACE = "#242424"


class BootLauncher(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CipherForge Boot Console")
        self.geometry("1280x820")
        self.configure(fg_color=BACKGROUND)
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.log_queue = Queue()
        self.controller = BootWipeController(
            status_cb=self.log_status,
            progress_cb=self.update_progress,
            confirm_cb=lambda prompt, info: True,
        )
        self.current_mode = ctk.StringVar(value="device")
        self.selected_path = ctk.StringVar()
        self.device_var = ctk.StringVar(value="")
        self.algorithm_var = ctk.StringVar(value="nist")
        self.android_serial = ctk.StringVar(value="")
        self.file_method = ctk.StringVar(value="nist")
        self.progress_text = ctk.StringVar(value="Ready.")
        self.mode_frames = {}

        self._build_sidebar()
        self._build_main_panel()
        self._refresh_devices()
        self._refresh_android_devices()
        self.after(100, self._drain_log_queue)

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=0, width=260)
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_rowconfigure(6, weight=1)

        ctk.CTkLabel(sidebar, text="CipherForge\nBoot Console", justify="left", font=ctk.CTkFont(size=28, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, padx=24, pady=(28, 24), sticky="w")
        ctk.CTkButton(sidebar, text="1 Device Wipe", command=lambda: self._show_mode("device"), fg_color=ACCENT_COLOR, hover_color="#004d99", height=44).grid(row=1, column=0, padx=20, pady=8, sticky="ew")
        ctk.CTkButton(sidebar, text="2 File Shredder", command=lambda: self._show_mode("file"), fg_color="#4b5563", hover_color="#374151", height=44).grid(row=2, column=0, padx=20, pady=8, sticky="ew")
        ctk.CTkButton(sidebar, text="3 Android Wipe", command=lambda: self._show_mode("android"), fg_color="#4b5563", hover_color="#374151", height=44).grid(row=3, column=0, padx=20, pady=8, sticky="ew")
        ctk.CTkButton(sidebar, text="4 Exit", command=self.destroy, fg_color=DANGER_COLOR, hover_color="#B71C1C", height=44).grid(row=4, column=0, padx=20, pady=8, sticky="ew")
        ctk.CTkLabel(sidebar, text="Offline boot-mode environment\nNo network dependencies", justify="left", text_color="#b0b0b0").grid(row=5, column=0, padx=24, pady=(18, 0), sticky="w")

    def _build_main_panel(self) -> None:
        main = ctk.CTkFrame(self, fg_color=BACKGROUND)
        main.grid(row=0, column=1, sticky="nsew", padx=18, pady=18)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(2, weight=1)

        drive_panel = ctk.CTkFrame(main, fg_color=PANEL, corner_radius=14)
        drive_panel.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        drive_panel.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(drive_panel, text="Detected Drives", font=ctk.CTkFont(size=20, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, sticky="w", padx=18, pady=(16, 8))
        self.drive_box = ctk.CTkTextbox(drive_panel, height=140, fg_color=SURFACE)
        self.drive_box.grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 12))
        ctk.CTkButton(drive_panel, text="Refresh Storage Devices", command=self._refresh_devices, fg_color=ACCENT_COLOR, hover_color="#004d99").grid(row=2, column=0, sticky="e", padx=18, pady=(0, 16))

        progress_panel = ctk.CTkFrame(main, fg_color=PANEL, corner_radius=14)
        progress_panel.grid(row=1, column=0, sticky="ew", pady=(0, 16))
        progress_panel.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(progress_panel, text="Operation Status", font=ctk.CTkFont(size=18, weight="bold")).grid(row=0, column=0, sticky="w", padx=18, pady=(16, 6))
        self.progress_bar = ctk.CTkProgressBar(progress_panel, progress_color=PRIMARY_COLOR)
        self.progress_bar.grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 6))
        self.progress_bar.set(0)
        ctk.CTkLabel(progress_panel, textvariable=self.progress_text).grid(row=2, column=0, sticky="w", padx=18, pady=(0, 16))

        content = ctk.CTkFrame(main, fg_color=BACKGROUND)
        content.grid(row=2, column=0, sticky="nsew")
        content.grid_columnconfigure(0, weight=2)
        content.grid_columnconfigure(1, weight=1)
        content.grid_rowconfigure(0, weight=1)

        mode_panel = ctk.CTkFrame(content, fg_color=PANEL, corner_radius=14)
        mode_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        mode_panel.grid_columnconfigure(0, weight=1)
        mode_panel.grid_rowconfigure(1, weight=1)
        self.mode_title = ctk.CTkLabel(mode_panel, text="Device Wipe", font=ctk.CTkFont(size=20, weight="bold"), text_color=PRIMARY_COLOR)
        self.mode_title.grid(row=0, column=0, sticky="w", padx=18, pady=(16, 10))
        self.mode_container = ctk.CTkFrame(mode_panel, fg_color="transparent")
        self.mode_container.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 18))
        self.mode_container.grid_columnconfigure(0, weight=1)
        self.mode_container.grid_rowconfigure(0, weight=1)

        log_panel = ctk.CTkFrame(content, fg_color=PANEL, corner_radius=14)
        log_panel.grid(row=0, column=1, sticky="nsew")
        log_panel.grid_columnconfigure(0, weight=1)
        log_panel.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(log_panel, text="Boot Log", font=ctk.CTkFont(size=18, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, sticky="w", padx=18, pady=(16, 8))
        self.log_box = ctk.CTkTextbox(log_panel, fg_color=SURFACE)
        self.log_box.grid(row=1, column=0, sticky="nsew", padx=18, pady=(0, 18))

        self._build_device_mode()
        self._build_file_mode()
        self._build_android_mode()
        self._show_mode("device")

    def _build_device_mode(self) -> None:
        frame = ctk.CTkFrame(self.mode_container, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="nsew")
        frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(frame, text="Select device and overwrite algorithm for offline disposal.", text_color="#cfcfcf").grid(row=0, column=0, sticky="w", pady=(0, 12))
        self.device_selector = ctk.CTkComboBox(frame, values=["Scanning..."], variable=self.device_var)
        self.device_selector.grid(row=1, column=0, sticky="ew", pady=8)
        algo_frame = ctk.CTkFrame(frame, fg_color=SURFACE)
        algo_frame.grid(row=2, column=0, sticky="ew", pady=8)
        ctk.CTkLabel(algo_frame, text="Algorithm", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=14, pady=(12, 6))
        ctk.CTkRadioButton(algo_frame, text="Gutmann", variable=self.algorithm_var, value="gutmann").pack(anchor="w", padx=14, pady=4)
        ctk.CTkRadioButton(algo_frame, text="DoD", variable=self.algorithm_var, value="dod").pack(anchor="w", padx=14, pady=4)
        ctk.CTkRadioButton(algo_frame, text="NIST", variable=self.algorithm_var, value="nist").pack(anchor="w", padx=14, pady=(4, 12))
        ctk.CTkButton(frame, text="Start Secure Device Wipe", command=self._start_device_wipe, fg_color=DANGER_COLOR, hover_color="#B71C1C", height=46).grid(row=3, column=0, sticky="ew", pady=(14, 0))
        self.mode_frames["device"] = frame

    def _build_file_mode(self) -> None:
        frame = ctk.CTkFrame(self.mode_container, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="nsew")
        frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(frame, text="AI pre-wipe scan runs offline before secure deletion.", text_color="#cfcfcf").grid(row=0, column=0, sticky="w", pady=(0, 12))
        self.path_display = ctk.CTkTextbox(frame, height=120, fg_color=SURFACE)
        self.path_display.grid(row=1, column=0, sticky="ew", pady=8)
        self.path_display.insert("1.0", "No file or folder selected.")
        self.path_display.configure(state="disabled")

        select_row = ctk.CTkFrame(frame, fg_color="transparent")
        select_row.grid(row=2, column=0, sticky="ew", pady=8)
        select_row.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkButton(select_row, text="Browse File", command=self._browse_file, fg_color=ACCENT_COLOR, hover_color="#004d99").grid(row=0, column=0, padx=(0, 6), sticky="ew")
        ctk.CTkButton(select_row, text="Browse Folder", command=self._browse_folder, fg_color=ACCENT_COLOR, hover_color="#004d99").grid(row=0, column=1, padx=(6, 0), sticky="ew")

        file_algo = ctk.CTkFrame(frame, fg_color=SURFACE)
        file_algo.grid(row=3, column=0, sticky="ew", pady=8)
        ctk.CTkLabel(file_algo, text="Deletion Method", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=14, pady=(12, 6))
        ctk.CTkRadioButton(file_algo, text="Gutmann", variable=self.file_method, value="gutmann").pack(anchor="w", padx=14, pady=4)
        ctk.CTkRadioButton(file_algo, text="DoD", variable=self.file_method, value="dod").pack(anchor="w", padx=14, pady=4)
        ctk.CTkRadioButton(file_algo, text="NIST", variable=self.file_method, value="nist").pack(anchor="w", padx=14, pady=(4, 12))

        ctk.CTkButton(frame, text="Scan and Secure Delete", command=self._start_file_shredder, fg_color=DANGER_COLOR, hover_color="#B71C1C", height=46).grid(row=4, column=0, sticky="ew", pady=(14, 0))
        self.mode_frames["file"] = frame

    def _build_android_mode(self) -> None:
        frame = ctk.CTkFrame(self.mode_container, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="nsew")
        frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(frame, text="Factory reset Android devices through offline ADB tooling.", text_color="#cfcfcf").grid(row=0, column=0, sticky="w", pady=(0, 12))
        self.android_selector = ctk.CTkComboBox(frame, values=["Scanning..."], variable=self.android_serial)
        self.android_selector.grid(row=1, column=0, sticky="ew", pady=8)
        ctk.CTkButton(frame, text="Refresh Android Devices", command=self._refresh_android_devices, fg_color=ACCENT_COLOR, hover_color="#004d99").grid(row=2, column=0, sticky="ew", pady=8)
        ctk.CTkButton(frame, text="Start Android Wipe", command=self._start_android_wipe, fg_color=DANGER_COLOR, hover_color="#B71C1C", height=46).grid(row=3, column=0, sticky="ew", pady=(14, 0))
        self.mode_frames["android"] = frame

    def _show_mode(self, mode: str) -> None:
        titles = {
            "device": "Device Wipe",
            "file": "File Shredder",
            "android": "Android Wipe",
        }
        self.current_mode.set(mode)
        self.mode_title.configure(text=titles.get(mode, "CipherForge Boot Console"))
        self.mode_frames[mode].tkraise()

    def _refresh_devices(self) -> None:
        drives = self.controller.detect_devices()
        values = [drive["device"] for drive in drives] or ["No device"]
        self.device_selector.configure(values=values)
        self.device_selector.set(values[0])
        self.drive_box.delete("1.0", "end")
        for drive in drives:
            self.drive_box.insert("end", f"{drive['type']} {drive['size']} | {drive['device']} | fs={drive.get('filesystem', 'Unknown')}\n")

    def _refresh_android_devices(self) -> None:
        devices = self.controller.detect_android_devices()
        values = [device.get("serial", "Unknown") for device in devices] or ["No device"]
        self.android_selector.configure(values=values)
        self.android_selector.set(values[0])

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(title="Select file for secure deletion")
        if path:
            self.selected_path.set(path)
            self._set_path_display(path)

    def _browse_folder(self) -> None:
        path = filedialog.askdirectory(title="Select folder for secure deletion")
        if path:
            self.selected_path.set(path)
            self._set_path_display(path)

    def _set_path_display(self, path: str) -> None:
        self.path_display.configure(state="normal")
        self.path_display.delete("1.0", "end")
        self.path_display.insert("1.0", path)
        self.path_display.configure(state="disabled")

    def _start_device_wipe(self) -> None:
        device = self.device_var.get().strip()
        algorithm = self.algorithm_var.get()
        if not device or device == "No device":
            self.log_status("No valid device selected for boot wipe.", True)
            return
        if not messagebox.askyesno("Confirm Device Wipe", f"Securely overwrite {device} using {algorithm.upper()}?\n\nThis cannot be undone."):
            return
        self.progress_text.set(f"Starting device wipe for {device}...")
        threading.Thread(target=self._run_device_wipe, args=(device, algorithm), daemon=True).start()

    def _run_device_wipe(self, device: str, algorithm: str) -> None:
        try:
            result = self.controller.run_device_wipe(device, algorithm)
            self.log_status(f"Device wipe completed for {result.device}.")
            self.after(0, lambda: self.progress_text.set(f"Device wipe complete: {device}"))
        except Exception as exc:
            self.log_status(f"Device wipe failed: {exc}", True)
            self.after(0, lambda: self.progress_text.set("Device wipe failed."))

    def _start_file_shredder(self) -> None:
        path = self.selected_path.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showerror("Selection Required", "Select a file or folder first.")
            return
        self.progress_text.set("Running offline AI sensitive-data scan...")
        threading.Thread(target=self._run_file_scan_and_wipe, args=(path, self.file_method.get()), daemon=True).start()

    def _run_file_scan_and_wipe(self, path: str, method: str) -> None:
        try:
            report = self.controller.scan_path_for_sensitive_data(path)
            self.after(0, lambda: self._handle_scan_report(path, method, report))
        except Exception as exc:
            self.log_status(f"Sensitive data scan failed: {exc}", True)
            self.after(0, lambda: self.progress_text.set("Sensitive scan failed."))

    def _handle_scan_report(self, path: str, method: str, report: dict) -> None:
        proceed = self._show_sensitive_report(report)
        if not proceed:
            self.progress_text.set("File shredder cancelled after AI review.")
            return
        if not messagebox.askyesno("Confirm Wipe", f"Proceed with secure deletion of:\n\n{path}\n\nMethod: {method.upper()}"):
            self.progress_text.set("File shredder cancelled.")
            return
        self.progress_text.set("Starting secure deletion...")
        threading.Thread(target=self._run_file_wipe, args=(path, method), daemon=True).start()

    def _run_file_wipe(self, path: str, method: str) -> None:
        try:
            result = self.controller.run_file_shredder(path, method)
            self.log_status(f"Secure deletion completed for {result.target_name}.")
            self.after(0, lambda: self.progress_text.set(f"File shredder complete: {result.target_name}"))
        except Exception as exc:
            self.log_status(f"Secure deletion failed: {exc}", True)
            self.after(0, lambda: self.progress_text.set("File shredder failed."))

    def _start_android_wipe(self) -> None:
        serial = self.android_serial.get().strip()
        if not serial or serial == "No device":
            self.log_status("No Android device selected.", True)
            return
        if not messagebox.askyesno("Confirm Android Wipe", f"Factory reset Android device {serial}?\n\nThis will erase user data."):
            return
        self.progress_text.set(f"Starting Android wipe for {serial}...")
        threading.Thread(target=self._run_android_wipe, args=(serial,), daemon=True).start()

    def _run_android_wipe(self, serial: str) -> None:
        try:
            payload = self.controller.run_android_wipe(serial)
            self.log_status(f"Android wipe workflow finished for {serial}: {payload['status']}")
            self.after(0, lambda: self.progress_text.set(f"Android wipe finished: {payload['status']}"))
        except Exception as exc:
            self.log_status(f"Android wipe failed: {exc}", True)
            self.after(0, lambda: self.progress_text.set("Android wipe failed."))

    def _show_sensitive_report(self, report: dict) -> bool:
        dialog = ctk.CTkToplevel(self)
        dialog.title("Sensitive Data Detection Report")
        dialog.geometry("720x520")
        dialog.grab_set()
        dialog.transient(self)
        dialog.grid_columnconfigure(0, weight=1)

        issues = report.get("issues_found", []) or ["No sensitive data patterns detected"]
        risk_level = report.get("risk_level", "LOW")
        risk_score = report.get("risk_score", 0)
        files = report.get("scanned_files", [])

        ctk.CTkLabel(dialog, text="Sensitive Data Detection Report", font=ctk.CTkFont(size=22, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, sticky="w", padx=20, pady=(20, 10))
        ctk.CTkLabel(dialog, text="Sensitive Data Found:", font=ctk.CTkFont(size=16, weight="bold")).grid(row=1, column=0, sticky="w", padx=20)
        findings = ctk.CTkTextbox(dialog, height=220)
        findings.grid(row=2, column=0, sticky="nsew", padx=20, pady=10)
        findings.insert("1.0", "\n".join(f"- {issue}" for issue in issues))
        findings.configure(state="disabled")

        risk_color = "#F44336" if risk_level == "HIGH" else "#FFB300" if risk_level == "MEDIUM" else "#00C853"
        ctk.CTkLabel(dialog, text=f"Risk Level: {risk_level}", font=ctk.CTkFont(size=18, weight="bold"), text_color=risk_color).grid(row=3, column=0, sticky="w", padx=20, pady=(0, 5))
        ctk.CTkLabel(dialog, text=f"Risk Score: {risk_score}", font=ctk.CTkFont(size=14)).grid(row=4, column=0, sticky="w", padx=20, pady=(0, 15))

        decision = ctk.StringVar(value="cancel")

        button_row = ctk.CTkFrame(dialog, fg_color="transparent")
        button_row.grid(row=5, column=0, sticky="ew", padx=20, pady=(0, 20))
        button_row.grid_columnconfigure((0, 1, 2), weight=1)

        def show_files() -> None:
            messagebox.showinfo("Scanned Files", "\n".join(files) if files else "No files were scanned.", parent=dialog)

        def close_with(value: str) -> None:
            decision.set(value)
            dialog.destroy()

        ctk.CTkButton(button_row, text="View files", command=show_files).grid(row=0, column=0, padx=(0, 5), sticky="ew")
        ctk.CTkButton(button_row, text="Proceed with wipe", command=lambda: close_with("proceed"), fg_color=DANGER_COLOR, hover_color="#B71C1C").grid(row=0, column=1, padx=5, sticky="ew")
        ctk.CTkButton(button_row, text="Cancel", command=lambda: close_with("cancel"), fg_color="#555555", hover_color="#444444").grid(row=0, column=2, padx=(5, 0), sticky="ew")

        self.wait_window(dialog)
        return decision.get() == "proceed"

    def update_progress(self, value: float) -> None:
        self.progress_bar.set(max(0.0, min(1.0, value / 100.0)))
        self.progress_text.set(f"Progress: {value:.1f}%")

    def log_status(self, message: str, is_error: bool = False) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        prefix = "ERROR" if is_error else "INFO"
        self.log_queue.put(f"[{ts}] [{prefix}] {message}\n")

    def _drain_log_queue(self) -> None:
        while not self.log_queue.empty():
            self.log_box.insert("end", self.log_queue.get_nowait())
            self.log_box.see("end")
        self.after(100, self._drain_log_queue)
