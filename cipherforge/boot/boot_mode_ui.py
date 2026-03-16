import customtkinter as ctk
from tkinter import messagebox

from cipherforge.core.disk_wipe_engine import DiskWipeEngine
from cipherforge.system.detect_drives import detect_drives


class BootModeUI(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CipherForge Boot Mode")
        self.geometry("900x600")
        self.configure(fg_color="#101010")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(self, text="CipherForge Bootable Wipe Console", font=ctk.CTkFont(size=24, weight="bold"), text_color="#00ffc8").grid(row=0, column=0, pady=(20, 10), padx=20)
        self.device_selector = ctk.CTkComboBox(self, values=["Scanning..."])
        self.device_selector.grid(row=1, column=0, sticky="ew", padx=20, pady=10)
        self.algorithm_selector = ctk.CTkComboBox(self, values=["nist", "dod", "gutmann"])
        self.algorithm_selector.set("nist")
        self.algorithm_selector.grid(row=2, column=0, sticky="ew", padx=20, pady=10)
        self.log_box = ctk.CTkTextbox(self)
        self.log_box.grid(row=3, column=0, sticky="nsew", padx=20, pady=10)
        ctk.CTkButton(self, text="Refresh Drives", command=self.refresh_drives).grid(row=4, column=0, sticky="ew", padx=20, pady=10)
        ctk.CTkButton(self, text="Start Wipe", command=self.start_wipe, fg_color="#D32F2F", hover_color="#B71C1C").grid(row=5, column=0, sticky="ew", padx=20, pady=(0, 20))
        self.refresh_drives()

    def refresh_drives(self) -> None:
        drives = detect_drives()
        values = [drive['device'] for drive in drives] or ["No device"]
        self.device_selector.configure(values=values)
        self.device_selector.set(values[0])
        self.log_box.delete("1.0", "end")
        for drive in drives:
            self.log_box.insert("end", f"{drive['device']} | {drive['size']} | {drive['type']}\n")

    def start_wipe(self) -> None:
        device = self.device_selector.get()
        algorithm = self.algorithm_selector.get()
        if not messagebox.askyesno("Confirm Wipe", f"Destroy device {device} using {algorithm.upper()}?"):
            return
        try:
            DiskWipeEngine(status_cb=lambda msg, err=False: self.log_box.insert("end", msg + "\n")).wipe_device(device, algorithm=algorithm)
            self.log_box.insert("end", f"Completed wipe for {device}.\n")
        except Exception as exc:
            self.log_box.insert("end", f"ERROR: {exc}\n")
