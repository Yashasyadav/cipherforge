import customtkinter as ctk
from tkinter import filedialog

from cipherforge.system.detect_drives import detect_drives

PRIMARY_COLOR = "#00ffc8"
ACCENT_COLOR = "#0066cc"
BG_LIGHT = "#282828"
BUTTON_RED = "#D32F2F"
BUTTON_RED_HOVER = "#B71C1C"


class WipeControls(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="#1e1e1e", corner_radius=10)
        self.app = app
        self.path_var = ctk.StringVar()
        self.method_var = ctk.StringVar(value="gutmann")
        self.device_var = ctk.StringVar(value="")
        self.device_algorithm_var = ctk.StringVar(value="nist")
        self._build()
        self.refresh_devices()

    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(self, text="CIPHERFORGE", font=ctk.CTkFont(family="Courier New", size=24, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, pady=(10, 5), padx=20)
        ctk.CTkLabel(self, text="Enterprise Sanitization Suite", font=ctk.CTkFont(size=14), text_color="#888888").grid(row=1, column=0, padx=20, pady=(0, 20))

        self.mode_tabs = ctk.CTkTabview(self, fg_color=BG_LIGHT)
        self.mode_tabs.grid(row=2, column=0, sticky="nsew", padx=20, pady=10)
        self.mode_tabs.add("File Shredder")
        self.mode_tabs.add("Device Wipe")
        self._build_file_shredder(self.mode_tabs.tab("File Shredder"))
        self._build_device_wipe(self.mode_tabs.tab("Device Wipe"))

    def _build_file_shredder(self, parent) -> None:
        parent.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(parent, text="Target", font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, sticky="w", padx=10, pady=(10, 5))
        self.path_display = ctk.CTkTextbox(parent, height=70, fg_color="#333333", text_color=PRIMARY_COLOR, activate_scrollbars=False)
        self.path_display.grid(row=1, column=0, sticky="ew", padx=10, pady=5)
        self.path_display.insert("1.0", "No target selected...")
        self.path_display.configure(state="disabled")

        button_frame = ctk.CTkFrame(parent, fg_color="transparent")
        button_frame.grid(row=2, column=0, sticky="ew", padx=10, pady=5)
        button_frame.grid_columnconfigure((0, 1, 2), weight=1)
        style = {'height': 40, 'fg_color': ACCENT_COLOR, 'hover_color': '#004d99', 'font': ctk.CTkFont(size=14, weight='bold')}
        ctk.CTkButton(button_frame, text="File", command=self.browse_file, **style).grid(row=0, column=0, padx=(0, 5), sticky="ew")
        ctk.CTkButton(button_frame, text="Folder", command=self.browse_folder, **style).grid(row=0, column=1, padx=5, sticky="ew")
        ctk.CTkButton(button_frame, text="Drive Root", command=self.browse_drive, **style).grid(row=0, column=2, padx=(5, 0), sticky="ew")

        algo_frame = ctk.CTkFrame(parent, fg_color="#222222", corner_radius=10)
        algo_frame.grid(row=3, column=0, sticky="ew", padx=10, pady=10)
        ctk.CTkLabel(algo_frame, text="Algorithm", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=15, pady=(10, 5))
        ctk.CTkRadioButton(algo_frame, text="Gutmann 32-Pass", variable=self.method_var, value="gutmann").pack(anchor="w", padx=15, pady=3)
        ctk.CTkRadioButton(algo_frame, text="DoD 3-Pass", variable=self.method_var, value="dod").pack(anchor="w", padx=15, pady=3)
        ctk.CTkRadioButton(algo_frame, text="NIST 800-88", variable=self.method_var, value="nist").pack(anchor="w", padx=15, pady=(3, 10))

        ctk.CTkButton(parent, text="INITIATE FILE SHREDDER", command=self.app.start_file_shredder, height=50, fg_color=BUTTON_RED, hover_color=BUTTON_RED_HOVER, font=ctk.CTkFont(size=16, weight="bold")).grid(row=4, column=0, sticky="ew", padx=10, pady=(10, 15))

    def _build_device_wipe(self, parent) -> None:
        parent.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(parent, text="Detected Drives", font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, sticky="w", padx=10, pady=(10, 5))
        self.device_selector = ctk.CTkComboBox(parent, values=["Scanning..."], variable=self.device_var)
        self.device_selector.grid(row=1, column=0, sticky="ew", padx=10, pady=5)
        ctk.CTkButton(parent, text="Refresh Devices", command=self.refresh_devices, fg_color=ACCENT_COLOR, hover_color="#004d99").grid(row=2, column=0, sticky="ew", padx=10, pady=5)

        algo_frame = ctk.CTkFrame(parent, fg_color="#222222", corner_radius=10)
        algo_frame.grid(row=3, column=0, sticky="ew", padx=10, pady=10)
        ctk.CTkLabel(algo_frame, text="Device Wipe Algorithm", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=15, pady=(10, 5))
        ctk.CTkRadioButton(algo_frame, text="Gutmann", variable=self.device_algorithm_var, value="gutmann").pack(anchor="w", padx=15, pady=3)
        ctk.CTkRadioButton(algo_frame, text="DoD", variable=self.device_algorithm_var, value="dod").pack(anchor="w", padx=15, pady=3)
        ctk.CTkRadioButton(algo_frame, text="NIST", variable=self.device_algorithm_var, value="nist").pack(anchor="w", padx=15, pady=(3, 10))

        self.device_inventory = ctk.CTkTextbox(parent, height=120, fg_color="#333333", text_color=PRIMARY_COLOR)
        self.device_inventory.grid(row=4, column=0, sticky="ew", padx=10, pady=5)
        self.device_inventory.configure(state="disabled")

        ctk.CTkButton(parent, text="START DEVICE WIPE", command=self.app.start_device_wipe, height=50, fg_color=BUTTON_RED, hover_color=BUTTON_RED_HOVER, font=ctk.CTkFont(size=16, weight="bold")).grid(row=5, column=0, sticky="ew", padx=10, pady=(10, 15))

    def browse_file(self) -> None:
        path = filedialog.askopenfilename(title="Select a file to securely delete")
        if path:
            self.path_var.set(path)
            self._update_path_display(f"TARGET FILE:\n{path}")

    def browse_folder(self) -> None:
        path = filedialog.askdirectory(title="Select a folder to securely delete")
        if path:
            self.path_var.set(path)
            self._update_path_display(f"TARGET FOLDER:\n{path}")

    def browse_drive(self) -> None:
        path = filedialog.askdirectory(title="Select a DRIVE root to wipe")
        if path:
            self.path_var.set(path)
            self._update_path_display(f"DRIVE ROOT:\n{path}")

    def _update_path_display(self, text: str) -> None:
        self.path_display.configure(state="normal")
        self.path_display.delete("1.0", "end")
        self.path_display.insert("1.0", text)
        self.path_display.configure(state="disabled")

    def refresh_devices(self) -> None:
        drives = detect_drives()
        values = [drive['device'] for drive in drives] or ["No device"]
        self.device_selector.configure(values=values)
        self.device_selector.set(values[0])
        self.device_inventory.configure(state="normal")
        self.device_inventory.delete("1.0", "end")
        for drive in drives:
            self.device_inventory.insert("end", f"{drive['device']} | {drive['size']} | {drive['type']}\n")
        self.device_inventory.configure(state="disabled")

    def get_selected_path(self) -> str:
        return self.path_var.get().strip()

    def get_file_method(self) -> str:
        return self.method_var.get()

    def get_selected_device(self) -> str:
        return self.device_var.get().strip()

    def get_device_algorithm(self) -> str:
        return self.device_algorithm_var.get()
