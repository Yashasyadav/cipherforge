import customtkinter as ctk

BUTTON_BLUE = "#1E88E5"
BUTTON_BLUE_HOVER = "#1565C0"


class AndroidPanel(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="#1e1e1e", corner_radius=10)
        self.app = app
        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(self, text="Android Device Wipe", font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, sticky="w", padx=15, pady=(15, 5))
        self.device_selector = ctk.CTkComboBox(self, values=["Scanning..."])
        self.device_selector.grid(row=1, column=0, sticky="ew", padx=15, pady=5)
        ctk.CTkButton(self, text="Refresh ADB Devices", command=self.app.refresh_android_devices).grid(row=2, column=0, sticky="ew", padx=15, pady=5)
        ctk.CTkButton(self, text="INITIATE ANDROID WIPE", command=self.app.start_android_wipe, height=50, fg_color=BUTTON_BLUE, hover_color=BUTTON_BLUE_HOVER, font=ctk.CTkFont(size=16, weight="bold")).grid(row=3, column=0, sticky="ew", padx=15, pady=(10, 15))

    def set_devices(self, devices: list[str]) -> None:
        values = devices or ["No device"]
        self.device_selector.configure(values=values)
        self.device_selector.set(values[0])

    def get_selected_device(self) -> str:
        return self.device_selector.get()
