import customtkinter as ctk

PRIMARY_COLOR = "#00ffc8"
BG_DARK = "#141414"
BG_LIGHT = "#282828"
CONSOLE_TEXT_COLOR = "#00ff88"


class ProgressConsole(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master, fg_color=BG_LIGHT, corner_radius=10)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(self, text="Operation Status", font=ctk.CTkFont(size=18, weight="bold"), text_color=PRIMARY_COLOR).grid(row=0, column=0, sticky="w", padx=15, pady=(10, 5))
        self.progress_bar = ctk.CTkProgressBar(self, height=25, corner_radius=10, fg_color="#333333", progress_color=PRIMARY_COLOR)
        self.progress_bar.set(0)
        self.progress_bar.grid(row=1, column=0, sticky="ew", padx=15, pady=(0, 5))
        self.progress_label = ctk.CTkLabel(self, text="Ready for Command.", font=ctk.CTkFont(size=14), text_color="#CCCCCC")
        self.progress_label.grid(row=2, column=0, sticky="w", padx=15, pady=(0, 10))

        self.log_box = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=14), fg_color=BG_DARK, text_color=CONSOLE_TEXT_COLOR, state="disabled")
        self.log_box.grid(row=3, column=0, sticky="nsew", padx=15, pady=(0, 15))

    def set_progress(self, value: float, label: str | None = None) -> None:
        self.progress_bar.set(max(0.0, min(1.0, value / 100)))
        self.progress_label.configure(text=label or f"Progress: {value:.1f}% | In Progress...")

    def append_log(self, text: str) -> None:
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def reset(self, label: str = "Ready for Command.") -> None:
        self.progress_bar.set(0)
        self.progress_label.configure(text=label, text_color="#CCCCCC")
