"""NULLCRYPT 101 Entry Point — Splash Screen & Offline Application Launch."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import customtkinter as ctk
from PIL import Image

from core.utils import ASSETS_DIR, get_logger
from ui.app import NullCryptApp

log = get_logger("nullcrypt.main")


def show_splash_and_launch() -> None:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")

    splash = ctk.CTk()
    splash.overrideredirect(True)
    splash.configure(fg_color="#000000")
    w, h = 440, 260
    sw = splash.winfo_screenwidth()
    sh = splash.winfo_screenheight()
    splash.geometry(f"{w}x{h}+{(sw - w) // 2}+{(sh - h) // 2}")

    border = ctk.CTkFrame(splash, fg_color="#000000", border_width=1, border_color="#333333", corner_radius=0)
    border.pack(fill="both", expand=True)

    png = ASSETS_DIR / "icon.png"
    if png.exists():
        img = ctk.CTkImage(light_image=Image.open(png), dark_image=Image.open(png), size=(92, 92))
        ctk.CTkLabel(border, image=img, text="").pack(pady=(30, 8))

    ctk.CTkLabel(
        border,
        text="NULLCRYPT 101",
        font=ctk.CTkFont(family="Segoe UI", size=24, weight="bold"),
        text_color="#FFFFFF",
    ).pack()
    ctk.CTkLabel(
        border,
        text="by Black Demon  |  101 HUB",
        font=ctk.CTkFont(family="Segoe UI", size=12),
        text_color="#888888",
    ).pack(pady=(2, 16))

    bar = ctk.CTkProgressBar(border, width=260, height=4, progress_color="#FFFFFF", fg_color="#222222")
    bar.pack()
    bar.set(1.0)

    def launch_main() -> None:
        splash.destroy()
        log.info("Launching NULLCRYPT 101 main window")
        app = NullCryptApp()
        app.mainloop()

    splash.after(700, launch_main)
    splash.mainloop()


if __name__ == "__main__":
    # Enforce local workspace cwd when launched directly
    if not getattr(sys, "frozen", False):
        os.chdir(Path(__file__).resolve().parent)
    show_splash_and_launch()
