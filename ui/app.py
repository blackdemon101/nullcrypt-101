"""Root CustomTkinter Application Window, Router, Status Bar & Timers."""

from __future__ import annotations

import customtkinter as ctk

from core.settings_manager import settings_manager
from core.utils import ASSETS_DIR, get_logger
from core.vault_engine import vault_singleton
from ui.about import AboutPage
from ui.asymmetric_lab import AsymmetricLabPage
from ui.batch import BatchPage
from ui.classical import ClassicalPage
from ui.encoder import EncoderPage
from ui.file_cipher import FileCipherPage
from ui.hash_tools import HashToolsPage
from ui.home import HomePage
from ui.keygen import KeygenPage
from ui.multi_layer import MultiLayerPage
from ui.python_obfuscator import PythonObfuscatorPage
from ui.settings import SettingsPage
from ui.shredder import ShredderPage
from ui.sidebar import Sidebar
from ui.stego import StegoPage
from ui.text_cipher import TextCipherPage
from ui.theme import get_palette, make_font
from ui.vault import VaultPage

log = get_logger("nullcrypt.app")

PAGE_MAP = {
    "home": HomePage,
    "text": TextCipherPage,
    "file": FileCipherPage,
    "python": PythonObfuscatorPage,
    "asym": AsymmetricLabPage,
    "layers": MultiLayerPage,
    "keys": KeygenPage,
    "vault": VaultPage,
    "hash": HashToolsPage,
    "encode": EncoderPage,
    "classic": ClassicalPage,
    "stego": StegoPage,
    "batch": BatchPage,
    "shred": ShredderPage,
    "settings": SettingsPage,
    "about": AboutPage,
}


class NullCryptApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title("NULLCRYPT 101 — by Black Demon | 101 HUB")
        self.geometry("1200x750")
        self.minsize(900, 600)

        import sys
        ico = ASSETS_DIR / "icon.ico"
        png = ASSETS_DIR / "icon.png"
        try:
            if sys.platform.startswith("win") and ico.exists():
                self.iconbitmap(str(ico))
            elif png.exists():
                from PIL import Image, ImageTk

                self._tk_icon = ImageTk.PhotoImage(Image.open(png).resize((64, 64)))
                self.iconphoto(True, self._tk_icon)
        except Exception:
            pass

        op = int(settings_manager.get("window_opacity", 100))
        try:
            self.attributes("-alpha", max(0.9, min(1.0, op / 100.0)))
        except Exception:
            pass

        self._clip_timer_id: str | None = None
        self._last_copied: str = ""
        self._pages: dict[str, ctk.CTkFrame] = {}
        self._current_page_key = "home"

        self._build_shell()
        self.navigate("home")
        self.after(1000, self._poll_timers)

    def _build_shell(self) -> None:
        pal = get_palette()
        self.configure(fg_color=pal["bg"])

        self.main_container = ctk.CTkFrame(self, fg_color=pal["bg"], corner_radius=0)
        self.main_container.pack(fill="both", expand=True)

        side_dir = "right" if settings_manager.is_rtl else "left"
        self.sidebar = Sidebar(self.main_container, on_select=self.navigate)
        self.sidebar.pack(side=side_dir, fill="y")

        # Vertical border line between sidebar & content
        self.sep = ctk.CTkFrame(self.main_container, width=1, fg_color=pal["border"], corner_radius=0)
        self.sep.pack(side=side_dir, fill="y")

        self.content_area = ctk.CTkFrame(self.main_container, fg_color=pal["bg"], corner_radius=0)
        self.content_area.pack(side=side_dir, fill="both", expand=True)

        # Bottom Status Bar
        self.status_bar = ctk.CTkFrame(self, height=28, fg_color=pal["sidebar"], corner_radius=0)
        self.status_bar.pack(side="bottom", fill="x")
        self.status_bar.pack_propagate(False)
        ctk.CTkFrame(self, height=1, fg_color=pal["border"]).pack(side="bottom", fill="x")

        self.st_op_lbl = ctk.CTkLabel(
            self.status_bar,
            text=f"  {settings_manager.tr('ready', 'Ready')}",
            font=make_font("small", mono=True),
            text_color="#CCCCCC",
            anchor="w",
        )
        self.st_op_lbl.pack(side="left", padx=(8, 12))

        self.st_time_lbl = ctk.CTkLabel(
            self.status_bar,
            text="Elapsed: 0.00s",
            font=make_font("small", mono=True),
            text_color="#888888",
        )
        self.st_time_lbl.pack(side="left", padx=12)

        self.st_ver_lbl = ctk.CTkLabel(
            self.status_bar,
            text=f"{settings_manager.tr('offline_badge')}  |  v1.0.0  ",
            font=make_font("small", mono=True),
            text_color="#666666",
        )
        self.st_ver_lbl.pack(side="right", padx=(12, 8))

        self.st_vault_lbl = ctk.CTkLabel(
            self.status_bar,
            text=settings_manager.tr("vault_locked"),
            font=make_font("small", mono=True),
            text_color="#AAAAAA",
        )
        self.st_vault_lbl.pack(side="right", padx=12)

    def navigate(self, key: str) -> None:
        if key not in PAGE_MAP:
            return
        if self._current_page_key in self._pages:
            self._pages[self._current_page_key].pack_forget()
        if key not in self._pages:
            self._pages[key] = PAGE_MAP[key](self.content_area, self)
        page = self._pages[key]
        page.pack(fill="both", expand=True)
        self._current_page_key = key
        self.sidebar.set_active(key)
        if hasattr(page, "on_show"):
            page.on_show()

    def rebuild_ui(self, restore_key: str = "home") -> None:
        """Rebuild shell cleanly when theme, language/RTL, or font size changes."""
        for p in self._pages.values():
            p.destroy()
        self._pages.clear()
        self.main_container.destroy()
        self.status_bar.destroy()
        for w in list(self.winfo_children()):
            w.destroy()
        self._build_shell()
        self.navigate(restore_key)

    def set_status(self, message: str, elapsed: float = 0.0) -> None:
        self.st_op_lbl.configure(text=f"  {message}")
        self.st_time_lbl.configure(text=f"Elapsed: {elapsed:.2f}s")

    def update_vault_status(self) -> None:
        txt = (
            settings_manager.tr("vault_unlocked", "Vault: Unlocked")
            if vault_singleton.is_unlocked
            else settings_manager.tr("vault_locked", "Vault: Locked")
        )
        self.st_vault_lbl.configure(text=txt, text_color="#FFFFFF" if vault_singleton.is_unlocked else "#888888")

    def copy_with_autoclear(self, text: str, auto_clear: bool = True) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()
        self._last_copied = text
        if self._clip_timer_id is not None:
            try:
                self.after_cancel(self._clip_timer_id)
            except Exception:
                pass
            self._clip_timer_id = None
        if auto_clear:
            sec = int(settings_manager.get("clipboard_clear_sec", 30))
            self._clip_timer_id = self.after(sec * 1000, self._clear_clipboard_if_unchanged)

    def _clear_clipboard_if_unchanged(self) -> None:
        try:
            if self.clipboard_get() == self._last_copied:
                self.clipboard_clear()
                self._last_copied = ""
                self.set_status("Clipboard auto-cleared", 0.0)
        except Exception:
            pass
        self._clip_timer_id = None

    def _poll_timers(self) -> None:
        try:
            timeout = int(settings_manager.get("vault_autolock_sec", 300))
            if vault_singleton.check_autolock(timeout):
                self.update_vault_status()
                if self._current_page_key == "vault" and "vault" in self._pages:
                    self._pages["vault"].on_show()
                self.set_status("Vault auto-locked due to inactivity", 0.0)
        except Exception as exc:
            log.warning("Timer poll warning: %s", exc)
        self.after(2000, self._poll_timers)
