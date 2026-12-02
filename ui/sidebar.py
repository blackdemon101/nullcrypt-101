"""Left Navigation Sidebar (200px) with white 3px active indicator."""

from __future__ import annotations

from typing import Callable

import customtkinter as ctk

from core.settings_manager import settings_manager
from ui.theme import get_palette, make_font


NAV_ITEMS = [
    ("home", "●", "nav_home", "Home"),
    ("text", "¶", "nav_text", "Text"),
    ("file", "▤", "nav_file", "File"),
    ("python", "λ", "nav_python", "Python"),
    ("asym", "⚷", "nav_asym", "Asymmetric"),
    ("layers", "≡", "nav_layers", "Layers"),
    ("keys", "⌘", "nav_keys", "Keys"),
    ("vault", "▣", "nav_vault", "Vault"),
    ("hash", "#", "nav_hash", "Hash"),
    ("encode", "⇄", "nav_encode", "Encode"),
    ("classic", "◈", "nav_classic", "Classic"),
    ("stego", "◐", "nav_stego", "Stego"),
    ("batch", "▤", "nav_batch", "Batch"),
    ("shred", "✕", "nav_shred", "Shred"),
]

BOTTOM_ITEMS = [
    ("settings", "⚙", "nav_settings", "Settings"),
    ("about", "ℹ", "nav_about", "About"),
]


class Sidebar(ctk.CTkFrame):
    def __init__(self, master, on_select: Callable[[str], None], **kwargs) -> None:
        pal = get_palette()
        super().__init__(
            master,
            width=200,
            fg_color=pal["sidebar"],
            corner_radius=0,
            border_width=0,
            **kwargs,
        )
        self.pack_propagate(False)
        self.pal = pal
        self.on_select = on_select
        self.active_key = "home"
        self._rows: dict[str, tuple[ctk.CTkFrame, ctk.CTkFrame, ctk.CTkButton]] = {}

        # Brand mark at top of sidebar
        brand = ctk.CTkFrame(self, fg_color="transparent")
        brand.pack(fill="x", padx=14, pady=(14, 10))
        ctk.CTkLabel(
            brand,
            text="101  NULLCRYPT",
            font=make_font("heading", bold=True),
            text_color="#FFFFFF",
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            brand,
            text="BLACK DEMON | 101 HUB",
            font=make_font("small"),
            text_color="#666666",
            anchor="w",
        ).pack(fill="x")

        ctk.CTkFrame(self, height=1, fg_color="#222222").pack(fill="x", padx=10, pady=(0, 6))

        # Scrollable nav area so smaller 600px height windows still reach every item cleanly
        self.nav_scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color="#222222",
            scrollbar_button_hover_color="#444444",
        )
        self.nav_scroll.pack(fill="both", expand=True, padx=0, pady=0)

        for key, icon, tr_key, fallback in NAV_ITEMS:
            self._add_nav_row(self.nav_scroll, key, icon, settings_manager.tr(tr_key, fallback))

        ctk.CTkFrame(self, height=1, fg_color="#2A2A2A").pack(fill="x", padx=12, pady=6)

        bottom = ctk.CTkFrame(self, fg_color="transparent")
        bottom.pack(fill="x", pady=(0, 10))
        for key, icon, tr_key, fallback in BOTTOM_ITEMS:
            self._add_nav_row(bottom, key, icon, settings_manager.tr(tr_key, fallback))

        self.set_active("home")

    def _add_nav_row(self, parent, key: str, icon: str, label: str) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent", height=32)
        row.pack(fill="x", padx=4, pady=1)
        row.pack_propagate(False)

        indicator = ctk.CTkFrame(row, width=3, fg_color="transparent", corner_radius=0)
        side = "right" if settings_manager.is_rtl else "left"
        indicator.pack(side=side, fill="y")

        btn = ctk.CTkButton(
            row,
            text=f"  {icon}   {label}",
            anchor="e" if settings_manager.is_rtl else "w",
            fg_color="transparent",
            hover_color="#1A1A1A",
            text_color="#777777",
            corner_radius=2,
            height=30,
            font=make_font("body"),
            command=lambda k=key: self.select(k),
        )
        btn.pack(side=side, fill="both", expand=True, padx=(4, 4))
        self._rows[key] = (row, indicator, btn)

    def select(self, key: str) -> None:
        self.set_active(key)
        self.on_select(key)

    def set_active(self, key: str) -> None:
        self.active_key = key
        for k, (_, indicator, btn) in self._rows.items():
            if k == key:
                indicator.configure(fg_color="#FFFFFF")
                btn.configure(text_color="#FFFFFF", fg_color="#161616", font=make_font("body", bold=True))
            else:
                indicator.configure(fg_color="transparent")
                btn.configure(text_color="#777777", fg_color="transparent", font=make_font("body"))
