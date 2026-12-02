"""Application Settings UI Tab (Section 3.14)."""

from __future__ import annotations

from tkinter import filedialog

import customtkinter as ctk

from core.settings_manager import settings_manager
from core.symmetric import list_algorithms
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry


class SettingsPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "APPLICATION SETTINGS",
            "Theme (Pure Black / Dark Grey) • Language (English / Arabic RTL) • Defaults • Vault & Clipboard Timers • Threads • Opacity",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        card = style_card(scroll)
        card.pack(fill="x", pady=(0, 12))
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=18, pady=16)

        self.theme_cb = self._row_combo(inner, "Theme:", ["Pure Black", "Dark Grey"], settings_manager.get("theme", "Pure Black"))
        self.lang_cb = self._row_combo(inner, "Language / Layout:", ["English", "Arabic"], settings_manager.get("language", "English"))
        self.alg_cb = self._row_combo(inner, "Default Algorithm:", list_algorithms(), settings_manager.get("default_algorithm", "AES-256-GCM"))
        self.kdf_cb = self._row_combo(inner, "Default KDF:", ["Argon2id", "PBKDF2", "scrypt", "bcrypt", "None"], settings_manager.get("default_kdf", "Argon2id"))
        self.font_cb = self._row_combo(inner, "Font Size:", ["Small", "Medium", "Large"], settings_manager.get("font_size", "Medium"))

        self.autolock_ent = self._row_entry(inner, "Vault Auto-Lock (sec):", str(settings_manager.get("vault_autolock_sec", 300)))
        self.clip_ent = self._row_entry(inner, "Clipboard Auto-Clear (sec):", str(settings_manager.get("clipboard_clear_sec", 30)))
        self.threads_ent = self._row_entry(inner, "Batch Thread Count:", str(settings_manager.get("batch_threads", 4)))

        out_row = ctk.CTkFrame(inner, fg_color="transparent")
        out_row.pack(fill="x", pady=6)
        ctk.CTkLabel(out_row, text="Default Output Dir:", width=210, anchor="w", font=make_font("body")).pack(side="left")
        self.out_ent = style_entry(out_row)
        self.out_ent.insert(0, str(settings_manager.get("default_output_dir", "")))
        self.out_ent.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(out_row, "Browse", command=self._pick_dir, primary=False, width=90).pack(side="left")

        op_row = ctk.CTkFrame(inner, fg_color="transparent")
        op_row.pack(fill="x", pady=8)
        ctk.CTkLabel(op_row, text="Window Opacity (90–100%):", width=210, anchor="w", font=make_font("body")).pack(side="left")
        self.op_slider = ctk.CTkSlider(
            op_row, from_=90, to=100, number_of_steps=10, width=220,
            progress_color="#FFFFFF", button_color="#FFFFFF", button_hover_color="#CCCCCC",
            command=self._on_opacity_drag,
        )
        cur_op = int(settings_manager.get("window_opacity", 100))
        self.op_slider.set(cur_op)
        self.op_slider.pack(side="left", padx=(0, 10))
        self.op_lbl = ctk.CTkLabel(op_row, text=f"{cur_op}%", font=make_font("body", mono=True))
        self.op_lbl.pack(side="left")

        btn_row = ctk.CTkFrame(inner, fg_color="transparent")
        btn_row.pack(fill="x", pady=(14, 0))
        style_button(btn_row, "Save & Apply Settings", command=self._save_apply, primary=True, width=180).pack(side="left")

    def _row_combo(self, parent, label: str, values: list[str], current: str) -> ctk.CTkComboBox:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=6)
        ctk.CTkLabel(row, text=label, width=210, anchor="w", font=make_font("body")).pack(side="left")
        cb = style_combo(row, values=values, width=260)
        cb.set(current if current in values else values[0])
        cb.pack(side="left")
        return cb

    def _row_entry(self, parent, label: str, current: str) -> ctk.CTkEntry:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=6)
        ctk.CTkLabel(row, text=label, width=210, anchor="w", font=make_font("body")).pack(side="left")
        ent = style_entry(row, width=260)
        ent.insert(0, current)
        ent.pack(side="left")
        return ent

    def _pick_dir(self) -> None:
        dp = filedialog.askdirectory()
        if dp:
            self.out_ent.delete(0, "end")
            self.out_ent.insert(0, dp)

    def _on_opacity_drag(self, val: float) -> None:
        pct = int(round(val))
        self.op_lbl.configure(text=f"{pct}%")
        self.app.attributes("-alpha", pct / 100.0)

    def _save_apply(self) -> None:
        settings_manager.data["theme"] = self.theme_cb.get()
        settings_manager.data["language"] = self.lang_cb.get()
        settings_manager.data["default_algorithm"] = self.alg_cb.get()
        settings_manager.data["default_kdf"] = self.kdf_cb.get()
        settings_manager.data["font_size"] = self.font_cb.get()
        settings_manager.data["vault_autolock_sec"] = max(0, int(self.autolock_ent.get() or 300))
        settings_manager.data["clipboard_clear_sec"] = max(5, int(self.clip_ent.get() or 30))
        settings_manager.data["batch_threads"] = max(1, min(32, int(self.threads_ent.get() or 4)))
        settings_manager.data["default_output_dir"] = self.out_ent.get().strip()
        settings_manager.data["window_opacity"] = int(round(self.op_slider.get()))
        settings_manager.save()
        self.app.rebuild_ui("settings")
