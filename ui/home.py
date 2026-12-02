"""Home Dashboard Tab: Wordmark, 4 Stat Cards, Quick Actions, Recent Activity."""

from __future__ import annotations

import customtkinter as ctk

from core.settings_manager import settings_manager
from core.utils import activity_store
from core.vault_engine import vault_singleton
from ui.theme import BasePage, make_font, style_button, style_card


class HomePage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=24, pady=18)

        # Centered Wordmark Hero
        hero = ctk.CTkFrame(scroll, fg_color="transparent")
        hero.pack(fill="x", pady=(10, 18))
        ctk.CTkLabel(
            hero,
            text="NULLCRYPT 101",
            font=ctk.CTkFont(family="Segoe UI", size=38, weight="bold"),
            text_color="#FFFFFF",
        ).pack()
        ctk.CTkLabel(
            hero,
            text=settings_manager.tr("app_subtitle", "by Black Demon | 101 HUB"),
            font=make_font("body"),
            text_color=self.pal["muted"],
        ).pack(pady=(2, 4))
        ctk.CTkLabel(
            hero,
            text="100% OFFLINE • ZERO NETWORK CALLS • ZERO TELEMETRY",
            font=make_font("small", bold=True),
            text_color="#555555",
        ).pack()

        # 4 Stat Cards
        stats_row = ctk.CTkFrame(scroll, fg_color="transparent")
        stats_row.pack(fill="x", pady=(6, 18))
        for i in range(4):
            stats_row.grid_columnconfigure(i, weight=1, uniform="stats")

        self.stat_labels: dict[str, ctk.CTkLabel] = {}
        stat_defs = [
            ("files", settings_manager.tr("stat_files", "Files Encrypted")),
            ("keys", settings_manager.tr("stat_keys", "Keys Generated")),
            ("vault", settings_manager.tr("stat_vault", "Vault Entries")),
            ("ops", settings_manager.tr("stat_ops", "Total Operations")),
        ]
        for idx, (skey, stitle) in enumerate(stat_defs):
            card = style_card(stats_row)
            card.grid(row=0, column=idx, sticky="ew", padx=6)
            val_lbl = ctk.CTkLabel(
                card,
                text="0",
                font=ctk.CTkFont(family="Consolas", size=28, weight="bold"),
                text_color="#FFFFFF",
            )
            val_lbl.pack(pady=(16, 2))
            ctk.CTkLabel(
                card,
                text=stitle,
                font=make_font("small"),
                text_color=self.pal["muted"],
            ).pack(pady=(0, 14))
            self.stat_labels[skey] = val_lbl

        # Quick Actions
        qa_card = style_card(scroll)
        qa_card.pack(fill="x", padx=6, pady=(0, 16))
        ctk.CTkLabel(
            qa_card,
            text=settings_manager.tr("quick_actions", "QUICK ACTIONS"),
            font=make_font("small", bold=True),
            text_color=self.pal["muted"],
            anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 8))

        btn_row = ctk.CTkFrame(qa_card, fg_color="transparent")
        btn_row.pack(fill="x", padx=16, pady=(0, 14))
        actions = [
            ("Encrypt File", lambda: self.app.navigate("file"), True),
            ("Encrypt Text", lambda: self.app.navigate("text"), False),
            ("Generate Key", lambda: self.app.navigate("keys"), False),
            ("Open Vault", lambda: self.app.navigate("vault"), False),
            ("50-Layer Stack", lambda: self.app.navigate("layers"), False),
        ]
        for label, cmd, primary in actions:
            style_button(btn_row, label, command=cmd, primary=primary, width=140, height=36).pack(
                side="left", padx=(0, 10)
            )

        # Recent Activity List
        act_card = style_card(scroll)
        act_card.pack(fill="both", expand=True, padx=6, pady=(0, 10))
        ctk.CTkLabel(
            act_card,
            text=settings_manager.tr("recent_activity", "RECENT ACTIVITY (LOCAL ONLY)"),
            font=make_font("small", bold=True),
            text_color=self.pal["muted"],
            anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 8))

        self.recent_box = ctk.CTkFrame(act_card, fg_color="transparent")
        self.recent_box.pack(fill="both", expand=True, padx=16, pady=(0, 14))

        self.on_show()

    def on_show(self) -> None:
        snap = activity_store.snapshot()
        self.stat_labels["files"].configure(text=str(snap["files_encrypted"]))
        self.stat_labels["keys"].configure(text=str(snap["keys_generated"]))
        self.stat_labels["ops"].configure(text=str(snap["total_operations"]))
        if vault_singleton.is_unlocked:
            vault_cnt = str(len(vault_singleton.list_entries()))
        else:
            vault_cnt = "Locked"
        self.stat_labels["vault"].configure(text=vault_cnt)

        for w in self.recent_box.winfo_children():
            w.destroy()
        recent = snap["recent"]
        if not recent:
            ctk.CTkLabel(
                self.recent_box,
                text="No operations recorded yet in this workspace.",
                font=make_font("small"),
                text_color="#555555",
                anchor="w",
            ).pack(fill="x", pady=8)
            return

        for item in recent:
            row = ctk.CTkFrame(self.recent_box, fg_color="#121212", corner_radius=4)
            row.pack(fill="x", pady=2)
            ctk.CTkLabel(
                row,
                text=f"[{item.get('timestamp', '')}]  {item.get('action', '')}",
                font=make_font("small", bold=True, mono=True),
                text_color="#FFFFFF",
                width=270,
                anchor="w",
            ).pack(side="left", padx=10, pady=6)
            ctk.CTkLabel(
                row,
                text=str(item.get("detail", "")),
                font=make_font("small", mono=True),
                text_color="#888888",
                anchor="w",
            ).pack(side="left", fill="x", expand=True, padx=(0, 10), pady=6)
