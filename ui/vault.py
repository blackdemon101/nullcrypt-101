"""Internal AES-256-GCM Password & Key Vault UI Tab (Section 3.7 & Section 6)."""

from __future__ import annotations

from tkinter import filedialog, simpledialog

import customtkinter as ctk

from core.keygen_engine import generate_password
from core.utils import activity_store
from core.vault_engine import vault_singleton
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


CATEGORIES = ["All", "Encryption Keys", "Passwords", "API Keys", "Notes", "Custom"]


class VaultPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "ENCRYPTED VAULT (AES-256-GCM + ARGON2ID)",
            "data/vault.nullcrypt • Atomic Integrity-Verified Writes • Lockout Protection • 30s Clipboard Auto-Clear • Audit • KeePass/CSV/JSON",
        )
        self._selected_id: str | None = None

        self.container = ctk.CTkFrame(self, fg_color="transparent")
        self.container.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        self._build_lock_screen()
        self._build_unlocked_screen()
        self._refresh_view()

    def _build_lock_screen(self) -> None:
        self.lock_frame = style_card(self.container)
        inner = ctk.CTkFrame(self.lock_frame, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(inner, text="▣", font=ctk.CTkFont(size=42), text_color="#FFFFFF").pack(pady=(0, 8))
        self.lock_title = ctk.CTkLabel(inner, text="VAULT LOCKED", font=make_font("title", bold=True))
        self.lock_title.pack(pady=(0, 4))
        self.lock_sub = ctk.CTkLabel(inner, text="Enter master password to decrypt AES-256-GCM vault", font=make_font("small"), text_color=self.pal["muted"])
        self.lock_sub.pack(pady=(0, 14))

        self.master_pw = style_entry(inner, placeholder="Master password...", show="•", width=300)
        self.master_pw.pack(pady=(0, 10))
        self.master_pw.bind("<Return>", lambda _e: self._unlock_or_create())

        btn_row = ctk.CTkFrame(inner, fg_color="transparent")
        btn_row.pack()
        self.unlock_btn = style_button(btn_row, "Unlock Vault", command=self._unlock_or_create, primary=True, width=145)
        self.unlock_btn.pack(side="left", padx=4)
        style_button(btn_row, "Create New Vault", command=self._create_new, primary=False, width=145).pack(side="left", padx=4)

    def _build_unlocked_screen(self) -> None:
        self.main_frame = ctk.CTkFrame(self.container, fg_color="transparent")

        top = style_card(self.main_frame)
        top.pack(fill="x", pady=(0, 10))
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=12, pady=10)

        self.search_entry = style_entry(r1, placeholder="Search label, tag, username...", width=230)
        self.search_entry.pack(side="left", padx=(0, 8))
        self.search_entry.bind("<KeyRelease>", lambda _e: self._reload_entries())

        self.cat_filter = style_combo(r1, values=CATEGORIES, command=lambda _c: self._reload_entries(), width=150)
        self.cat_filter.set("All")
        self.cat_filter.pack(side="left", padx=(0, 8))

        style_button(r1, "+ New Entry", command=self._new_entry_form, primary=True, width=110).pack(side="left", padx=(0, 6))
        style_button(r1, "Audit", command=self._audit, primary=False, width=75).pack(side="left", padx=(0, 6))
        style_button(r1, "Import", command=self._import_menu, primary=False, width=75).pack(side="left", padx=(0, 6))
        style_button(r1, "Export", command=self._export_menu, primary=False, width=75).pack(side="left", padx=(0, 6))
        style_button(r1, "Backup", command=self._backup, primary=False, width=75).pack(side="left", padx=(0, 6))
        style_button(r1, "Lock Vault", command=self._lock, primary=False, width=95).pack(side="right")

        split = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        split.pack(fill="both", expand=True)
        split.grid_columnconfigure(0, weight=2)
        split.grid_columnconfigure(1, weight=3)
        split.grid_rowconfigure(0, weight=1)

        list_card = style_card(split)
        list_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(list_card, text="VAULT ENTRIES", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(10, 4))
        self.entries_scroll = ctk.CTkScrollableFrame(list_card, fg_color="#0D0D0D")
        self.entries_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        det_card = style_card(split)
        det_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(det_card, text="ENTRY EDITOR", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=14, pady=(10, 6))

        form = ctk.CTkScrollableFrame(det_card, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=14, pady=(0, 10))

        self.f_label = self._field(form, "Label:")
        self.f_cat = self._combo_field(form, "Category:", CATEGORIES[1:])
        self.f_user = self._field(form, "Username:")

        pw_row = ctk.CTkFrame(form, fg_color="transparent")
        pw_row.pack(fill="x", pady=4)
        ctk.CTkLabel(pw_row, text="Password:", width=105, anchor="w", font=make_font("small")).pack(side="left")
        self.f_pw = style_entry(pw_row, show="•")
        self.f_pw.pack(side="left", fill="x", expand=True, padx=(0, 6))
        style_button(pw_row, "Copy", command=self._copy_pw, primary=False, width=60).pack(side="left", padx=(0, 4))
        style_button(pw_row, "Gen", command=self._gen_inline_pw, primary=False, width=55).pack(side="left")

        self.f_alg = self._field(form, "Algorithm:")
        self.f_tags = self._field(form, "Tags (csv):")
        self.f_key = self._field(form, "Key Material:")

        ctk.CTkLabel(form, text="Notes:", font=make_font("small"), anchor="w").pack(fill="x", pady=(6, 2))
        self.f_notes = style_textbox(form, height=90)
        self.f_notes.pack(fill="x", pady=(0, 8))

        self.meta_lbl = ctk.CTkLabel(form, text="", font=make_font("small", mono=True), text_color="#666666", anchor="w")
        self.meta_lbl.pack(fill="x", pady=(0, 8))

        btns = ctk.CTkFrame(form, fg_color="transparent")
        btns.pack(fill="x")
        style_button(btns, "Save Entry", command=self._save_entry, primary=True, width=120).pack(side="left", padx=(0, 8))
        style_button(btns, "Delete Entry", command=self._delete_entry, primary=False, width=120).pack(side="left")

    def _field(self, parent, label: str) -> ctk.CTkEntry:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=4)
        ctk.CTkLabel(row, text=label, width=105, anchor="w", font=make_font("small")).pack(side="left")
        ent = style_entry(row)
        ent.pack(side="left", fill="x", expand=True)
        return ent

    def _combo_field(self, parent, label: str, values: list[str]) -> ctk.CTkComboBox:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=4)
        ctk.CTkLabel(row, text=label, width=105, anchor="w", font=make_font("small")).pack(side="left")
        cb = style_combo(row, values=values)
        cb.set(values[0])
        cb.pack(side="left", fill="x", expand=True)
        return cb

    def on_show(self) -> None:
        self._refresh_view()

    def _refresh_view(self) -> None:
        if vault_singleton.is_unlocked:
            self.lock_frame.pack_forget()
            self.main_frame.pack(fill="both", expand=True)
            self._reload_entries()
        else:
            self.main_frame.pack_forget()
            self.lock_frame.pack(fill="both", expand=True)
            if not vault_singleton.exists:
                self.lock_title.configure(text="INITIALIZE VAULT")
                self.lock_sub.configure(text="No data/vault.nullcrypt found. Enter a master password and click Create New Vault.")
            else:
                self.lock_title.configure(text="VAULT LOCKED")
                self.lock_sub.configure(text="Enter master password to unlock AES-256-GCM vault")
        self.app.update_vault_status()

    def _unlock_or_create(self) -> None:
        pw = self.master_pw.get()
        if not pw:
            self.show_error("Password Required", "Enter master password.")
            return
        if not vault_singleton.exists:
            self._create_new()
            return

        def work():
            vault_singleton.unlock(pw)

        def ok(_r):
            self.master_pw.delete(0, "end")
            self._refresh_view()
            activity_store.record("Vault Unlocked", "AES-256-GCM session opened")

        self.run_async(work, on_success=ok, status_text="Deriving Argon2id key & unlocking vault...")

    def _create_new(self) -> None:
        pw = self.master_pw.get()
        if len(pw) < 4:
            self.show_error("Weak Master Password", "Master password must be at least 4 characters.")
            return

        def work():
            vault_singleton.create(pw)

        def ok(_r):
            self.master_pw.delete(0, "end")
            self._refresh_view()
            activity_store.record("Vault Created", "Initialized data/vault.nullcrypt")

        self.run_async(work, on_success=ok, status_text="Creating encrypted vault...")

    def _lock(self) -> None:
        vault_singleton.lock()
        self._selected_id = None
        self._refresh_view()

    def _reload_entries(self) -> None:
        if not vault_singleton.is_unlocked:
            return
        for w in self.entries_scroll.winfo_children():
            w.destroy()
        entries = vault_singleton.list_entries(self.search_entry.get(), self.cat_filter.get())
        if not entries:
            ctk.CTkLabel(self.entries_scroll, text="No matching entries.", text_color="#666666", font=make_font("small")).pack(pady=16)
            return
        for e in entries:
            active = e["id"] == self._selected_id
            btn = ctk.CTkButton(
                self.entries_scroll,
                text=f"{e['label']}  [{e['category']}]\n{e.get('username', '')}",
                anchor="w",
                fg_color="#262626" if active else "#141414",
                hover_color="#222222",
                text_color="#FFFFFF",
                border_width=1,
                border_color="#FFFFFF" if active else "#2A2A2A",
                font=make_font("small"),
                height=44,
                command=lambda ent=e: self._select_entry(ent),
            )
            btn.pack(fill="x", pady=2, padx=2)

    def _select_entry(self, e: dict) -> None:
        self._selected_id = e["id"]
        self.f_label.delete(0, "end"); self.f_label.insert(0, e.get("label", ""))
        self.f_cat.set(e.get("category", "Passwords"))
        self.f_user.delete(0, "end"); self.f_user.insert(0, e.get("username", ""))
        self.f_pw.delete(0, "end"); self.f_pw.insert(0, e.get("password", ""))
        self.f_alg.delete(0, "end"); self.f_alg.insert(0, e.get("algorithm", ""))
        self.f_tags.delete(0, "end"); self.f_tags.insert(0, ", ".join(e.get("tags", [])))
        self.f_key.delete(0, "end"); self.f_key.insert(0, e.get("key_material") or "")
        self.f_notes.delete("1.0", "end"); self.f_notes.insert("1.0", e.get("notes", ""))
        self.meta_lbl.configure(text=f"Created: {e.get('created_at')} | Last Used: {e.get('last_used')}")
        self._reload_entries()

    def _new_entry_form(self) -> None:
        self._selected_id = None
        for ent in (self.f_label, self.f_user, self.f_pw, self.f_alg, self.f_tags, self.f_key):
            ent.delete(0, "end")
        self.f_cat.set("Passwords")
        self.f_alg.insert(0, "AES-256-GCM")
        self.f_notes.delete("1.0", "end")
        self.meta_lbl.configure(text="New Entry")
        self._reload_entries()

    def _save_entry(self) -> None:
        lbl = self.f_label.get().strip()
        if not lbl:
            self.show_error("Validation", "Entry label is required.")
            return
        tags = [t.strip() for t in self.f_tags.get().split(",") if t.strip()]
        km = self.f_key.get().strip() or None
        kwargs = dict(
            label=lbl,
            category=self.f_cat.get(),
            username=self.f_user.get(),
            password=self.f_pw.get(),
            notes=self.f_notes.get("1.0", "end-1c"),
            tags=tags,
            algorithm=self.f_alg.get(),
            key_material=km,
        )
        if self._selected_id:
            vault_singleton.update_entry(self._selected_id, **kwargs)
        else:
            created = vault_singleton.add_entry(**kwargs)
            self._selected_id = created["id"]
        self._reload_entries()
        self.app.set_status("Vault saved atomically", 0.0)

    def _delete_entry(self) -> None:
        if not self._selected_id:
            return
        vault_singleton.delete_entry(self._selected_id)
        self._new_entry_form()

    def _copy_pw(self) -> None:
        pw = self.f_pw.get()
        if pw:
            self.copy_to_clipboard(pw, auto_clear=True)
            if self._selected_id:
                vault_singleton.mark_used(self._selected_id)

    def _gen_inline_pw(self) -> None:
        res = generate_password("Random", length=24)
        self.f_pw.delete(0, "end")
        self.f_pw.insert(0, res["password"])

    def _audit(self) -> None:
        rep = vault_singleton.audit_passwords()
        lines = [f"Total Entries: {rep['total']}", f"Weak Passwords: {len(rep['weak'])}", f"Reused Passwords: {len(rep['reused'])}"]
        for w in rep["weak"][:10]:
            lines.append(f"  [WEAK] {w['label']}: {w['reason']}")
        for r in rep["reused"][:10]:
            lines.append(f"  [REUSED x{r['count']}] {r['label']}")
        self.show_info("Vault Password Audit", "\n".join(lines))

    def _import_menu(self) -> None:
        fp = filedialog.askopenfilename(filetypes=[("CSV / JSON / KeePass XML", "*.csv *.json *.xml")])
        if not fp:
            return
        try:
            ext = fp.lower().rsplit(".", 1)[-1]
            if ext == "csv":
                n = vault_singleton.import_csv(fp)
            elif ext == "json":
                n = vault_singleton.import_json(fp)
            elif ext == "xml":
                n = vault_singleton.import_keepass_xml(fp)
            else:
                raise ValueError("Unsupported import format")
            self._reload_entries()
            self.show_info("Import Complete", f"Imported {n} entries.")
        except Exception as exc:
            self.show_error("Import Failed", str(exc))

    def _export_menu(self) -> None:
        fp = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("Encrypted JSON", "*.json"), ("Plaintext CSV", "*.csv")])
        if not fp:
            return
        try:
            if fp.lower().endswith(".csv"):
                pw = simpledialog.askstring("Master Password Verification", "Confirm vault master password to export CSV:", show="*", parent=self.winfo_toplevel())
                if not pw:
                    return
                vault_singleton.export_csv(fp, pw)
            else:
                pw = simpledialog.askstring("Export Encryption Password", "Enter password to encrypt exported JSON:", show="*", parent=self.winfo_toplevel())
                if not pw:
                    return
                vault_singleton.export_encrypted_json(fp, pw)
            self.show_info("Export Complete", f"Exported vault to:\n{fp}")
        except Exception as exc:
            self.show_error("Export Failed", str(exc))

    def _backup(self) -> None:
        fp = filedialog.asksaveasfilename(defaultextension=".nullcrypt", filetypes=[("NullCrypt Vault Backup", "*.nullcrypt")])
        if fp:
            vault_singleton.backup_to(fp)
            self.show_info("Backup Complete", f"Backed up vault to:\n{fp}")
