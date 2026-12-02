"""Secure File, Folder & Free-Space Shredder UI Tab (Section 3.13)."""

from __future__ import annotations

import threading
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from core.shredder import shred_file, shred_folder, wipe_free_space
from core.utils import activity_store, format_bytes
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class ShredderPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "SECURE FILE & FREE-SPACE SHREDDER",
            "DoD 5220.22-M (7 passes) • Gutmann (35 passes) • PRNG (1 pass) • Zero-Fill • Custom Passes • Post-Shred Verification",
        )
        self._cancel = threading.Event()

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))

        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Target Path:", width=105, anchor="w", font=make_font("body", bold=True)).pack(side="left")
        self.target_entry = style_entry(r1, placeholder="Select file, folder, or drive directory (for free-space wipe)...")
        self.target_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(r1, "Pick File", command=self._pick_file, primary=False, width=90).pack(side="left", padx=(0, 6))
        style_button(r1, "Pick Folder", command=self._pick_folder, primary=False, width=100).pack(side="left")

        r2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=6)
        ctk.CTkLabel(r2, text="Wipe Method:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.method_combo = style_combo(
            r2,
            values=["DoD 5220.22-M", "Gutmann", "PRNG", "Zero-fill", "Custom"],
            width=165,
        )
        self.method_combo.set("DoD 5220.22-M")
        self.method_combo.pack(side="left", padx=(0, 12))

        ctk.CTkLabel(r2, text="Custom Passes:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.passes_entry = style_entry(r2, width=60)
        self.passes_entry.insert(0, "3")
        self.passes_entry.pack(side="left", padx=(0, 12))

        ctk.CTkLabel(r2, text="Free Space Max (MB):", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.free_mb = style_entry(r2, width=80)
        self.free_mb.insert(0, "256")
        self.free_mb.pack(side="left")

        r3 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r3.pack(fill="x", padx=14, pady=(4, 12))
        style_button(r3, "Shred File / Folder", command=self._shred_target, primary=True, width=155).pack(side="left", padx=(0, 8))
        style_button(r3, "Wipe Free Space", command=self._wipe_free, primary=False, width=140).pack(side="left", padx=(0, 8))
        style_button(r3, "Cancel", command=lambda: self._cancel.set(), primary=False, width=85).pack(side="left")
        ctk.CTkLabel(r3, text="WARNING: Shredded data is permanently unrecoverable.", font=make_font("small", bold=True), text_color="#AAAAAA").pack(side="right")

        prog = style_card(scroll)
        prog.pack(fill="both", expand=True)
        self.prog_lbl = ctk.CTkLabel(prog, text="Idle", font=make_font("small", mono=True), text_color=self.pal["muted"], anchor="w")
        self.prog_lbl.pack(fill="x", padx=14, pady=(12, 4))
        self.prog_bar = ctk.CTkProgressBar(prog, progress_color="#FFFFFF", fg_color="#2A2A2A", height=10)
        self.prog_bar.set(0)
        self.prog_bar.pack(fill="x", padx=14, pady=(0, 10))
        self.log_box = style_textbox(prog, height=240)
        self.log_box.pack(fill="both", expand=True, padx=14, pady=(0, 14))

    def _pick_file(self) -> None:
        fp = filedialog.askopenfilename(title="Select file to shred")
        if fp:
            self.target_entry.delete(0, "end")
            self.target_entry.insert(0, fp)

    def _pick_folder(self) -> None:
        dp = filedialog.askdirectory(title="Select folder to shred or drive for free space wipe")
        if dp:
            self.target_entry.delete(0, "end")
            self.target_entry.insert(0, dp)

    def _shred_target(self) -> None:
        p = Path(self.target_entry.get().strip())
        if not p.exists():
            self.show_error("Missing Target", "Choose an existing file or folder.")
            return
        if not messagebox.askyesno(
            "Confirm Permanent Shred",
            f"Permanently overwrite and destroy:\n{p}\n\nThis cannot be undone!",
            parent=self.winfo_toplevel(),
        ):
            return

        method = self.method_combo.get()
        custom_p = int(self.passes_entry.get().strip() or "3") if self.passes_entry.get().strip().isdigit() else 3
        self._cancel.clear()

        def prog(done: int, total: int, msg: str):
            frac = done / max(1, total)
            self.after(0, lambda: (
                self.prog_bar.set(frac),
                self.prog_lbl.configure(text=msg),
                self.log_box.insert("end", msg + "\n"),
                self.log_box.see("end"),
            ))

        def work():
            if p.is_dir():
                return shred_folder(p, method=method, custom_passes=custom_p, progress_cb=prog, cancel_event=self._cancel)
            return shred_file(p, method=method, custom_passes=custom_p, progress_cb=prog, cancel_event=self._cancel)

        def ok(res: dict):
            self.prog_bar.set(1.0)
            verified = res.get("verified_unlinked") or res.get("verified_removed")
            self.log_box.insert("end", f"\n[VERIFIED UNLINKED={verified}] Wiped {format_bytes(int(res['bytes_wiped']))}\n")
            activity_store.record("Secure Shred", f"{p.name} ({method})")

        self.run_async(work, on_success=ok, status_text=f"Shredding {p.name}...")

    def _wipe_free(self) -> None:
        p = Path(self.target_entry.get().strip())
        if not p.is_dir():
            self.show_error("Directory Required", "Select a folder/drive directory for free-space wipe.")
            return
        mb = int(self.free_mb.get().strip() or "256") if self.free_mb.get().strip().isdigit() else 256
        method = self.method_combo.get()
        self._cancel.clear()

        def prog(done: int, total: int, msg: str):
            frac = done / max(1, total)
            self.after(0, lambda: (self.prog_bar.set(frac), self.prog_lbl.configure(text=msg)))

        def work():
            return wipe_free_space(p, max_mb=mb, method=method, progress_cb=prog, cancel_event=self._cancel)

        def ok(res: dict):
            self.prog_bar.set(1.0)
            self.log_box.insert("end", f"[FREE SPACE WIPE] {res}\n")
            activity_store.record("Free Space Wipe", f"{format_bytes(int(res['bytes_wiped']))}")

        self.run_async(work, on_success=ok, status_text="Wiping free disk space...")
