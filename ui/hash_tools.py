"""Hash, MAC, KDF, Compare, Batch CSV & Integrity Checker UI Tab (Section 3.8)."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.hashing import (
    batch_hash_folder,
    compare_hashes,
    compute_hash_bytes,
    format_digest,
    hash_file,
    list_hash_algorithms,
    verify_folder_integrity,
)
from core.utils import activity_store
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class HashToolsPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "HASH, MAC & INTEGRITY WORKBENCH",
            "MD2–MD6 • SHA-1/2/3/SHAKE • BLAKE2/3 • RIPEMD-128..320 • Whirlpool • Tiger • Snefru • HAVAL • CRC/FNV/Murmur/xxHash • HMAC • KDF • CSV Audit",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))
        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))

        ctk.CTkLabel(r1, text="Algorithm:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.alg_combo = style_combo(r1, values=list_hash_algorithms(), width=200)
        self.alg_combo.set("SHA-256")
        self.alg_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Format:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.fmt_combo = style_combo(r1, values=["hex", "base64", "raw"], width=95)
        self.fmt_combo.set("hex")
        self.fmt_combo.pack(side="left", padx=(0, 10))

        self.chk_hmac = ctk.CTkCheckBox(r1, text="HMAC Mode", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_hmac.pack(side="left", padx=(0, 10))

        self.key_entry = style_entry(r1, placeholder="HMAC / Poly1305 / Salt key...", width=200)
        self.key_entry.pack(side="left", fill="x", expand=True)

        r2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=(4, 12))
        style_button(r2, "Hash Text", command=self._hash_text, primary=True, width=110).pack(side="left", padx=(0, 8))
        style_button(r2, "Hash File", command=self._hash_file, primary=True, width=110).pack(side="left", padx=(0, 8))
        style_button(r2, "Hash All Algorithms", command=self._hash_all, primary=False, width=155).pack(side="left", padx=(0, 8))
        style_button(r2, "Batch Folder -> CSV", command=self._batch_csv, primary=False, width=155).pack(side="left", padx=(0, 8))
        style_button(r2, "Verify Integrity CSV", command=self._verify_csv, primary=False, width=155).pack(side="left")

        # Input & Output
        io = ctk.CTkFrame(scroll, fg_color="transparent")
        io.pack(fill="x", pady=(0, 10))
        io.grid_columnconfigure(0, weight=1)
        io.grid_columnconfigure(1, weight=1)

        c1 = style_card(io)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(c1, text="INPUT TEXT", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.in_box = style_textbox(c1, height=160)
        self.in_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        c2 = style_card(io)
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        top2 = ctk.CTkFrame(c2, fg_color="transparent")
        top2.pack(fill="x", padx=12, pady=(8, 4))
        ctk.CTkLabel(top2, text="DIGEST / REPORT OUTPUT", font=make_font("small", bold=True), text_color=self.pal["muted"]).pack(side="left")
        style_button(top2, "Copy", command=lambda: self.copy_to_clipboard(self.out_box.get("1.0", "end-1c").strip(), auto_clear=False), primary=False, width=65, height=24).pack(side="right")
        self.out_box = style_textbox(c2, height=160)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        # Hash Compare Box
        cmp_card = style_card(scroll)
        cmp_card.pack(fill="x")
        ctk.CTkLabel(cmp_card, text="HASH COMPARISON (CONSTANT-TIME)", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=14, pady=(10, 6))
        cr = ctk.CTkFrame(cmp_card, fg_color="transparent")
        cr.pack(fill="x", padx=14, pady=(0, 12))
        self.cmp_a = style_entry(cr, placeholder="Paste Hash A...", width=260)
        self.cmp_a.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.cmp_b = style_entry(cr, placeholder="Paste Hash B...", width=260)
        self.cmp_b.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(cr, "Compare", command=self._compare, primary=True, width=100).pack(side="left", padx=(0, 10))
        self.cmp_res = ctk.CTkLabel(cr, text="—", font=make_font("body", bold=True), width=110)
        self.cmp_res.pack(side="left")

    def _hash_text(self) -> None:
        txt = self.in_box.get("1.0", "end-1c").encode("utf-8")
        alg = self.alg_combo.get()
        fmt = self.fmt_combo.get()
        hmac_mode = bool(self.chk_hmac.get())
        key = self.key_entry.get().encode("utf-8") if self.key_entry.get() else b""

        def work():
            dig = compute_hash_bytes(txt, alg, key=key, hmac_mode=hmac_mode)
            return format_digest(dig, fmt)

        def ok(out: str):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", out)
            activity_store.record("Hash Text", f"{'HMAC-' if hmac_mode else ''}{alg}")

        self.run_async(work, on_success=ok, status_text=f"Hashing with {alg}...")

    def _hash_file(self) -> None:
        fp = filedialog.askopenfilename(title="Select file to hash")
        if not fp:
            return
        alg = self.alg_combo.get()
        fmt = self.fmt_combo.get()
        hmac_mode = bool(self.chk_hmac.get())
        key = self.key_entry.get().encode("utf-8") if self.key_entry.get() else b""

        def work():
            dig = hash_file(fp, alg, key=key, hmac_mode=hmac_mode)
            return f"File: {Path(fp).name}\nAlgorithm: {'HMAC-' if hmac_mode else ''}{alg}\nDigest: {format_digest(dig, fmt)}"

        def ok(out: str):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", out)
            activity_store.record("Hash File", f"{Path(fp).name} ({alg})")

        self.run_async(work, on_success=ok, status_text=f"Hashing {Path(fp).name}...")

    def _hash_all(self) -> None:
        txt = self.in_box.get("1.0", "end-1c").encode("utf-8")
        fmt = self.fmt_combo.get()

        def work():
            lines = []
            for a in list_hash_algorithms():
                if a in ("Argon2i", "Argon2d", "Argon2id", "bcrypt", "scrypt", "PBKDF2-HMAC-SHA256", "PBKDF2-HMAC-SHA512"):
                    continue
                d = compute_hash_bytes(txt, a, key=b"key")
                lines.append(f"{a:<18}: {format_digest(d, fmt)}")
            return "\n".join(lines)

        def ok(out: str):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", out)

        self.run_async(work, on_success=ok, status_text="Computing all hashes...")

    def _batch_csv(self) -> None:
        dp = filedialog.askdirectory(title="Select folder to hash")
        if not dp:
            return
        out_csv = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Report", "*.csv")])
        if not out_csv:
            return
        alg = self.alg_combo.get()

        def work():
            rows = batch_hash_folder(dp, out_csv, algorithm=alg)
            return f"Hashed {len(rows)} files with {alg}.\nSaved report: {out_csv}\n\n" + "\n".join(
                f"{r[0]} -> {r[1]}" for r in rows[:50]
            )

        self.run_async(work, on_success=lambda s: (self.out_box.delete("1.0", "end"), self.out_box.insert("1.0", s)), status_text="Batch hashing folder...")

    def _verify_csv(self) -> None:
        dp = filedialog.askdirectory(title="Select folder to verify")
        if not dp:
            return
        csv_p = filedialog.askopenfilename(title="Select reference hash CSV", filetypes=[("CSV", "*.csv")])
        if not csv_p:
            return

        def work():
            rep = verify_folder_integrity(dp, csv_p)
            lines = [
                f"Matched   : {len(rep['matched'])}",
                f"Mismatched: {len(rep['mismatched'])}",
                f"Missing   : {len(rep['missing'])}",
                f"Extra     : {len(rep['extra'])}",
            ]
            for m in rep["mismatched"]:
                lines.append(f"  [MISMATCH] {m['path']} (exp {m['expected'][:16]} != act {m['actual'][:16]})")
            for m in rep["missing"]:
                lines.append(f"  [MISSING]  {m['path']}")
            for e in rep["extra"]:
                lines.append(f"  [EXTRA]    {e['path']}")
            return "\n".join(lines)

        self.run_async(work, on_success=lambda s: (self.out_box.delete("1.0", "end"), self.out_box.insert("1.0", s)), status_text="Verifying integrity...")

    def _compare(self) -> None:
        eq = compare_hashes(self.cmp_a.get(), self.cmp_b.get())
        self.cmp_res.configure(text="MATCH ✓" if eq else "NO MATCH ✕", text_color="#FFFFFF" if eq else "#888888")
