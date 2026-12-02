"""File Encryption Engine Tab (Section 3.2 & Section 7)."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.file_engine import decrypt_file, decrypt_folder, encrypt_file, encrypt_folder, inspect_nullcrypt_header
from core.settings_manager import settings_manager
from core.utils import activity_store, format_bytes
from ui.theme import AlgorithmSelector, BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class FileCipherPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "FILE ENCRYPTION ENGINE (.nullcrypt v2)",
            "Any Extension • 8MB Chunked Streaming • Hidden Filename & Metadata • Compression • Split/Merge • Resume • Shred",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        # File/Folder target card
        target_card = style_card(scroll)
        target_card.pack(fill="x", pady=(0, 10))

        r1 = ctk.CTkFrame(target_card, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Target Path:", font=make_font("body", bold=True), width=110, anchor="w").pack(side="left")
        self.src_entry = style_entry(r1, placeholder="Select any file, .nullcrypt, .part001, or folder...")
        self.src_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(r1, "Browse File", command=self._pick_file, primary=False, width=105).pack(side="left", padx=(0, 6))
        style_button(r1, "Browse Folder", command=self._pick_folder, primary=False, width=115).pack(side="left")

        r2 = ctk.CTkFrame(target_card, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=(0, 12))
        ctk.CTkLabel(r2, text="Output Path:", font=make_font("body", bold=True), width=110, anchor="w").pack(side="left")
        self.dst_entry = style_entry(r2, placeholder="Optional (defaults next to source file/folder)...")
        self.dst_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(r2, "Output Dir", command=self._pick_out_dir, primary=False, width=105).pack(side="left", padx=(0, 6))
        style_button(r2, "Inspect Header", command=self._inspect_header, primary=False, width=115).pack(side="left")

        # Options card
        opt_card = style_card(scroll)
        opt_card.pack(fill="x", pady=(0, 10))

        row_alg = ctk.CTkFrame(opt_card, fg_color="transparent")
        row_alg.pack(fill="x", padx=14, pady=(12, 6))
        self.algo_sel = AlgorithmSelector(row_alg, default_algo=settings_manager.get("default_algorithm", "AES-256-GCM"))
        self.algo_sel.pack(fill="x", expand=True)

        row_kdf = ctk.CTkFrame(opt_card, fg_color="transparent")
        row_kdf.pack(fill="x", padx=14, pady=6)
        ctk.CTkLabel(row_kdf, text="KDF:", font=make_font("small"), text_color=self.pal["muted"]).pack(side="left", padx=(0, 6))
        self.kdf_combo = style_combo(row_kdf, values=["Argon2id", "PBKDF2", "scrypt", "bcrypt", "None"], width=120)
        self.kdf_combo.set(settings_manager.get("default_kdf", "Argon2id"))
        self.kdf_combo.pack(side="left", padx=(0, 12))

        ctk.CTkLabel(row_kdf, text="Compression:", font=make_font("small"), text_color=self.pal["muted"]).pack(side="left", padx=(0, 6))
        self.comp_combo = style_combo(row_kdf, values=["zlib", "lzma", "brotli", "none"], width=100)
        self.comp_combo.set("zlib")
        self.comp_combo.pack(side="left", padx=(0, 12))

        ctk.CTkLabel(row_kdf, text="Split (MB, 0=off):", font=make_font("small"), text_color=self.pal["muted"]).pack(side="left", padx=(0, 6))
        self.split_entry = style_entry(row_kdf, width=70)
        self.split_entry.insert(0, "0")
        self.split_entry.pack(side="left", padx=(0, 12))

        row_chk = ctk.CTkFrame(opt_card, fg_color="transparent")
        row_chk.pack(fill="x", padx=14, pady=(2, 8))
        self.chk_hide_fn = ctk.CTkCheckBox(row_chk, text="Encrypt Original Filename & Metadata", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_hide_fn.select()
        self.chk_hide_fn.pack(side="left", padx=(0, 16))
        self.chk_hmac = ctk.CTkCheckBox(row_chk, text="HMAC-SHA256 Integrity", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_hmac.select()
        self.chk_hmac.pack(side="left", padx=(0, 16))
        self.chk_resume = ctk.CTkCheckBox(row_chk, text="Resumable Chunk Mode", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_resume.pack(side="left", padx=(0, 16))
        self.chk_recursive = ctk.CTkCheckBox(row_chk, text="Recursive Folder", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_recursive.select()
        self.chk_recursive.pack(side="left", padx=(0, 16))
        self.chk_shred = ctk.CTkCheckBox(row_chk, text="Shred Original (DoD 7-pass)", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_shred.pack(side="left")

        key_row = ctk.CTkFrame(opt_card, fg_color="transparent")
        key_row.pack(fill="x", padx=14, pady=(4, 12))
        ctk.CTkLabel(key_row, text="Password / Key:", font=make_font("body", bold=True), width=110, anchor="w").pack(side="left")
        self.pw_entry = style_entry(key_row, placeholder="Enter encryption / decryption password...", show="•")
        self.pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(key_row, "Encrypt File/Folder", command=self._run_encrypt, primary=True, width=155).pack(side="left", padx=(0, 6))
        style_button(key_row, "Decrypt File/Folder", command=self._run_decrypt, primary=True, width=155).pack(side="left")

        # Progress & log card
        prog_card = style_card(scroll)
        prog_card.pack(fill="both", expand=True)
        self.prog_label = ctk.CTkLabel(prog_card, text="Idle", font=make_font("small", mono=True), text_color=self.pal["muted"], anchor="w")
        self.prog_label.pack(fill="x", padx=14, pady=(12, 4))
        self.prog_bar = ctk.CTkProgressBar(prog_card, progress_color="#FFFFFF", fg_color="#2A2A2A", height=10)
        self.prog_bar.set(0)
        self.prog_bar.pack(fill="x", padx=14, pady=(0, 10))
        self.log_box = style_textbox(prog_card, height=160)
        self.log_box.pack(fill="both", expand=True, padx=14, pady=(0, 12))

    def _append_log(self, line: str) -> None:
        self.log_box.insert("end", line + "\n")
        self.log_box.see("end")

    def _pick_file(self) -> None:
        fp = filedialog.askopenfilename(filetypes=[("All Files", "*.*"), ("NullCrypt Containers", "*.nullcrypt *.part001")])
        if fp:
            self.src_entry.delete(0, "end")
            self.src_entry.insert(0, fp)

    def _pick_folder(self) -> None:
        dp = filedialog.askdirectory()
        if dp:
            self.src_entry.delete(0, "end")
            self.src_entry.insert(0, dp)

    def _pick_out_dir(self) -> None:
        dp = filedialog.askdirectory()
        if dp:
            self.dst_entry.delete(0, "end")
            self.dst_entry.insert(0, dp)

    def _inspect_header(self) -> None:
        p = Path(self.src_entry.get().strip())
        if not p.is_file():
            self.show_error("Invalid File", "Select a .nullcrypt file to inspect.")
            return
        try:
            hdr = inspect_nullcrypt_header(p)
            self._append_log(
                f"[HEADER] {p.name} | Version={hdr['version']} | Algo={hdr['algorithm']} | "
                f"KDF={hdr['kdf_id']} | Comp={hdr['comp_id']} | OrigSize={format_bytes(int(hdr['orig_size']))}"
            )
        except Exception as exc:
            self.show_error("Header Error", str(exc))

    def _run_encrypt(self) -> None:
        src = Path(self.src_entry.get().strip())
        pw = self.pw_entry.get()
        if not src.exists():
            self.show_error("Missing Target", "Choose an existing file or folder.")
            return
        if not pw:
            self.show_error("Missing Key", "Enter an encryption password or key.")
            return
        dst_txt = self.dst_entry.get().strip() or None
        alg = self.algo_sel.get()
        kdf = self.kdf_combo.get()
        comp = self.comp_combo.get()
        split_mb = int(self.split_entry.get().strip() or "0") if self.split_entry.get().strip().isdigit() else 0
        hide_fn = bool(self.chk_hide_fn.get())
        integ = bool(self.chk_hmac.get())
        resumable = bool(self.chk_resume.get())
        recursive = bool(self.chk_recursive.get())
        shred = bool(self.chk_shred.get())

        def prog(done: int, total: int, msg: str) -> None:
            frac = min(1.0, done / max(1, total))
            self.after(0, lambda: (self.prog_bar.set(frac), self.prog_label.configure(text=f"{msg} ({int(frac*100)}%)")))

        def work():
            if src.is_dir():
                return ("folder", encrypt_folder(src, dst_txt, pw, recursive=recursive, algorithm=alg, kdf=kdf, compression=comp, shred_original=shred, progress_cb=prog))
            return ("file", encrypt_file(src, dst_txt, pw, algorithm=alg, kdf=kdf, compression=comp, encrypt_filename=hide_fn, integrity=integ, shred_original=shred, split_mb=split_mb, resumable=resumable, progress_cb=prog))

        def ok(res):
            kind, data = res
            self.prog_bar.set(1.0)
            if kind == "folder":
                self._append_log(f"[ENCRYPT FOLDER] Encrypted {len(data)} file(s) using {alg}.")
                activity_store.record("Folder Encrypt", f"{src.name} ({len(data)} files)", files_inc=len(data))
            else:
                self._append_log(f"[ENCRYPT FILE] -> {', '.join(data['output_files'])}")
                activity_store.record("File Encrypt", f"{src.name} -> {alg}", files_inc=1)
            self.prog_label.configure(text="Encryption complete.")

        self.run_async(work, on_success=ok, status_text=f"Encrypting {src.name}...")

    def _run_decrypt(self) -> None:
        src = Path(self.src_entry.get().strip())
        pw = self.pw_entry.get()
        if not src.exists():
            self.show_error("Missing Target", "Choose an existing .nullcrypt/.part001 file or folder.")
            return
        if not pw:
            self.show_error("Missing Key", "Enter the decryption password or key.")
            return
        dst_txt = self.dst_entry.get().strip() or None
        recursive = bool(self.chk_recursive.get())
        integ = bool(self.chk_hmac.get())

        def prog(done: int, total: int, msg: str) -> None:
            frac = min(1.0, done / max(1, total))
            self.after(0, lambda: (self.prog_bar.set(frac), self.prog_label.configure(text=f"{msg} ({int(frac*100)}%)")))

        def work():
            if src.is_dir():
                return ("folder", decrypt_folder(src, dst_txt, pw, recursive=recursive, progress_cb=prog))
            return ("file", decrypt_file(src, dst_txt, pw, verify_integrity=integ, as_dir=bool(dst_txt and Path(dst_txt).is_dir()), progress_cb=prog))

        def ok(res):
            kind, data = res
            self.prog_bar.set(1.0)
            if kind == "folder":
                self._append_log(f"[DECRYPT FOLDER] Restored {len(data)} file(s).")
                activity_store.record("Folder Decrypt", f"{src.name} ({len(data)} files)")
            else:
                self._append_log(f"[DECRYPT FILE] Restored -> {data['output_file']} ({data['algorithm']})")
                activity_store.record("File Decrypt", f"{src.name} -> {data['original_name']}")
            self.prog_label.configure(text="Decryption complete.")

        self.run_async(work, on_success=ok, status_text=f"Decrypting {src.name}...")
