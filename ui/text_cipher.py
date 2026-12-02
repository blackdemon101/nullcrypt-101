"""Text Encryption Engine Tab (Section 3.1)."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.settings_manager import settings_manager
from core.symmetric import ALGORITHM_REGISTRY, decrypt as sym_decrypt, encrypt as sym_encrypt
from core.utils import activity_store, bytes_to_format, calculate_entropy, format_bytes, format_to_bytes
from ui.theme import AlgorithmSelector, BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class TextCipherPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "TEXT ENCRYPTION ENGINE",
            "88+ Symmetric, Stream, XOR & Custom Algorithms • Chained Pipeline • KDF / Raw Key • Unicode & Binary Safe",
        )
        self._chain: list[tuple[str, str]] = []  # [(algo, kdf)]

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        # Controls card
        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))

        row1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        row1.pack(fill="x", padx=14, pady=(12, 6))
        self.algo_sel = AlgorithmSelector(
            row1,
            default_algo=settings_manager.get("default_algorithm", "AES-256-GCM"),
        )
        self.algo_sel.pack(side="left", fill="x", expand=True)

        row2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        row2.pack(fill="x", padx=14, pady=(6, 12))

        ctk.CTkLabel(row2, text="Key Mode:", font=make_font("small"), text_color=self.pal["muted"]).pack(side="left", padx=(0, 6))
        self.key_mode = style_combo(
            row2,
            values=["Password (KDF)", "Raw UTF-8", "Raw Hex", "Raw Base64"],
            width=150,
        )
        self.key_mode.set("Password (KDF)")
        self.key_mode.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(row2, text="KDF:", font=make_font("small"), text_color=self.pal["muted"]).pack(side="left", padx=(0, 6))
        self.kdf_combo = style_combo(
            row2,
            values=["Argon2id", "PBKDF2", "scrypt", "bcrypt", "None"],
            width=120,
        )
        self.kdf_combo.set(settings_manager.get("default_kdf", "Argon2id"))
        self.kdf_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(row2, text="Output Format:", font=make_font("small"), text_color=self.pal["muted"]).pack(side="left", padx=(0, 6))
        self.fmt_combo = style_combo(
            row2,
            values=["base64", "hex", "raw", "binary"],
            width=110,
        )
        self.fmt_combo.set("base64")
        self.fmt_combo.pack(side="left", padx=(0, 10))

        self.chain_mode = ctk.CTkCheckBox(
            row2,
            text="Chain Mode",
            fg_color="#FFFFFF",
            checkmark_color="#000000",
            border_color="#555555",
            text_color="#FFFFFF",
            font=make_font("small"),
        )
        self.chain_mode.pack(side="right")

        # Key input row
        key_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        key_row.pack(fill="x", padx=14, pady=(0, 12))
        ctk.CTkLabel(key_row, text="Key / Password:", font=make_font("body", bold=True), width=120, anchor="w").pack(side="left")
        self.key_entry = style_entry(key_row, placeholder="Enter secret key or password (never hardcoded)...", show="•")
        self.key_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._show_key = False
        style_button(key_row, "Show", command=self._toggle_key, primary=False, width=70).pack(side="left", padx=(0, 6))
        style_button(key_row, "+ Add to Chain", command=self._add_to_chain, primary=False, width=120).pack(side="left")

        self.chain_lbl = ctk.CTkLabel(
            ctrl,
            text="Active Chain: (Single Algorithm Mode — toggle Chain Mode or add steps to chain multiple algorithms)",
            font=make_font("small", mono=True),
            text_color=self.pal["muted"],
            anchor="w",
        )
        self.chain_lbl.pack(fill="x", padx=14, pady=(0, 10))

        # Input / Output textboxes
        io_row = ctk.CTkFrame(scroll, fg_color="transparent")
        io_row.pack(fill="both", expand=True)
        io_row.grid_columnconfigure(0, weight=1)
        io_row.grid_columnconfigure(1, weight=1)

        in_card = style_card(io_row)
        in_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        in_top = ctk.CTkFrame(in_card, fg_color="transparent")
        in_top.pack(fill="x", padx=12, pady=(10, 4))
        ctk.CTkLabel(in_top, text="INPUT PLAINTEXT / CIPHERTEXT", font=make_font("small", bold=True), text_color=self.pal["muted"]).pack(side="left")
        self.in_stats = ctk.CTkLabel(in_top, text="0 chars | Est. out: 0 B", font=make_font("small", mono=True), text_color="#666666")
        self.in_stats.pack(side="right")
        self.in_box = style_textbox(in_card, height=230)
        self.in_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))
        self.in_box.bind("<KeyRelease>", lambda _e: self._update_stats())

        out_card = style_card(io_row)
        out_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        out_top = ctk.CTkFrame(out_card, fg_color="transparent")
        out_top.pack(fill="x", padx=12, pady=(10, 4))
        ctk.CTkLabel(out_top, text="OUTPUT RESULT", font=make_font("small", bold=True), text_color=self.pal["muted"]).pack(side="left")
        self.out_stats = ctk.CTkLabel(out_top, text="Entropy: 0.00 bits/B", font=make_font("small", mono=True), text_color="#666666")
        self.out_stats.pack(side="right")
        self.out_box = style_textbox(out_card, height=230)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        # Action bar
        act = ctk.CTkFrame(scroll, fg_color="transparent")
        act.pack(fill="x", pady=(12, 4))
        style_button(act, "Encrypt", command=self._encrypt, primary=True, width=120).pack(side="left", padx=(0, 8))
        style_button(act, "Decrypt", command=self._decrypt, primary=True, width=120).pack(side="left", padx=(0, 8))
        style_button(act, "Copy Output", command=self._copy_out, primary=False, width=110).pack(side="left", padx=(0, 8))
        style_button(act, "Load File", command=self._load_file, primary=False, width=95).pack(side="left", padx=(0, 8))
        style_button(act, "Save Output", command=self._save_file, primary=False, width=105).pack(side="left", padx=(0, 8))
        style_button(act, "Clear Chain", command=self._clear_chain, primary=False, width=100).pack(side="right", padx=(8, 0))
        style_button(act, "Swap I/O", command=self._swap_io, primary=False, width=95).pack(side="right")

    def _toggle_key(self) -> None:
        self._show_key = not self._show_key
        self.key_entry.configure(show="" if self._show_key else "•")

    def _add_to_chain(self) -> None:
        alg = self.algo_sel.get()
        kdf = self.kdf_combo.get()
        self._chain.append((alg, kdf))
        self.chain_mode.select()
        self.chain_lbl.configure(
            text="Chain (" + str(len(self._chain)) + "): " + " -> ".join(f"{a}[{k}]" for a, k in self._chain)
        )

    def _clear_chain(self) -> None:
        self._chain.clear()
        self.chain_mode.deselect()
        self.chain_lbl.configure(text="Active Chain: (Single Algorithm Mode)")

    def _update_stats(self) -> None:
        txt = self.in_box.get("1.0", "end-1c")
        raw_len = len(txt.encode("utf-8"))
        spec = ALGORITHM_REGISTRY.get(self.algo_sel.get())
        overhead = (spec.iv_size if spec else 16) + 33
        est = raw_len + overhead
        self.in_stats.configure(text=f"{len(txt)} chars ({raw_len} B) | Est: {format_bytes(est)}")

    def _resolve_key(self) -> tuple[bytes, str]:
        raw = self.key_entry.get()
        if not raw:
            raise ValueError("Please provide a key or password.")
        km = self.key_mode.get()
        if km == "Password (KDF)":
            kdf = self.kdf_combo.get()
            return raw.encode("utf-8"), ("none" if kdf == "None" else kdf)
        if km == "Raw Hex":
            return format_to_bytes(raw, "hex"), "none"
        if km == "Raw Base64":
            return format_to_bytes(raw, "base64"), "none"
        return raw.encode("utf-8"), "none"

    def _encrypt(self) -> None:
        text = self.in_box.get("1.0", "end-1c")
        if not text:
            self.show_error("Empty Input", "Enter text to encrypt.")
            return
        try:
            key_bytes, kdf_name = self._resolve_key()
        except Exception as exc:
            self.show_error("Key Error", str(exc))
            return

        fmt = self.fmt_combo.get()
        steps = list(self._chain) if (self.chain_mode.get() and self._chain) else [(self.algo_sel.get(), kdf_name)]

        def work():
            cur = text.encode("utf-8")
            for alg, step_kdf in steps:
                eff_kdf = kdf_name if self.key_mode.get() != "Password (KDF)" else ("none" if step_kdf == "None" else step_kdf)
                cur = sym_encrypt(alg, cur, key_bytes, kdf=eff_kdf)
            return cur, bytes_to_format(cur, fmt), calculate_entropy(cur)

        def ok(res):
            raw_ct, formatted, ent = res
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", formatted)
            self.out_stats.configure(text=f"Size: {len(raw_ct)} B | Entropy: {ent:.2f} bits/B")
            activity_store.record("Text Encrypt", f"{steps[-1][0]} ({len(steps)} step(s))")

        self.run_async(work, on_success=ok, status_text="Encrypting text...")

    def _decrypt(self) -> None:
        text = self.in_box.get("1.0", "end-1c").strip()
        if not text:
            self.show_error("Empty Input", "Enter ciphertext to decrypt.")
            return
        try:
            key_bytes, kdf_name = self._resolve_key()
            raw_ct = format_to_bytes(text, self.fmt_combo.get())
        except Exception as exc:
            self.show_error("Input / Key Error", str(exc))
            return

        steps = list(self._chain) if (self.chain_mode.get() and self._chain) else [(self.algo_sel.get(), kdf_name)]

        def work():
            cur = raw_ct
            for alg, step_kdf in reversed(steps):
                eff_kdf = kdf_name if self.key_mode.get() != "Password (KDF)" else ("none" if step_kdf == "None" else step_kdf)
                cur = sym_decrypt(alg, cur, key_bytes, kdf=eff_kdf)
            return cur, calculate_entropy(cur)

        def ok(res):
            pt_bytes, ent = res
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", pt_bytes.decode("utf-8", errors="replace"))
            self.out_stats.configure(text=f"Plaintext: {len(pt_bytes)} B | Entropy: {ent:.2f} bits/B")
            activity_store.record("Text Decrypt", f"{steps[0][0]} ({len(steps)} step(s))")

        self.run_async(work, on_success=ok, status_text="Decrypting text...")

    def _copy_out(self) -> None:
        val = self.out_box.get("1.0", "end-1c")
        if val:
            self.copy_to_clipboard(val)
            self.app.set_status("Copied output (auto-clears)", 0.0)

    def _swap_io(self) -> None:
        out_val = self.out_box.get("1.0", "end-1c")
        self.in_box.delete("1.0", "end")
        self.in_box.insert("1.0", out_val)
        self._update_stats()

    def _load_file(self) -> None:
        fp = filedialog.askopenfilename(filetypes=[("Text / NullCrypt", "*.txt *.nullcrypt"), ("All files", "*.*")])
        if fp:
            self.in_box.delete("1.0", "end")
            self.in_box.insert("1.0", Path(fp).read_text(encoding="utf-8", errors="replace"))
            self._update_stats()

    def _save_file(self) -> None:
        fp = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt"), ("NullCrypt Text", "*.nullcrypt"), ("All", "*.*")])
        if fp:
            Path(fp).write_text(self.out_box.get("1.0", "end-1c"), encoding="utf-8")
            self.app.set_status(f"Saved: {Path(fp).name}", 0.0)
