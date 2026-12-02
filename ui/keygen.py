"""Cryptographic Key, Password, Passphrase, Batch & QR Generator UI Tab."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.keygen_engine import (
    batch_generate_passwords,
    export_keys_or_passwords,
    generate_crypto_key,
    generate_password,
    make_qr_code,
)
from core.utils import activity_store
from core.vault_engine import vault_singleton
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class KeygenPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "KEY & PASSWORD GENERATOR",
            "AES / ChaCha20 / RSA / ECC / HMAC / Custom Raw • 8–4096 Passwords • Pronounceable • Passphrases • Entropy & Crack Time • QR • Batch 10,000",
        )
        self._last_items: list[dict] = []
        self._qr_ctk_img = None

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        # Top split: Cryptographic Key Gen vs Password Gen
        top_grid = ctk.CTkFrame(scroll, fg_color="transparent")
        top_grid.pack(fill="x", pady=(0, 10))
        top_grid.grid_columnconfigure(0, weight=1)
        top_grid.grid_columnconfigure(1, weight=1)

        # Left: Crypto Keys
        k_card = style_card(top_grid)
        k_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(k_card, text="CRYPTOGRAPHIC KEYS", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=14, pady=(10, 6))
        kr = ctk.CTkFrame(k_card, fg_color="transparent")
        kr.pack(fill="x", padx=14, pady=4)
        self.key_type = style_combo(
            kr,
            values=[
                "AES-256", "AES-192", "AES-128", "ChaCha20-256",
                "RSA-1024", "RSA-2048", "RSA-4096", "RSA-8192",
                "ECC P-256", "ECC P-384", "ECC P-521", "Curve25519", "Ed25519",
                "HMAC", "Custom Raw",
            ],
            width=165,
        )
        self.key_type.set("AES-256")
        self.key_type.pack(side="left", padx=(0, 8))
        self.custom_bits = style_entry(kr, placeholder="Bits (256)", width=85)
        self.custom_bits.insert(0, "256")
        self.custom_bits.pack(side="left", padx=(0, 8))
        style_button(kr, "Generate Key", command=self._gen_key, primary=True, width=120).pack(side="left")

        # Right: Passwords
        p_card = style_card(top_grid)
        p_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(p_card, text="PASSWORD & PASSPHRASE GENERATOR", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=14, pady=(10, 6))

        pr1 = ctk.CTkFrame(p_card, fg_color="transparent")
        pr1.pack(fill="x", padx=14, pady=4)
        self.pw_mode = style_combo(
            pr1,
            values=["Random", "Pronounceable", "Passphrase", "PIN", "Hex", "Base64"],
            width=140,
        )
        self.pw_mode.set("Random")
        self.pw_mode.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(pr1, text="Len/Words:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.pw_len = style_entry(pr1, width=65)
        self.pw_len.insert(0, "24")
        self.pw_len.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(pr1, text="Batch:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.batch_cnt = style_entry(pr1, width=65)
        self.batch_cnt.insert(0, "1")
        self.batch_cnt.pack(side="left", padx=(0, 8))
        style_button(pr1, "Generate", command=self._gen_pw, primary=True, width=100).pack(side="left")

        pr2 = ctk.CTkFrame(p_card, fg_color="transparent")
        pr2.pack(fill="x", padx=14, pady=(4, 10))
        self.chk_up = ctk.CTkCheckBox(pr2, text="A-Z", width=55, fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_up.select(); self.chk_up.pack(side="left", padx=(0, 6))
        self.chk_lo = ctk.CTkCheckBox(pr2, text="a-z", width=55, fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_lo.select(); self.chk_lo.pack(side="left", padx=(0, 6))
        self.chk_dig = ctk.CTkCheckBox(pr2, text="0-9", width=55, fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_dig.select(); self.chk_dig.pack(side="left", padx=(0, 6))
        self.chk_sym = ctk.CTkCheckBox(pr2, text="!@#$", width=60, fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_sym.select(); self.chk_sym.pack(side="left")

        # Strength meter bar
        meter_card = style_card(scroll)
        meter_card.pack(fill="x", pady=(0, 10))
        mr = ctk.CTkFrame(meter_card, fg_color="transparent")
        mr.pack(fill="x", padx=14, pady=(10, 4))
        self.entropy_lbl = ctk.CTkLabel(mr, text="Entropy: — bits | Strength: — | GPU Crack: — | CPU Crack: —", font=make_font("small", mono=True), text_color="#FFFFFF", anchor="w")
        self.entropy_lbl.pack(side="left", fill="x", expand=True)
        self.strength_bar = ctk.CTkProgressBar(meter_card, progress_color="#FFFFFF", fg_color="#2A2A2A", height=8)
        self.strength_bar.set(0)
        self.strength_bar.pack(fill="x", padx=14, pady=(0, 10))

        # Output + QR Preview
        bottom = ctk.CTkFrame(scroll, fg_color="transparent")
        bottom.pack(fill="both", expand=True)
        bottom.grid_columnconfigure(0, weight=3)
        bottom.grid_columnconfigure(1, weight=1)

        out_card = style_card(bottom)
        out_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        bar = ctk.CTkFrame(out_card, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(10, 4))
        style_button(bar, "Copy Output", command=self._copy_out, primary=False, width=105).pack(side="left", padx=(0, 6))
        style_button(bar, "Save to Vault", command=self._save_to_vault, primary=False, width=115).pack(side="left", padx=(0, 6))
        self.exp_fmt = style_combo(bar, values=["txt", "json", "csv", "pem"], width=85)
        self.exp_fmt.set("txt")
        self.exp_fmt.pack(side="left", padx=(0, 6))
        style_button(bar, "Export", command=self._export, primary=False, width=85).pack(side="left")

        self.out_box = style_textbox(out_card, height=240)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        qr_card = style_card(bottom)
        qr_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(qr_card, text="QR CODE", font=make_font("small", bold=True), text_color=self.pal["muted"]).pack(pady=(10, 6))
        self.qr_lbl = ctk.CTkLabel(qr_card, text="Generate key/password\nto view QR", text_color="#666666", font=make_font("small"))
        self.qr_lbl.pack(expand=True, padx=10, pady=10)

    def _update_qr(self, data: str) -> None:
        if not data or len(data) > 250:
            self.qr_lbl.configure(image=None, text="Too large for single QR" if len(data) > 250 else "")
            return
        pil_img = make_qr_code(data)
        self._qr_ctk_img = ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=(200, 200))
        self.qr_lbl.configure(image=self._qr_ctk_img, text="")

    def _gen_key(self) -> None:
        kt = self.key_type.get()
        bits = int(self.custom_bits.get().strip() or "256") if self.custom_bits.get().strip().isdigit() else 256

        def work():
            return generate_crypto_key(kt, custom_bits=bits)

        def ok(res: dict):
            self._last_items = [res]
            self.out_box.delete("1.0", "end")
            if "private_pem" in res:
                txt = res["private_pem"] + "\n" + res["public_pem"]
                self._update_qr(res["public_pem"][:200])
            else:
                txt = f"Type: {res['type']} ({res['bits']}-bit)\nHex: {res['hex']}\nBase64: {res['base64']}"
                self._update_qr(res["hex"])
            self.out_box.insert("1.0", txt)
            self.entropy_lbl.configure(text=f"Cryptographic CSPRNG Key | {res['bits']} bits entropy | Brute-force infeasible")
            self.strength_bar.set(1.0)
            activity_store.record("Key Generated", res["type"], keys_inc=1)

        self.run_async(work, on_success=ok, status_text=f"Generating {kt}...")

    def _gen_pw(self) -> None:
        mode = self.pw_mode.get()
        val = int(self.pw_len.get().strip() or "24") if self.pw_len.get().strip().isdigit() else 24
        count = int(self.batch_cnt.get().strip() or "1") if self.batch_cnt.get().strip().isdigit() else 1
        opts = {
            "mode": mode,
            "length": val,
            "word_count": max(3, min(32, val)) if mode == "Passphrase" else 6,
            "upper": bool(self.chk_up.get()),
            "lower": bool(self.chk_lo.get()),
            "digits": bool(self.chk_dig.get()),
            "symbols": bool(self.chk_sym.get()),
        }

        def work():
            if count > 1:
                pws = batch_generate_passwords(count, **opts)
                first = generate_password(**opts)
                return pws, first
            single = generate_password(**opts)
            return [single["password"]], single

        def ok(res):
            pws, meta = res
            self._last_items = [{"password": p} for p in pws]
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", "\n".join(pws))
            self.entropy_lbl.configure(
                text=f"Entropy: {meta['entropy_bits']} bits | Strength: {meta['label']} | GPU: {meta['crack_gpu']} | CPU: {meta['crack_cpu']}"
            )
            self.strength_bar.set(meta["score"])
            self._update_qr(pws[0])
            activity_store.record("Password Generated", f"{mode} x{len(pws)}", keys_inc=len(pws))

        self.run_async(work, on_success=ok, status_text="Generating password(s)...")

    def _copy_out(self) -> None:
        txt = self.out_box.get("1.0", "end-1c").strip()
        if txt:
            self.copy_to_clipboard(txt)

    def _save_to_vault(self) -> None:
        if not vault_singleton.is_unlocked:
            self.show_error("Vault Locked", "Unlock the Password Vault tab first to save entries directly.")
            return
        if not self._last_items:
            self.show_error("Nothing Generated", "Generate a key or password first.")
            return
        it = self._last_items[0]
        if "password" in it:
            vault_singleton.add_entry(label="Generated Password", category="Passwords", password=it["password"])
        else:
            km = it.get("private_pem") or it.get("base64") or ""
            vault_singleton.add_entry(
                label=f"Generated {it.get('type', 'Key')}",
                category="Encryption Keys",
                password=it.get("hex", ""),
                algorithm=str(it.get("type", "")),
                key_material=km,
            )
        self.show_info("Saved", "Saved to encrypted AES-256-GCM vault!")

    def _export(self) -> None:
        if not self._last_items:
            self.show_error("Nothing to Export", "Generate keys or passwords first.")
            return
        fmt = self.exp_fmt.get()
        fp = filedialog.asksaveasfilename(defaultextension=f".{fmt}", filetypes=[(fmt.upper(), f"*.{fmt}")])
        if fp:
            Path(fp).write_text(export_keys_or_passwords(self._last_items, fmt), encoding="utf-8")
            self.app.set_status(f"Exported to {Path(fp).name}", 0.0)
