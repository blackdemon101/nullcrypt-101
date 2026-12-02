"""Asymmetric Cryptography & Digital Signatures Lab UI Tab."""

from __future__ import annotations

import base64

import customtkinter as ctk

from core import asymmetric as asym
from core.utils import activity_store
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_textbox


class AsymmetricLabPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "ASYMMETRIC CRYPTOGRAPHY & SIGNATURES LAB",
            "RSA-OAEP / PKCS1v15 / PSS • ECIES (P-256/384/521/Brainpool/Curve25519) • ECDSA • Ed25519 / Ed448 • X25519 / X448 • ElGamal • Diffie-Hellman",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        top = style_card(scroll)
        top.pack(fill="x", pady=(0, 10))
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=12)

        ctk.CTkLabel(r1, text="Key Scheme:", font=make_font("body", bold=True)).pack(side="left", padx=(0, 8))
        self.scheme_combo = style_combo(
            r1,
            values=[
                "RSA-2048", "RSA-1024", "RSA-4096", "RSA-8192",
                "ECC P-256", "ECC P-384", "ECC P-521", "ECC Brainpool P-256",
                "Curve25519", "Ed25519", "Ed448", "X448",
                "ElGamal-2048", "DH-2048", "DH-4096",
            ],
            width=190,
        )
        self.scheme_combo.set("RSA-2048")
        self.scheme_combo.pack(side="left", padx=(0, 10))

        style_button(r1, "Generate Keypair", command=self._gen_pair, primary=True, width=150).pack(side="left", padx=(0, 8))
        style_button(r1, "Copy Private", command=lambda: self.copy_to_clipboard(self.priv_box.get("1.0", "end-1c")), primary=False, width=110).pack(side="left", padx=(0, 8))
        style_button(r1, "Copy Public / Peer", command=lambda: self.copy_to_clipboard(self.pub_box.get("1.0", "end-1c"), auto_clear=False), primary=False, width=140).pack(side="left")

        keys_row = ctk.CTkFrame(scroll, fg_color="transparent")
        keys_row.pack(fill="x", pady=(0, 10))
        keys_row.grid_columnconfigure(0, weight=1)
        keys_row.grid_columnconfigure(1, weight=1)

        c1 = style_card(keys_row)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(c1, text="PRIVATE KEY (PEM / JSON)", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.priv_box = style_textbox(c1, height=130)
        self.priv_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        c2 = style_card(keys_row)
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(c2, text="PUBLIC / PEER PUBLIC KEY", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.pub_box = style_textbox(c2, height=130)
        self.pub_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        ops = style_card(scroll)
        ops.pack(fill="x", pady=(0, 10))
        op_bar = ctk.CTkFrame(ops, fg_color="transparent")
        op_bar.pack(fill="x", padx=14, pady=10)
        ctk.CTkLabel(op_bar, text="Operation:", font=make_font("body", bold=True)).pack(side="left", padx=(0, 8))
        self.op_combo = style_combo(
            op_bar,
            values=[
                "RSA-OAEP Encrypt", "RSA-OAEP Decrypt",
                "RSA-PKCS1v15 Encrypt", "RSA-PKCS1v15 Decrypt",
                "RSA-PSS Sign", "RSA-PSS Verify",
                "RSA-PKCS1v15 Sign", "RSA-PKCS1v15 Verify",
                "ECIES Encrypt", "ECIES Decrypt",
                "ECDSA Sign", "ECDSA Verify",
                "Ed25519 / Ed448 Sign", "Ed25519 / Ed448 Verify",
                "ElGamal Encrypt", "ElGamal Decrypt",
                "ECDH / X25519 / X448 Shared Secret",
                "Classic DH Shared Secret",
            ],
            width=260,
        )
        self.op_combo.set("RSA-OAEP Encrypt")
        self.op_combo.pack(side="left", padx=(0, 10))
        style_button(op_bar, "Execute", command=self._execute, primary=True, width=120).pack(side="left", padx=(0, 8))
        style_button(op_bar, "Swap Payload <-> Output", command=self._swap, primary=False, width=180).pack(side="left")

        io_row = ctk.CTkFrame(scroll, fg_color="transparent")
        io_row.pack(fill="both", expand=True)
        io_row.grid_columnconfigure(0, weight=1)
        io_row.grid_columnconfigure(1, weight=1)

        p_card = style_card(io_row)
        p_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(p_card, text="INPUT MESSAGE / BASE64 CIPHERTEXT", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.msg_box = style_textbox(p_card, height=160)
        self.msg_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        s_card = style_card(io_row)
        s_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(s_card, text="OUTPUT (BASE64 / VERIFY / SECRET HEX)", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.res_box = style_textbox(s_card, height=160)
        self.res_box.pack(fill="both", expand=True, padx=12, pady=(0, 10))

    def _gen_pair(self) -> None:
        sch = self.scheme_combo.get()

        def work():
            if sch.startswith("RSA-"):
                return asym.rsa_generate_keypair(int(sch.split("-")[1]))
            if sch.startswith("ECC "):
                return asym.ecc_generate_keypair(sch[4:])
            if sch in ("Curve25519", "Ed25519", "Ed448", "X448"):
                return asym.ecc_generate_keypair(sch)
            if sch.startswith("ElGamal-"):
                return asym.elgamal_generate_keypair(int(sch.split("-")[1]))
            if sch.startswith("DH-"):
                return asym.dh_generate_keypair(int(sch.split("-")[1]))
            raise ValueError(sch)

        def ok(res):
            priv, pub = res
            self.priv_box.delete("1.0", "end")
            self.priv_box.insert("1.0", priv.decode())
            self.pub_box.delete("1.0", "end")
            self.pub_box.insert("1.0", pub.decode())
            activity_store.record("Asymmetric Keygen", sch, keys_inc=1)

        self.run_async(work, on_success=ok, status_text=f"Generating {sch} keypair...")

    def _execute(self) -> None:
        op = self.op_combo.get()
        priv = self.priv_box.get("1.0", "end-1c").strip()
        pub = self.pub_box.get("1.0", "end-1c").strip()
        msg = self.msg_box.get("1.0", "end-1c")
        sig_or_res = self.res_box.get("1.0", "end-1c").strip()

        def work():
            if op == "RSA-OAEP Encrypt":
                return base64.b64encode(asym.rsa_encrypt(msg.encode(), pub, "OAEP")).decode()
            if op == "RSA-OAEP Decrypt":
                return asym.rsa_decrypt(base64.b64decode(msg.strip()), priv, "OAEP").decode("utf-8", errors="replace")
            if op == "RSA-PKCS1v15 Encrypt":
                return base64.b64encode(asym.rsa_encrypt(msg.encode(), pub, "PKCS1v15")).decode()
            if op == "RSA-PKCS1v15 Decrypt":
                return asym.rsa_decrypt(base64.b64decode(msg.strip()), priv, "PKCS1v15").decode("utf-8", errors="replace")
            if op == "RSA-PSS Sign":
                return base64.b64encode(asym.rsa_sign(msg.encode(), priv, "PSS")).decode()
            if op == "RSA-PSS Verify":
                ok_v = asym.rsa_verify(msg.encode(), base64.b64decode(sig_or_res), pub, "PSS")
                return f"SIGNATURE VALID: {ok_v}"
            if op == "RSA-PKCS1v15 Sign":
                return base64.b64encode(asym.rsa_sign(msg.encode(), priv, "PKCS1v15")).decode()
            if op == "RSA-PKCS1v15 Verify":
                ok_v = asym.rsa_verify(msg.encode(), base64.b64decode(sig_or_res), pub, "PKCS1v15")
                return f"SIGNATURE VALID: {ok_v}"
            if op == "ECIES Encrypt":
                return base64.b64encode(asym.ecies_encrypt(msg.encode(), pub)).decode()
            if op == "ECIES Decrypt":
                return asym.ecies_decrypt(base64.b64decode(msg.strip()), priv).decode("utf-8", errors="replace")
            if op == "ECDSA Sign":
                return base64.b64encode(asym.ecdsa_sign(msg.encode(), priv)).decode()
            if op == "ECDSA Verify":
                return f"ECDSA SIGNATURE VALID: {asym.ecdsa_verify(msg.encode(), base64.b64decode(sig_or_res), pub)}"
            if op == "Ed25519 / Ed448 Sign":
                return base64.b64encode(asym.ed_sign(msg.encode(), priv)).decode()
            if op == "Ed25519 / Ed448 Verify":
                return f"ED SIGNATURE VALID: {asym.ed_verify(msg.encode(), base64.b64decode(sig_or_res), pub)}"
            if op == "ElGamal Encrypt":
                return base64.b64encode(asym.elgamal_encrypt(msg.encode(), pub)).decode()
            if op == "ElGamal Decrypt":
                return asym.elgamal_decrypt(base64.b64decode(msg.strip()), priv).decode("utf-8", errors="replace")
            if op == "ECDH / X25519 / X448 Shared Secret":
                return asym.ecdh_exchange(priv, pub).hex()
            if op == "Classic DH Shared Secret":
                return asym.dh_exchange(priv, pub).hex()
            raise ValueError(op)

        def ok(out_text: str):
            self.res_box.delete("1.0", "end")
            self.res_box.insert("1.0", out_text)
            activity_store.record("Asymmetric Op", op)

        self.run_async(work, on_success=ok, status_text=f"Running {op}...")

    def _swap(self) -> None:
        v = self.res_box.get("1.0", "end-1c")
        self.msg_box.delete("1.0", "end")
        self.msg_box.insert("1.0", v)
