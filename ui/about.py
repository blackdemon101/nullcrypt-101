"""About & Credits UI Tab (Black Demon | 101 HUB)."""

from __future__ import annotations

import customtkinter as ctk

from core.classical_algos import CLASSICAL_CIPHERS
from core.encoding import list_encodings
from core.hashing import list_hash_algorithms
from core.symmetric import ALGORITHM_REGISTRY
from ui.theme import BasePage, make_font, style_card


class AboutPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "ABOUT NULLCRYPT 101",
            "Developed by Black Demon | Team 101 HUB — Open-Source Cryptography & Security Suite (MIT License)",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        hero = style_card(scroll)
        hero.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(hero, text="101", font=ctk.CTkFont(family="Segoe UI", size=48, weight="bold"), text_color="#FFFFFF").pack(pady=(18, 2))
        ctk.CTkLabel(hero, text="NULLCRYPT 101  v1.0.0", font=make_font("title", bold=True), text_color="#FFFFFF").pack()
        ctk.CTkLabel(hero, text="Developer: Black Demon   |   Team: 101 HUB", font=make_font("body"), text_color=self.pal["muted"]).pack(pady=(4, 16))

        inv = style_card(scroll)
        inv.pack(fill="x", pady=(0, 12))
        summary = (
            f"• Symmetric / Stream / XOR / Custom Algorithms : {len(ALGORITHM_REGISTRY)}\n"
            f"• Asymmetric & Key-Exchange Schemes          : RSA (1024–8192 OAEP/PKCS1v15/PSS), ECIES (5 curves), ECDSA, Ed25519, Ed448, X25519, X448, ElGamal, DH\n"
            f"• Hashing, MAC & KDF Functions               : {len(list_hash_algorithms())} (+ HMAC wrapper for all)\n"
            f"• Encodings & Bitwise Transforms             : {len(list_encodings())}\n"
            f"• Classical Ciphers & Cryptanalysis          : {len(CLASSICAL_CIPHERS)}\n"
            f"• Multi-Layer Engine                         : Up to 500 independent stacked layers (.nullstack)\n"
            f"• Container Format (.nullcrypt v2)           : 8MB chunked streaming, Argon2id/scrypt/PBKDF2/bcrypt, zlib/lzma/brotli, HMAC-SHA256\n"
            f"• Password/Key Vault                         : AES-256-GCM + Argon2id, atomic verification writes, KeePass/CSV/JSON\n"
            f"• Zero Network Calls & Zero Telemetry        : Strictly offline execution with local-only rotating log (nullcrypt.log)"
        )
        ctk.CTkLabel(inv, text="CAPABILITIES & GUARANTEES", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=16, pady=(12, 6))
        ctk.CTkLabel(inv, text=summary, font=make_font("small", mono=True), text_color="#FFFFFF", justify="left", anchor="w").pack(fill="x", padx=16, pady=(0, 14))

        lic = style_card(scroll)
        lic.pack(fill="x")
        ctk.CTkLabel(lic, text="MIT LICENSE", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=16, pady=(12, 4))
        ctk.CTkLabel(
            lic,
            text="Copyright (c) 2026 Black Demon / 101 HUB. Licensed under the MIT License for legitimate cryptographic protection, privacy, and research.",
            font=make_font("small"),
            text_color=self.pal["muted"],
            anchor="w",
            wraplength=900,
            justify="left",
        ).pack(fill="x", padx=16, pady=(0, 14))
