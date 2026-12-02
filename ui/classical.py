"""Classical Cipher Suite & Cryptanalysis Workbench UI Tab (Section 3.10)."""

from __future__ import annotations

import customtkinter as ctk

from core.classical_algos import (
    CLASSICAL_CIPHERS,
    brute_force_classical,
    classical_decrypt,
    classical_encrypt,
    index_of_coincidence,
    kasiski_examination,
    known_plaintext_attack,
    letter_frequency,
)
from core.utils import activity_store
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class ClassicalPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "CLASSICAL CIPHER SUITE & CRYPTANALYSIS",
            "35 Historical Ciphers (Caesar -> Enigma & Lorenz & VIC) • Brute Force Ranker • Known-Plaintext Attack • Frequency Chart • IoC • Kasiski",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))
        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Cipher:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.cipher_combo = style_combo(r1, values=CLASSICAL_CIPHERS, width=210)
        self.cipher_combo.set("Enigma")
        self.cipher_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Key 1 / Shift / Pos:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.key1_entry = style_entry(r1, placeholder="KEY / 3 / AAA / 3 3 2 5", width=160)
        self.key1_entry.insert(0, "AAA")
        self.key1_entry.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Key 2 / Plugboard:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.key2_entry = style_entry(r1, placeholder="SECRET / AB CD", width=160)
        self.key2_entry.insert(0, "DRAGON")
        self.key2_entry.pack(side="left", fill="x", expand=True)

        r2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=(2, 6))
        ctk.CTkLabel(r2, text="Enigma Rotors:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.rotors_entry = style_entry(r2, width=100); self.rotors_entry.insert(0, "I II III"); self.rotors_entry.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(r2, text="Rings:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.rings_entry = style_entry(r2, width=70); self.rings_entry.insert(0, "AAA"); self.rings_entry.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(r2, text="Reflector:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.refl_combo = style_combo(r2, values=["B", "C"], width=65); self.refl_combo.set("B"); self.refl_combo.pack(side="left", padx=(0, 12))
        ctk.CTkLabel(r2, text="Period:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.period_entry = style_entry(r2, width=55); self.period_entry.insert(0, "5"); self.period_entry.pack(side="left")

        r3 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r3.pack(fill="x", padx=14, pady=(4, 12))
        style_button(r3, "Encrypt", command=self._encrypt, primary=True, width=100).pack(side="left", padx=(0, 6))
        style_button(r3, "Decrypt", command=self._decrypt, primary=True, width=100).pack(side="left", padx=(0, 6))
        style_button(r3, "Brute Force", command=self._bruteforce, primary=False, width=105).pack(side="left", padx=(0, 6))
        style_button(r3, "Freq + IoC + Kasiski", command=self._analyze, primary=False, width=155).pack(side="left", padx=(0, 6))
        self.kpa_entry = style_entry(r3, placeholder="Known plaintext...", width=150)
        self.kpa_entry.pack(side="left", fill="x", expand=True, padx=(4, 6))
        style_button(r3, "KPA Attack", command=self._kpa, primary=False, width=100).pack(side="left")

        io = ctk.CTkFrame(scroll, fg_color="transparent")
        io.pack(fill="both", expand=True)
        io.grid_columnconfigure(0, weight=1)
        io.grid_columnconfigure(1, weight=1)

        c1 = style_card(io)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(c1, text="INPUT TEXT", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.in_box = style_textbox(c1, height=270)
        self.in_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        c2 = style_card(io)
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        top2 = ctk.CTkFrame(c2, fg_color="transparent")
        top2.pack(fill="x", padx=12, pady=(8, 4))
        ctk.CTkLabel(top2, text="OUTPUT / CRYPTANALYSIS", font=make_font("small", bold=True), text_color=self.pal["muted"]).pack(side="left")
        style_button(top2, "Swap", command=self._swap, primary=False, width=60, height=24).pack(side="right")
        self.out_box = style_textbox(c2, height=270)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    def _opts(self) -> dict:
        return {
            "rotors": self.rotors_entry.get().strip() or "I II III",
            "rings": self.rings_entry.get().strip() or "AAA",
            "reflector": self.refl_combo.get(),
            "period": int(self.period_entry.get().strip() or "5") if self.period_entry.get().strip().isdigit() else 5,
        }

    def _encrypt(self) -> None:
        try:
            res = classical_encrypt(self.cipher_combo.get(), self.in_box.get("1.0", "end-1c"), self.key1_entry.get(), self.key2_entry.get(), **self._opts())
            self.out_box.delete("1.0", "end"); self.out_box.insert("1.0", res)
            activity_store.record("Classical Encrypt", self.cipher_combo.get())
        except Exception as exc:
            self.show_error("Classical Encrypt Error", str(exc))

    def _decrypt(self) -> None:
        try:
            res = classical_decrypt(self.cipher_combo.get(), self.in_box.get("1.0", "end-1c"), self.key1_entry.get(), self.key2_entry.get(), **self._opts())
            self.out_box.delete("1.0", "end"); self.out_box.insert("1.0", res)
            activity_store.record("Classical Decrypt", self.cipher_combo.get())
        except Exception as exc:
            self.show_error("Classical Decrypt Error", str(exc))

    def _bruteforce(self) -> None:
        c = self.cipher_combo.get()
        if c not in ("Caesar", "Affine", "Rail Fence", "Atbash", "ROT13", "XOR-SingleByte"):
            c = "Caesar"
        hits = brute_force_classical(self.in_box.get("1.0", "end-1c"), c)
        lines = [f"=== BRUTE FORCE ({c}) — Sorted by English Score ==="]
        for h in hits[:15]:
            lines.append(f"[{h['score']:>7.1f}] {h['key']:<14} -> {h['plaintext'][:100]}")
        self.out_box.delete("1.0", "end"); self.out_box.insert("1.0", "\n".join(lines))

    def _analyze(self) -> None:
        txt = self.in_box.get("1.0", "end-1c")
        ioc = index_of_coincidence(txt)
        freq = letter_frequency(txt)
        kas = kasiski_examination(txt)
        lines = [
            f"Index of Coincidence (IoC): {ioc:.5f}  (English ~0.0667, Random ~0.0385)",
            f"Kasiski Likely Key Lengths: {kas['likely_key_lengths']}",
            f"Repeated Sequences: {list(kas['repeated_sequences'].items())[:8]}",
            "",
            "Letter Frequency Distribution:",
        ]
        for ch, (cnt, pct) in sorted(freq.items(), key=lambda x: x[1][1], reverse=True):
            bar = "█" * int(pct * 1.5)
            lines.append(f"  {ch}: {cnt:4d} ({pct:5.2f}%) {bar}")
        self.out_box.delete("1.0", "end"); self.out_box.insert("1.0", "\n".join(lines))

    def _kpa(self) -> None:
        kp = self.kpa_entry.get().strip()
        c = self.cipher_combo.get()
        if c not in ("Caesar", "Vigenere", "Affine", "XOR"):
            c = "Vigenere"
        try:
            res = known_plaintext_attack(self.in_box.get("1.0", "end-1c"), kp, c)
            self.out_box.delete("1.0", "end"); self.out_box.insert("1.0", str(res))
        except Exception as exc:
            self.show_error("KPA Error", str(exc))

    def _swap(self) -> None:
        v = self.out_box.get("1.0", "end-1c")
        self.in_box.delete("1.0", "end")
        self.in_box.insert("1.0", v)
