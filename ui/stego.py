"""Steganography & Steganalysis UI Tab (Section 3.11)."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.steganography import (
    analyze_image_steganalysis,
    audio_extract,
    audio_hide,
    image_extract,
    image_hide,
    text_extract,
    text_hide,
)
from core.utils import activity_store
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class StegoPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "STEGANOGRAPHY & STEGANALYSIS ENGINE",
            "Image LSB (PNG/BMP/TIFF) • Arbitrary File Hiding • Image Steganalysis • Audio (WAV/MP3) • Text Zero-Width (.txt) • AES-256-GCM Payload Encryption",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))

        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Carrier Mode:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.mode_combo = style_combo(r1, values=["Image (PNG/BMP/TIFF)", "Audio (WAV/MP3)", "Text (Zero-Width)"], width=190)
        self.mode_combo.set("Image (PNG/BMP/TIFF)")
        self.mode_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Optional Payload Password:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.pw_entry = style_entry(r1, placeholder="Leave empty for unencrypted or enter AES-GCM password", show="•", width=260)
        self.pw_entry.pack(side="left", fill="x", expand=True)

        r2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(r2, text="Carrier File:", width=100, anchor="w", font=make_font("small")).pack(side="left")
        self.carrier_entry = style_entry(r2, placeholder="Cover image / audio / stego file...")
        self.carrier_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(r2, "Browse Carrier", command=self._pick_carrier, primary=False, width=120).pack(side="left")

        r3 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r3.pack(fill="x", padx=14, pady=4)
        ctk.CTkLabel(r3, text="Payload File:", width=100, anchor="w", font=make_font("small")).pack(side="left")
        self.payload_file_entry = style_entry(r3, placeholder="Optional file to hide inside carrier (leave blank to hide Secret Text below)...")
        self.payload_file_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(r3, "Browse Payload", command=self._pick_payload, primary=False, width=120).pack(side="left")

        r4 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r4.pack(fill="x", padx=14, pady=(6, 12))
        style_button(r4, "Hide Data / File", command=self._hide, primary=True, width=140).pack(side="left", padx=(0, 8))
        style_button(r4, "Extract Hidden Data", command=self._extract, primary=True, width=160).pack(side="left", padx=(0, 8))
        style_button(r4, "Steganalysis (Image)", command=self._steganalysis, primary=False, width=165).pack(side="left")

        io = ctk.CTkFrame(scroll, fg_color="transparent")
        io.pack(fill="both", expand=True)
        io.grid_columnconfigure(0, weight=1)
        io.grid_columnconfigure(1, weight=1)

        c1 = style_card(io)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(c1, text="SECRET TEXT / COVER TEXT (FOR ZERO-WIDTH)", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.text_box = style_textbox(c1, height=240)
        self.text_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        c2 = style_card(io)
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(c2, text="EXTRACTION / STEGANALYSIS OUTPUT", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.out_box = style_textbox(c2, height=240)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    def _pick_carrier(self) -> None:
        fp = filedialog.askopenfilename(title="Select carrier / stego file")
        if fp:
            self.carrier_entry.delete(0, "end")
            self.carrier_entry.insert(0, fp)

    def _pick_payload(self) -> None:
        fp = filedialog.askopenfilename(title="Select any file to hide")
        if fp:
            self.payload_file_entry.delete(0, "end")
            self.payload_file_entry.insert(0, fp)

    def _hide(self) -> None:
        mode = self.mode_combo.get()
        pw = self.pw_entry.get()
        pfile = self.payload_file_entry.get().strip()
        if pfile:
            p_path = Path(pfile)
            payload_bytes = p_path.read_bytes()
            fname = p_path.name
        else:
            payload_bytes = self.text_box.get("1.0", "end-1c").encode("utf-8")
            fname = ""

        if mode == "Text (Zero-Width)":
            cover_txt = self.text_box.get("1.0", "end-1c") if not pfile else "Innocent cover message."
            if pfile:
                secret = payload_bytes
            else:
                lines = cover_txt.split("\n---\n", 1)
                cover_txt = lines[0]
                secret = (lines[1] if len(lines) > 1 else cover_txt).encode("utf-8")
            stego = text_hide(cover_txt, secret, password=pw)
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", stego)
            activity_store.record("Stego Hide", "Zero-Width Text")
            return

        carrier = self.carrier_entry.get().strip()
        if not carrier:
            self.show_error("Missing Carrier", "Choose a cover image or audio file.")
            return
        ext = ".png" if mode.startswith("Image") else Path(carrier).suffix
        out_p = filedialog.asksaveasfilename(defaultextension=ext, title="Save stego file as")
        if not out_p:
            return

        def work():
            if mode.startswith("Image"):
                return image_hide(carrier, out_p, payload_bytes, filename=fname, password=pw)
            return audio_hide(carrier, out_p, payload_bytes, filename=fname, password=pw)

        def ok(res: dict):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", f"Stego created: {res['output_path']}\nDetails: {res}")
            activity_store.record("Stego Hide", mode)

        self.run_async(work, on_success=ok, status_text="Embedding hidden payload...")

    def _extract(self) -> None:
        mode = self.mode_combo.get()
        pw = self.pw_entry.get()
        if mode == "Text (Zero-Width)":
            src_txt = self.text_box.get("1.0", "end-1c")
            try:
                res = text_extract(src_txt, password=pw)
                self.out_box.delete("1.0", "end")
                self.out_box.insert("1.0", res["data"].decode("utf-8", errors="replace"))
            except Exception as exc:
                self.show_error("Extract Failed", str(exc))
            return

        carrier = self.carrier_entry.get().strip()
        if not carrier:
            self.show_error("Missing File", "Select stego image or audio file.")
            return

        def work():
            if mode.startswith("Image"):
                return image_extract(carrier, password=pw)
            return audio_extract(carrier, password=pw)

        def ok(res: dict):
            self.out_box.delete("1.0", "end")
            if res["is_file"] and res["filename"]:
                save_to = filedialog.asksaveasfilename(initialfile=res["filename"], title="Save extracted hidden file")
                if save_to:
                    Path(save_to).write_bytes(res["data"])
                    self.out_box.insert("1.0", f"Extracted file '{res['filename']}' ({len(res['data'])} B) -> {save_to}")
            else:
                self.out_box.insert("1.0", res["data"].decode("utf-8", errors="replace"))
            activity_store.record("Stego Extract", mode)

        self.run_async(work, on_success=ok, status_text="Extracting hidden data...")

    def _steganalysis(self) -> None:
        carrier = self.carrier_entry.get().strip()
        if not carrier:
            self.show_error("Missing Image", "Choose an image file to inspect.")
            return

        def work():
            return analyze_image_steganalysis(carrier)

        def ok(res: dict):
            self.out_box.delete("1.0", "end")
            lines = [f"{k}: {v}" for k, v in res.items()]
            self.out_box.insert("1.0", "\n".join(lines))

        self.run_async(work, on_success=ok, status_text="Running LSB steganalysis...")
