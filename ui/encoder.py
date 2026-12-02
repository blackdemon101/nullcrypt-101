"""Encoding / Decoding, Bitwise & Heuristic Auto-Detection UI Tab (Section 3.9)."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.encoding import chain_decode, chain_encode, decode_data, detect_encoding, encode_data, list_encodings
from core.utils import activity_store
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class EncoderPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "ENCODING / DECODING & BITWISE WORKBENCH",
            "Base16–Base100 • Binary/Oct/Dec • URL/HTML/XML/JSON/Punycode • Morse/Braille/NATO/PigLatin • ROT5/13/18/47 • Bitwise • Chaining • Auto-Detect",
        )
        self._chain: list[tuple[str, dict]] = []

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))
        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Encoding:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.enc_combo = style_combo(r1, values=list_encodings(), width=210)
        self.enc_combo.set("Base64")
        self.enc_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Bitwise Mask (hex):", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.mask_entry = style_entry(r1, placeholder="ff", width=90)
        self.mask_entry.insert(0, "aa")
        self.mask_entry.pack(side="left", padx=(0, 10))

        self.chain_chk = ctk.CTkCheckBox(r1, text="Chain Mode", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chain_chk.pack(side="left", padx=(0, 8))
        style_button(r1, "+ Add to Chain", command=self._add_chain, primary=False, width=115).pack(side="left", padx=(0, 6))
        style_button(r1, "Clear Chain", command=self._clear_chain, primary=False, width=95).pack(side="left")

        self.chain_lbl = ctk.CTkLabel(ctrl, text="Chain: Single Encoding Mode", font=make_font("small", mono=True), text_color=self.pal["muted"], anchor="w")
        self.chain_lbl.pack(fill="x", padx=14, pady=(0, 6))

        r2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=(0, 12))
        style_button(r2, "Encode Text", command=self._encode_text, primary=True, width=115).pack(side="left", padx=(0, 8))
        style_button(r2, "Decode Text", command=self._decode_text, primary=True, width=115).pack(side="left", padx=(0, 8))
        style_button(r2, "Auto-Detect", command=self._auto_detect, primary=False, width=110).pack(side="left", padx=(0, 8))
        style_button(r2, "Encode File", command=lambda: self._file_op(True), primary=False, width=105).pack(side="left", padx=(0, 8))
        style_button(r2, "Decode File", command=lambda: self._file_op(False), primary=False, width=105).pack(side="left", padx=(0, 8))
        style_button(r2, "Swap I/O", command=self._swap, primary=False, width=90).pack(side="right")

        io = ctk.CTkFrame(scroll, fg_color="transparent")
        io.pack(fill="both", expand=True)
        io.grid_columnconfigure(0, weight=1)
        io.grid_columnconfigure(1, weight=1)

        c1 = style_card(io)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(c1, text="INPUT", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(8, 4))
        self.in_box = style_textbox(c1, height=280)
        self.in_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        c2 = style_card(io)
        c2.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        top2 = ctk.CTkFrame(c2, fg_color="transparent")
        top2.pack(fill="x", padx=12, pady=(8, 4))
        ctk.CTkLabel(top2, text="OUTPUT / AUTO-DETECT RESULTS", font=make_font("small", bold=True), text_color=self.pal["muted"]).pack(side="left")
        style_button(top2, "Copy", command=lambda: self.copy_to_clipboard(self.out_box.get("1.0", "end-1c"), auto_clear=False), primary=False, width=65, height=24).pack(side="right")
        self.out_box = style_textbox(c2, height=280)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    def _opts(self) -> dict:
        m = self.mask_entry.get().strip() or "aa"
        try:
            return {"mask": bytes.fromhex(m)}
        except ValueError:
            return {"mask": m.encode("utf-8")}

    def _add_chain(self) -> None:
        self._chain.append((self.enc_combo.get(), self._opts()))
        self.chain_chk.select()
        self.chain_lbl.configure(text="Chain: " + " -> ".join(x[0] for x in self._chain))

    def _clear_chain(self) -> None:
        self._chain.clear()
        self.chain_chk.deselect()
        self.chain_lbl.configure(text="Chain: Single Encoding Mode")

    def _encode_text(self) -> None:
        data = self.in_box.get("1.0", "end-1c").encode("utf-8")
        try:
            if self.chain_chk.get() and self._chain:
                res = chain_encode(self._chain, data)
            else:
                res = encode_data(self.enc_combo.get(), data, **self._opts())
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", res.decode("utf-8", errors="replace"))
            activity_store.record("Encode", self.enc_combo.get())
        except Exception as exc:
            self.show_error("Encode Error", str(exc))

    def _decode_text(self) -> None:
        data = self.in_box.get("1.0", "end-1c").encode("utf-8")
        try:
            if self.chain_chk.get() and self._chain:
                res = chain_decode(self._chain, data)
            else:
                res = decode_data(self.enc_combo.get(), data, **self._opts())
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", res.decode("utf-8", errors="replace"))
            activity_store.record("Decode", self.enc_combo.get())
        except Exception as exc:
            self.show_error("Decode Error", str(exc))

    def _auto_detect(self) -> None:
        txt = self.in_box.get("1.0", "end-1c")
        hits = detect_encoding(txt)
        self.out_box.delete("1.0", "end")
        if not hits:
            self.out_box.insert("1.0", "No strong encoding pattern matched.")
            return
        lines = [f"[{int(conf*100):3d}%] {name:<18} -> {preview}" for name, conf, preview in hits]
        self.out_box.insert("1.0", "\n".join(lines))

    def _file_op(self, is_encode: bool) -> None:
        fp = filedialog.askopenfilename(title="Select file")
        if not fp:
            return
        out_p = filedialog.asksaveasfilename(title="Save output file")
        if not out_p:
            return
        enc = self.enc_combo.get()
        opts = self._opts()
        chain = list(self._chain) if (self.chain_chk.get() and self._chain) else None

        def work():
            raw = Path(fp).read_bytes()
            if chain:
                res = chain_encode(chain, raw) if is_encode else chain_decode(chain, raw)
            else:
                res = encode_data(enc, raw, **opts) if is_encode else decode_data(enc, raw, **opts)
            Path(out_p).write_bytes(res)
            return out_p

        self.run_async(work, on_success=lambda p: self.show_info("Done", f"Saved output to:\n{p}"), status_text="Processing file encoding...")

    def _swap(self) -> None:
        v = self.out_box.get("1.0", "end-1c")
        self.in_box.delete("1.0", "end")
        self.in_box.insert("1.0", v)
