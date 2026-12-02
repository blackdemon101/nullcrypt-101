"""Multi-Layer Encryption Engine UI (Up to 500 Stacked Layers)."""

from __future__ import annotations

import base64
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.encoding import list_encodings
from core.layer_engine import (
    MAX_LAYERS,
    SAFE_STACK_CLASSICAL,
    LayerSpec,
    decrypt_stack,
    encrypt_stack,
    estimate_stack,
    generate_random_stack,
    load_nullstack,
    save_nullstack,
)
from core.symmetric import ALGORITHM_REGISTRY
from core.utils import activity_store, format_bytes
from ui.theme import BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class MultiLayerPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "MULTI-LAYER ENCRYPTION ENGINE (UP TO 500 LAYERS)",
            "Top-Down Encrypt • Bottom-Up Decrypt • Mix Symmetric, Stream, Custom, Classical & Encoding • .nullstack Profiles • 50-Layer Randomizer",
        )
        self.layers: list[LayerSpec] = []

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        # Layer Builder Toolbar
        builder = style_card(scroll)
        builder.pack(fill="x", pady=(0, 10))

        r1 = ctk.CTkFrame(builder, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Category:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.kind_combo = style_combo(
            r1,
            values=["Symmetric", "Stream", "XOR", "Custom", "Classical", "Encoding"],
            command=self._on_kind_changed,
            width=120,
        )
        self.kind_combo.set("Symmetric")
        self.kind_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Algorithm:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.alg_combo = style_combo(r1, values=[], width=200)
        self.alg_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r1, text="Layer Key:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.layer_key = style_entry(r1, placeholder="Key for this layer...", width=180)
        self.layer_key.pack(side="left", fill="x", expand=True, padx=(0, 8))
        style_button(r1, "+ Add Layer", command=self._add_layer, primary=True, width=110).pack(side="left")

        r2 = ctk.CTkFrame(builder, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=(4, 12))
        style_button(r2, "Randomize 50 Layers", command=self._randomize_50, primary=True, width=165).pack(side="left", padx=(0, 8))
        style_button(r2, "Save .nullstack", command=self._save_profile, primary=False, width=120).pack(side="left", padx=(0, 8))
        style_button(r2, "Load .nullstack", command=self._load_profile, primary=False, width=120).pack(side="left", padx=(0, 8))
        style_button(r2, "Clear Stack", command=self._clear_layers, primary=False, width=100).pack(side="left")
        self.est_lbl = ctk.CTkLabel(r2, text="0 / 500 layers", font=make_font("small", mono=True), text_color=self.pal["muted"])
        self.est_lbl.pack(side="right")

        # Visual Stack List (up/down reorder + remove)
        stack_card = style_card(scroll)
        stack_card.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(
            stack_card,
            text="ACTIVE LAYER PIPELINE (TOP -> BOTTOM ON ENCRYPT, REVERSED ON DECRYPT)",
            font=make_font("small", bold=True),
            text_color=self.pal["muted"],
            anchor="w",
        ).pack(fill="x", padx=14, pady=(10, 4))
        self.stack_scroll = ctk.CTkScrollableFrame(stack_card, height=175, fg_color="#0E0E0E")
        self.stack_scroll.pack(fill="x", padx=14, pady=(0, 12))

        # Execution + Text/File IO
        exec_card = style_card(scroll)
        exec_card.pack(fill="both", expand=True)
        er = ctk.CTkFrame(exec_card, fg_color="transparent")
        er.pack(fill="x", padx=14, pady=(12, 6))
        style_button(er, "Encrypt Text", command=self._encrypt_text, primary=True, width=125).pack(side="left", padx=(0, 8))
        style_button(er, "Decrypt Text", command=self._decrypt_text, primary=True, width=125).pack(side="left", padx=(0, 8))
        style_button(er, "Encrypt File", command=self._encrypt_file, primary=False, width=110).pack(side="left", padx=(0, 8))
        style_button(er, "Decrypt File", command=self._decrypt_file, primary=False, width=110).pack(side="left", padx=(0, 8))
        style_button(er, "Swap I/O", command=self._swap, primary=False, width=90).pack(side="right")

        self.prog_bar = ctk.CTkProgressBar(exec_card, progress_color="#FFFFFF", fg_color="#2A2A2A", height=8)
        self.prog_bar.set(0)
        self.prog_bar.pack(fill="x", padx=14, pady=(0, 8))

        io = ctk.CTkFrame(exec_card, fg_color="transparent")
        io.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        io.grid_columnconfigure(0, weight=1)
        io.grid_columnconfigure(1, weight=1)
        self.in_box = style_textbox(io, height=150)
        self.in_box.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.out_box = style_textbox(io, height=150)
        self.out_box.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        self._on_kind_changed("Symmetric")
        self._render_stack()

    def _on_kind_changed(self, kind: str) -> None:
        if kind in ("Symmetric", "Stream", "XOR", "Custom"):
            vals = [k for k, v in ALGORITHM_REGISTRY.items() if v.category == kind]
        elif kind == "Classical":
            vals = SAFE_STACK_CLASSICAL
        else:
            vals = list_encodings()
        self.alg_combo.configure(values=vals)
        if vals:
            self.alg_combo.set(vals[0])

    def _add_layer(self) -> None:
        if len(self.layers) >= MAX_LAYERS:
            self.show_error("Limit Reached", f"Maximum {MAX_LAYERS} layers supported.")
            return
        kind = self.kind_combo.get()
        alg = self.alg_combo.get()
        key = self.layer_key.get()
        if kind in ("Symmetric", "Stream", "XOR", "Custom") and not key:
            self.show_error("Key Required", f"Enter a key for {alg}.")
            return
        self.layers.append(LayerSpec(kind=kind, algorithm=alg, key=key))
        self._render_stack()

    def _randomize_50(self) -> None:
        base_secret = self.layer_key.get().strip() or None
        self.layers = generate_random_stack(50, base_secret=base_secret)
        self._render_stack()

    def _move_layer(self, idx: int, delta: int) -> None:
        nxt = idx + delta
        if 0 <= nxt < len(self.layers):
            self.layers[idx], self.layers[nxt] = self.layers[nxt], self.layers[idx]
            self._render_stack()

    def _remove_layer(self, idx: int) -> None:
        if 0 <= idx < len(self.layers):
            self.layers.pop(idx)
            self._render_stack()

    def _clear_layers(self) -> None:
        self.layers.clear()
        self._render_stack()

    def _render_stack(self) -> None:
        for w in self.stack_scroll.winfo_children():
            w.destroy()
        in_sz = max(1, len(self.in_box.get("1.0", "end-1c").encode("utf-8")))
        est = estimate_stack(in_sz, self.layers)
        self.est_lbl.configure(
            text=f"{len(self.layers)} / {MAX_LAYERS} layers | Est. out: {format_bytes(est['final_estimated_bytes'])} | Est. time: {est['estimated_seconds']}s"
        )
        if not self.layers:
            ctk.CTkLabel(self.stack_scroll, text="Stack is empty. Add layers above or click Randomize 50 Layers.", text_color="#666666", font=make_font("small")).pack(pady=16)
            return

        # Render compact cards (cap visible controls cleanly if >100, or render all up to 500 cleanly)
        for idx, l in enumerate(self.layers):
            row = ctk.CTkFrame(self.stack_scroll, fg_color="#171717", corner_radius=4)
            row.pack(fill="x", pady=2, padx=4)
            key_preview = (l.key[:12] + "...") if len(l.key) > 12 else (l.key or "(none)")
            ctk.CTkLabel(
                row,
                text=f"#{idx + 1:03d}  [{l.kind}]  {l.algorithm}   |   key: {key_preview}",
                font=make_font("small", mono=True),
                text_color="#FFFFFF",
                anchor="w",
            ).pack(side="left", fill="x", expand=True, padx=10, pady=4)
            style_button(row, "↑", command=lambda i=idx: self._move_layer(i, -1), primary=False, width=30, height=24).pack(side="left", padx=2)
            style_button(row, "↓", command=lambda i=idx: self._move_layer(i, 1), primary=False, width=30, height=24).pack(side="left", padx=2)
            style_button(row, "✕", command=lambda i=idx: self._remove_layer(i), primary=False, width=30, height=24).pack(side="left", padx=(2, 6))

    def _save_profile(self) -> None:
        if not self.layers:
            self.show_error("Empty Stack", "Add layers before saving.")
            return
        fp = filedialog.asksaveasfilename(defaultextension=".nullstack", filetypes=[("NullStack Profile", "*.nullstack")])
        if fp:
            save_nullstack(fp, self.layers)
            self.app.set_status(f"Saved {len(self.layers)}-layer profile", 0.0)

    def _load_profile(self) -> None:
        fp = filedialog.askopenfilename(filetypes=[("NullStack Profile", "*.nullstack"), ("JSON", "*.json")])
        if fp:
            self.layers = load_nullstack(fp)
            self._render_stack()

    def _encrypt_text(self) -> None:
        if not self.layers:
            self.show_error("Empty Stack", "Add at least one layer.")
            return
        txt = self.in_box.get("1.0", "end-1c")
        layers_copy = list(self.layers)

        def prog(i: int, tot: int, _m: str):
            self.after(0, lambda: self.prog_bar.set(i / max(1, tot)))

        def work():
            ct = encrypt_stack(txt.encode("utf-8"), layers_copy, progress_cb=prog)
            return base64.b64encode(ct).decode("ascii")

        def ok(res: str):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", res)
            activity_store.record("Multi-Layer Encrypt", f"{len(layers_copy)} layers")

        self.run_async(work, on_success=ok, status_text=f"Encrypting {len(layers_copy)} layers...")

    def _decrypt_text(self) -> None:
        if not self.layers:
            self.show_error("Empty Stack", "Load or build the matching layer stack.")
            return
        txt = self.in_box.get("1.0", "end-1c").strip()
        layers_copy = list(self.layers)

        def prog(i: int, tot: int, _m: str):
            self.after(0, lambda: self.prog_bar.set(i / max(1, tot)))

        def work():
            raw = base64.b64decode(txt)
            pt = decrypt_stack(raw, layers_copy, progress_cb=prog)
            return pt.decode("utf-8", errors="replace")

        def ok(res: str):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", res)
            activity_store.record("Multi-Layer Decrypt", f"{len(layers_copy)} layers")

        self.run_async(work, on_success=ok, status_text=f"Decrypting {len(layers_copy)} layers...")

    def _encrypt_file(self) -> None:
        if not self.layers:
            self.show_error("Empty Stack", "Add at least one layer.")
            return
        fp = filedialog.askopenfilename(title="Select file to multi-layer encrypt")
        if not fp:
            return
        layers_copy = list(self.layers)
        out_p = Path(fp + ".nullstack_enc")

        def work():
            ct = encrypt_stack(Path(fp).read_bytes(), layers_copy)
            out_p.write_bytes(ct)
            return str(out_p)

        self.run_async(work, on_success=lambda r: self.show_info("Done", f"Encrypted to:\n{r}"), status_text="Encrypting file stack...")

    def _decrypt_file(self) -> None:
        if not self.layers:
            self.show_error("Empty Stack", "Load matching layer stack.")
            return
        fp = filedialog.askopenfilename(title="Select .nullstack_enc file")
        if not fp:
            return
        layers_copy = list(self.layers)
        out_p = filedialog.asksaveasfilename(title="Save decrypted file as")
        if not out_p:
            return

        def work():
            pt = decrypt_stack(Path(fp).read_bytes(), layers_copy)
            Path(out_p).write_bytes(pt)
            return out_p

        self.run_async(work, on_success=lambda r: self.show_info("Done", f"Decrypted to:\n{r}"), status_text="Decrypting file stack...")

    def _swap(self) -> None:
        v = self.out_box.get("1.0", "end-1c")
        self.in_box.delete("1.0", "end")
        self.in_box.insert("1.0", v)
        self._render_stack()
