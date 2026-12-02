"""Monochrome Black/White/Grey UI Theme, Reusable Components & Async Helpers."""

from __future__ import annotations

import threading
import time
import traceback
from tkinter import messagebox
from typing import Any, Callable

import customtkinter as ctk

from core.settings_manager import settings_manager
from core.symmetric import ALGORITHM_REGISTRY
from core.utils import get_logger

log = get_logger("nullcrypt.ui")


def get_palette() -> dict[str, str]:
    theme = settings_manager.get("theme", "Pure Black")
    if theme == "Dark Grey":
        return {
            "bg": "#121212",
            "sidebar": "#0d0d0d",
            "panel": "#181818",
            "card": "#202020",
            "input": "#151515",
            "border": "#333333",
            "text": "#FFFFFF",
            "muted": "#888888",
            "dim": "#555555",
            "accent": "#FFFFFF",
            "accent_fg": "#000000",
            "hover": "#2A2A2A",
            "btn_hover": "#DDDDDD",
        }
    return {
        "bg": "#000000",
        "sidebar": "#0a0a0a",
        "panel": "#111111",
        "card": "#1a1a1a",
        "input": "#0d0d0d",
        "border": "#333333",
        "text": "#FFFFFF",
        "muted": "#888888",
        "dim": "#555555",
        "accent": "#FFFFFF",
        "accent_fg": "#000000",
        "hover": "#222222",
        "btn_hover": "#DDDDDD",
    }


def get_font_sizes() -> dict[str, int]:
    sz = settings_manager.get("font_size", "Medium")
    delta = -2 if sz == "Small" else (2 if sz == "Large" else 0)
    return {
        "title": 22 + delta,
        "heading": 15 + delta,
        "body": 13 + delta,
        "small": 11 + delta,
        "mono": 12 + delta,
    }


def make_font(kind: str = "body", bold: bool = False, mono: bool = False) -> ctk.CTkFont:
    import sys

    sizes = get_font_sizes()
    if sys.platform.startswith("win"):
        family = "Consolas" if mono else "Segoe UI"
    elif sys.platform == "darwin":
        family = "Menlo" if mono else "SF Pro Text"
    else:
        family = "DejaVu Sans Mono" if mono else "DejaVu Sans"
    return ctk.CTkFont(
        family=family,
        size=sizes.get(kind, sizes["body"]),
        weight="bold" if bold else "normal",
    )


def style_button(
    master,
    text: str,
    command: Callable | None = None,
    primary: bool = True,
    width: int = 120,
    height: int = 34,
) -> ctk.CTkButton:
    pal = get_palette()
    if primary:
        return ctk.CTkButton(
            master,
            text=text,
            command=command,
            width=width,
            height=height,
            corner_radius=4,
            fg_color=pal["accent"],
            text_color=pal["accent_fg"],
            hover_color=pal["btn_hover"],
            border_width=1,
            border_color=pal["accent"],
            font=make_font("body", bold=True),
        )
    return ctk.CTkButton(
        master,
        text=text,
        command=command,
        width=width,
        height=height,
        corner_radius=4,
        fg_color=pal["card"],
        text_color=pal["text"],
        hover_color=pal["hover"],
        border_width=1,
        border_color=pal["border"],
        font=make_font("body"),
    )


def style_card(master, **kwargs) -> ctk.CTkFrame:
    pal = get_palette()
    return ctk.CTkFrame(
        master,
        fg_color=pal["card"],
        border_color=pal["border"],
        border_width=1,
        corner_radius=6,
        **kwargs,
    )


def style_entry(master, placeholder: str = "", show: str = "", width: int = 240, **kwargs) -> ctk.CTkEntry:
    pal = get_palette()
    return ctk.CTkEntry(
        master,
        placeholder_text=placeholder,
        show=show,
        width=width,
        height=34,
        corner_radius=4,
        fg_color=pal["input"],
        border_color=pal["border"],
        border_width=1,
        text_color=pal["text"],
        placeholder_text_color=pal["dim"],
        font=make_font("mono", mono=True),
        **kwargs,
    )


def style_textbox(master, height: int = 140, **kwargs) -> ctk.CTkTextbox:
    pal = get_palette()
    return ctk.CTkTextbox(
        master,
        height=height,
        corner_radius=4,
        fg_color=pal["input"],
        border_color=pal["border"],
        border_width=1,
        text_color=pal["text"],
        font=make_font("mono", mono=True),
        **kwargs,
    )


def style_combo(master, values: list[str], command: Callable | None = None, width: int = 220, **kwargs) -> ctk.CTkComboBox:
    pal = get_palette()
    return ctk.CTkComboBox(
        master,
        values=values,
        command=command,
        width=width,
        height=34,
        corner_radius=4,
        fg_color=pal["input"],
        border_color=pal["border"],
        button_color=pal["border"],
        button_hover_color=pal["hover"],
        dropdown_fg_color=pal["panel"],
        dropdown_hover_color=pal["hover"],
        dropdown_text_color=pal["text"],
        text_color=pal["text"],
        font=make_font("body"),
        **kwargs,
    )


class AlgorithmSelector(ctk.CTkFrame):
    """Reusable grouped + searchable algorithm selector with live metadata info."""

    def __init__(
        self,
        master,
        categories: list[str] | None = None,
        default_algo: str = "AES-256-GCM",
        on_change: Callable[[str], None] | None = None,
        **kwargs,
    ) -> None:
        pal = get_palette()
        super().__init__(master, fg_color="transparent", **kwargs)
        self.on_change = on_change
        self.categories = categories or ["All", "Symmetric", "Stream", "XOR", "Custom"]

        self.grid_columnconfigure(1, weight=1)

        self.cat_combo = style_combo(
            self,
            values=self.categories,
            command=self._on_filter_changed,
            width=120,
        )
        self.cat_combo.set(self.categories[0])
        self.cat_combo.grid(row=0, column=0, padx=(0, 6))

        self.search_var = ctk.StringVar()
        self.search_entry = style_entry(self, placeholder="Filter algo...", width=130, textvariable=self.search_var)
        self.search_entry.grid(row=0, column=1, sticky="ew", padx=(0, 6))
        self.search_var.trace_add("write", lambda *_: self._on_filter_changed())

        self.algo_combo = style_combo(
            self,
            values=self._matching_algos(),
            command=self._on_algo_selected,
            width=220,
        )
        self.algo_combo.grid(row=0, column=2)

        self.info_label = ctk.CTkLabel(
            self,
            text="",
            text_color=pal["muted"],
            font=make_font("small"),
            anchor="w",
        )
        self.info_label.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(4, 0))

        if default_algo in ALGORITHM_REGISTRY:
            self.algo_combo.set(default_algo)
        self._update_info()

    def _matching_algos(self) -> list[str]:
        cat = self.cat_combo.get()
        q = self.search_var.get().strip().lower()
        out = []
        for name, spec in ALGORITHM_REGISTRY.items():
            if cat != "All" and spec.category != cat:
                continue
            if q and q not in name.lower() and q not in spec.description.lower():
                continue
            out.append(name)
        return out or ["AES-256-GCM"]

    def _on_filter_changed(self, *_) -> None:
        matches = self._matching_algos()
        self.algo_combo.configure(values=matches)
        if self.algo_combo.get() not in matches:
            self.algo_combo.set(matches[0])
        self._update_info()
        if self.on_change:
            self.on_change(self.algo_combo.get())

    def _on_algo_selected(self, choice: str) -> None:
        self._update_info()
        if self.on_change:
            self.on_change(choice)

    def _update_info(self) -> None:
        spec = ALGORITHM_REGISTRY.get(self.algo_combo.get())
        if spec:
            self.info_label.configure(
                text=f"[{spec.category}] Key: {spec.key_size * 8}-bit | IV: {spec.iv_size}B | Block: {spec.block_size}B — {spec.description}"
            )

    def get(self) -> str:
        return self.algo_combo.get()

    def set(self, algo_name: str) -> None:
        if algo_name in ALGORITHM_REGISTRY:
            self.cat_combo.set("All")
            self.search_var.set("")
            self.algo_combo.configure(values=self._matching_algos())
            self.algo_combo.set(algo_name)
            self._update_info()


class BasePage(ctk.CTkFrame):
    """Shared base class for all NULLCRYPT 101 tabs."""

    def __init__(self, master, app_controller, **kwargs) -> None:
        pal = get_palette()
        super().__init__(master, fg_color=pal["bg"], **kwargs)
        self.app = app_controller
        self.pal = pal

    def header(self, title: str, subtitle: str) -> ctk.CTkFrame:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=20, pady=(16, 10))
        anchor = "e" if settings_manager.is_rtl else "w"
        ctk.CTkLabel(
            hdr,
            text=title,
            font=make_font("title", bold=True),
            text_color=self.pal["text"],
            anchor=anchor,
        ).pack(fill="x")
        ctk.CTkLabel(
            hdr,
            text=subtitle,
            font=make_font("small"),
            text_color=self.pal["muted"],
            anchor=anchor,
        ).pack(fill="x", pady=(2, 0))
        ctk.CTkFrame(self, height=1, fg_color=self.pal["border"]).pack(fill="x", padx=20, pady=(0, 12))
        return hdr

    def run_async(
        self,
        work_fn: Callable[[], Any],
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
        status_text: str = "Processing...",
    ) -> None:
        t0 = time.perf_counter()
        self.app.set_status(status_text, 0.0)

        def runner() -> None:
            try:
                res = work_fn()
                elapsed = time.perf_counter() - t0
                self.after(0, lambda: self._finish_ok(res, elapsed, on_success))
            except Exception as exc:
                elapsed = time.perf_counter() - t0
                log.error("UI task failed: %s\n%s", exc, traceback.format_exc())
                self.after(0, lambda: self._finish_err(exc, elapsed, on_error))

        threading.Thread(target=runner, daemon=True).start()

    def _finish_ok(self, res: Any, elapsed: float, cb: Callable[[Any], None] | None) -> None:
        self.app.set_status("Completed", elapsed)
        if cb:
            cb(res)

    def _finish_err(self, exc: Exception, elapsed: float, cb: Callable[[Exception], None] | None) -> None:
        self.app.set_status(f"Error: {exc}", elapsed)
        if cb:
            cb(exc)
        else:
            self.show_error("Operation Error", str(exc))

    def copy_to_clipboard(self, text: str, auto_clear: bool = True) -> None:
        self.app.copy_with_autoclear(text, auto_clear=auto_clear)

    def show_info(self, title: str, msg: str) -> None:
        messagebox.showinfo(title, msg, parent=self.winfo_toplevel())

    def show_error(self, title: str, msg: str) -> None:
        log.error("%s: %s", title, msg)
        messagebox.showerror(title, msg, parent=self.winfo_toplevel())

    def on_show(self) -> None:
        """Hook invoked when page becomes visible."""
        pass
