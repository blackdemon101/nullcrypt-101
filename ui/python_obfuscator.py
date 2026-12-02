"""Safe AST-Based Python Source Protector & Minifier UI Tab."""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.obfuscation import ProtectionOptions, protect_python_source, verify_runtime_equivalence
from core.utils import activity_store
from ui.theme import BasePage, make_font, style_button, style_card, style_textbox


SAMPLE_CODE = '''def fibonacci(n):
    """Compute nth Fibonacci number."""
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a

label = "Fib(10) ="
result = fibonacci(10)
print(label, result)
'''


class PythonObfuscatorPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "PYTHON SOURCE PROTECTOR (SAFE AST)",
            "AST Symbol Renaming • String XOR Encoding • Arithmetic Literal Expansion • Docstring Removal • Side-by-Side Preview & Functional Test",
        )

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        ctrl = style_card(scroll)
        ctrl.pack(fill="x", pady=(0, 10))

        r1 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        ctk.CTkLabel(r1, text="Protection Strength (1–6):", font=make_font("body", bold=True)).pack(side="left", padx=(0, 8))
        self.strength_slider = ctk.CTkSlider(
            r1, from_=1, to=6, number_of_steps=5, width=180,
            progress_color="#FFFFFF", button_color="#FFFFFF", button_hover_color="#CCCCCC",
            command=self._on_slider,
        )
        self.strength_slider.set(4)
        self.strength_slider.pack(side="left", padx=(0, 8))
        self.strength_lbl = ctk.CTkLabel(r1, text="4", font=make_font("body", bold=True, mono=True), width=24)
        self.strength_lbl.pack(side="left", padx=(0, 16))

        self.chk_rename = ctk.CTkCheckBox(r1, text="Rename Symbols", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_rename.select()
        self.chk_rename.pack(side="left", padx=(0, 12))
        self.chk_strings = ctk.CTkCheckBox(r1, text="Encode Strings", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_strings.select()
        self.chk_strings.pack(side="left", padx=(0, 12))
        self.chk_nums = ctk.CTkCheckBox(r1, text="Encode Numbers/Bools", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_nums.select()
        self.chk_nums.pack(side="left", padx=(0, 12))
        self.chk_docs = ctk.CTkCheckBox(r1, text="Strip Docstrings", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_docs.select()
        self.chk_docs.pack(side="left")

        r2 = ctk.CTkFrame(ctrl, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=(4, 12))
        style_button(r2, "Transform Code", command=self._transform, primary=True, width=140).pack(side="left", padx=(0, 8))
        style_button(r2, "Verify Runtime Equivalence", command=self._verify, primary=True, width=200).pack(side="left", padx=(0, 8))
        style_button(r2, "Load .py", command=self._load_py, primary=False, width=90).pack(side="left", padx=(0, 8))
        style_button(r2, "Save .py", command=self._save_py, primary=False, width=90).pack(side="left", padx=(0, 8))
        style_button(r2, "Copy Protected", command=self._copy_out, primary=False, width=120).pack(side="left")
        self.info_lbl = ctk.CTkLabel(r2, text="", font=make_font("small", mono=True), text_color=self.pal["muted"])
        self.info_lbl.pack(side="right")

        # Side-by-side preview
        grid = ctk.CTkFrame(scroll, fg_color="transparent")
        grid.pack(fill="both", expand=True)
        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)

        c_left = style_card(grid)
        c_left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(c_left, text="BEFORE (ORIGINAL PYTHON)", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(10, 4))
        self.src_box = style_textbox(c_left, height=300)
        self.src_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.src_box.insert("1.0", SAMPLE_CODE)

        c_right = style_card(grid)
        c_right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(c_right, text="AFTER (AST PROTECTED PYTHON)", font=make_font("small", bold=True), text_color=self.pal["muted"], anchor="w").pack(fill="x", padx=12, pady=(10, 4))
        self.out_box = style_textbox(c_right, height=300)
        self.out_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.verify_lbl = ctk.CTkLabel(
            scroll,
            text="Notice: Standard AST protection only — excludes anti-debug/anti-decompile evasion.",
            font=make_font("small", mono=True),
            text_color=self.pal["muted"],
            anchor="w",
        )
        self.verify_lbl.pack(fill="x", pady=(8, 0))

    def _on_slider(self, val: float) -> None:
        self.strength_lbl.configure(text=str(int(round(val))))

    def _transform(self) -> None:
        src = self.src_box.get("1.0", "end-1c")
        if not src.strip():
            self.show_error("Empty Source", "Paste or load Python source code first.")
            return
        opts = ProtectionOptions(
            strength=int(round(self.strength_slider.get())),
            rename_symbols=bool(self.chk_rename.get()),
            encode_strings=bool(self.chk_strings.get()),
            encode_numbers=bool(self.chk_nums.get()),
            strip_docstrings=bool(self.chk_docs.get()),
        )

        def work():
            return protect_python_source(src, opts)

        def ok(res):
            self.out_box.delete("1.0", "end")
            self.out_box.insert("1.0", res["code"])
            self.info_lbl.configure(
                text=f"{res['original_len']} chars -> {res['protected_len']} chars | {len(res['passes'])} passes"
            )
            activity_store.record("Python AST Protect", f"Strength {opts.strength}, {len(res['passes'])} passes")

        self.run_async(work, on_success=ok, status_text="Transforming Python AST...")

    def _verify(self) -> None:
        orig = self.src_box.get("1.0", "end-1c")
        prot = self.out_box.get("1.0", "end-1c")
        if not orig.strip() or not prot.strip():
            self.show_error("Missing Code", "Transform code before verifying equivalence.")
            return

        def work():
            return verify_runtime_equivalence(orig, prot)

        def ok(res):
            if res["stdout_match"]:
                self.verify_lbl.configure(
                    text=f"PASS — Original & Protected stdout matched cleanly: {res['protected_stdout'].strip()!r}",
                    text_color="#FFFFFF",
                )
            else:
                self.verify_lbl.configure(
                    text=f"MISMATCH / ERROR — {res.get('error') or (res['original_stdout'] + ' != ' + res['protected_stdout'])}",
                    text_color="#BBBBBB",
                )

        self.run_async(work, on_success=ok, status_text="Running equivalence check...")

    def _load_py(self) -> None:
        fp = filedialog.askopenfilename(filetypes=[("Python", "*.py"), ("All", "*.*")])
        if fp:
            self.src_box.delete("1.0", "end")
            self.src_box.insert("1.0", Path(fp).read_text(encoding="utf-8"))

    def _save_py(self) -> None:
        fp = filedialog.asksaveasfilename(defaultextension=".py", filetypes=[("Python", "*.py")])
        if fp:
            Path(fp).write_text(self.out_box.get("1.0", "end-1c"), encoding="utf-8")

    def _copy_out(self) -> None:
        txt = self.out_box.get("1.0", "end-1c")
        if txt:
            self.copy_to_clipboard(txt, auto_clear=False)
