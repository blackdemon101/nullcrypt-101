"""Parallel Multi-Threaded Batch Processing UI Tab (Section 3.12)."""

from __future__ import annotations

import threading
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.batch_engine import collect_files, run_batch
from core.settings_manager import settings_manager
from core.utils import activity_store
from ui.theme import AlgorithmSelector, BasePage, make_font, style_button, style_card, style_combo, style_entry, style_textbox


class BatchPage(BasePage):
    def __init__(self, master, app_controller) -> None:
        super().__init__(master, app_controller)
        self.header(
            "BATCH PROCESSING ENGINE",
            "Multi-Threaded Queue • Encrypt / Decrypt / Hash / Protect .py • Preserve Folder Structure • Custom Naming Pattern • Error Log",
        )
        self.queue_files: list[Path] = []
        self._base_root: Path | None = None
        self._cancel = threading.Event()

        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=(0, 14))

        top = style_card(scroll)
        top.pack(fill="x", pady=(0, 10))
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=14, pady=(12, 6))
        style_button(r1, "+ Add Files", command=self._add_files, primary=False, width=105).pack(side="left", padx=(0, 8))
        style_button(r1, "+ Add Folder", command=self._add_folder, primary=False, width=115).pack(side="left", padx=(0, 8))
        style_button(r1, "Clear Queue", command=self._clear_queue, primary=False, width=105).pack(side="left", padx=(0, 12))
        self.q_lbl = ctk.CTkLabel(r1, text="0 files queued", font=make_font("small", mono=True), text_color=self.pal["muted"])
        self.q_lbl.pack(side="left")

        r2 = ctk.CTkFrame(top, fg_color="transparent")
        r2.pack(fill="x", padx=14, pady=6)
        ctk.CTkLabel(r2, text="Operation:", font=make_font("small")).pack(side="left", padx=(0, 6))
        self.op_combo = style_combo(r2, values=["encrypt", "decrypt", "hash", "protect_py"], width=120)
        self.op_combo.set("encrypt")
        self.op_combo.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r2, text="Threads:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.threads_entry = style_entry(r2, width=55)
        self.threads_entry.insert(0, str(settings_manager.get("batch_threads", 4)))
        self.threads_entry.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(r2, text="Pattern:", font=make_font("small")).pack(side="left", padx=(0, 4))
        self.pat_entry = style_entry(r2, width=165)
        self.pat_entry.insert(0, "{original}.nullcrypt")
        self.pat_entry.pack(side="left", padx=(0, 10))

        self.chk_preserve = ctk.CTkCheckBox(r2, text="Preserve Folders", fg_color="#FFFFFF", checkmark_color="#000000", font=make_font("small"))
        self.chk_preserve.select()
        self.chk_preserve.pack(side="left")

        r3 = ctk.CTkFrame(top, fg_color="transparent")
        r3.pack(fill="x", padx=14, pady=6)
        self.algo_sel = AlgorithmSelector(r3, default_algo=settings_manager.get("default_algorithm", "AES-256-GCM"))
        self.algo_sel.pack(fill="x", expand=True)

        r4 = ctk.CTkFrame(top, fg_color="transparent")
        r4.pack(fill="x", padx=14, pady=(4, 12))
        self.out_dir_entry = style_entry(r4, placeholder="Output folder...", width=230)
        self.out_dir_entry.insert(0, str(settings_manager.get("default_output_dir", "")))
        self.out_dir_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        style_button(r4, "Output Dir", command=self._pick_out, primary=False, width=95).pack(side="left", padx=(0, 8))
        self.secret_entry = style_entry(r4, placeholder="Key / Password...", show="•", width=180)
        self.secret_entry.pack(side="left", padx=(0, 8))
        style_button(r4, "Run Batch", command=self._start, primary=True, width=110).pack(side="left", padx=(0, 6))
        style_button(r4, "Stop", command=lambda: self._cancel.set(), primary=False, width=70).pack(side="left")

        prog = style_card(scroll)
        prog.pack(fill="both", expand=True)
        self.prog_lbl = ctk.CTkLabel(prog, text="Idle", font=make_font("small", mono=True), text_color=self.pal["muted"], anchor="w")
        self.prog_lbl.pack(fill="x", padx=14, pady=(10, 4))
        self.prog_bar = ctk.CTkProgressBar(prog, progress_color="#FFFFFF", fg_color="#2A2A2A", height=10)
        self.prog_bar.set(0)
        self.prog_bar.pack(fill="x", padx=14, pady=(0, 10))
        self.log_box = style_textbox(prog, height=220)
        self.log_box.pack(fill="both", expand=True, padx=14, pady=(0, 12))

    def _add_files(self) -> None:
        fps = filedialog.askopenfilenames(title="Select files for batch queue")
        if fps:
            added = collect_files(list(fps))
            existing = set(self.queue_files)
            for f in added:
                if f not in existing:
                    self.queue_files.append(f)
            self._update_q_label()

    def _add_folder(self) -> None:
        dp = filedialog.askdirectory(title="Select folder")
        if dp:
            self._base_root = Path(dp).resolve()
            added = collect_files([dp], recursive=True)
            existing = set(self.queue_files)
            for f in added:
                if f not in existing:
                    self.queue_files.append(f)
            self._update_q_label()

    def _clear_queue(self) -> None:
        self.queue_files.clear()
        self._base_root = None
        self._update_q_label()

    def _update_q_label(self) -> None:
        self.q_lbl.configure(text=f"{len(self.queue_files)} file(s) queued")

    def _pick_out(self) -> None:
        dp = filedialog.askdirectory()
        if dp:
            self.out_dir_entry.delete(0, "end")
            self.out_dir_entry.insert(0, dp)

    def _start(self) -> None:
        if not self.queue_files:
            self.show_error("Empty Queue", "Add files or folders first.")
            return
        op = self.op_combo.get()
        secret = self.secret_entry.get()
        if op in ("encrypt", "decrypt") and not secret:
            self.show_error("Password Required", "Enter key/password for batch encryption/decryption.")
            return
        out_dir = self.out_dir_entry.get().strip()
        if not out_dir:
            self.show_error("Output Required", "Choose an output folder.")
            return

        self._cancel.clear()
        self.log_box.delete("1.0", "end")
        threads = int(self.threads_entry.get().strip() or "4") if self.threads_entry.get().strip().isdigit() else 4
        alg = "SHA-256" if op == "hash" else self.algo_sel.get()
        pattern = self.pat_entry.get().strip() or "{original}.nullcrypt"
        preserve = bool(self.chk_preserve.get())
        files = list(self.queue_files)
        base = self._base_root

        def prog(done: int, tot: int, fname: str, status: str):
            frac = done / max(1, tot)
            self.after(0, lambda: (
                self.prog_bar.set(frac),
                self.prog_lbl.configure(text=f"{done}/{tot} — {fname} [{status}]"),
                self.log_box.insert("end", f"[{status}] {fname}\n"),
                self.log_box.see("end"),
            ))

        def work():
            return run_batch(
                files,
                op,
                output_dir=out_dir,
                base_root=base,
                preserve_structure=preserve,
                naming_pattern=pattern,
                algorithm=alg,
                kdf=settings_manager.get("default_kdf", "Argon2id"),
                secret=secret,
                threads=threads,
                cancel_event=self._cancel,
                progress_cb=prog,
            )

        def ok(res: dict):
            self.log_box.insert("end", f"\n=== COMPLETE: {len(res['succeeded'])} succeeded, {len(res['failed'])} failed ===\n")
            for fail in res["failed"]:
                self.log_box.insert("end", f"  ERROR {fail['file']}: {fail['reason']}\n")
            if res["hashes"]:
                self.log_box.insert("end", "\n=== HASH RESULTS ===\n")
                for fp_s, dig in res["hashes"]:
                    self.log_box.insert("end", f"  {Path(fp_s).name}: {dig}\n")
            activity_store.record("Batch " + op.title(), f"{len(res['succeeded'])} ok, {len(res['failed'])} err", files_inc=len(res["succeeded"]) if op == "encrypt" else 0)

        self.run_async(work, on_success=ok, status_text=f"Running batch {op}...")
