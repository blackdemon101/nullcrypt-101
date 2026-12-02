"""Parallel Multi-Threaded Batch Processing Engine."""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from core.file_engine import decrypt_file, encrypt_file
from core.hashing import hash_file
from core.obfuscation import ProtectionOptions, protect_python_source


def collect_files(paths: list[str | Path], recursive: bool = True) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for p in paths:
        fp = Path(p)
        if fp.is_file():
            r = fp.resolve()
            if r not in seen:
                seen.add(r)
                out.append(r)
        elif fp.is_dir():
            it = fp.rglob("*") if recursive else fp.glob("*")
            for sub in sorted(it):
                if sub.is_file():
                    r = sub.resolve()
                    if r not in seen:
                        seen.add(r)
                        out.append(r)
    return out


def format_output_path(
    src_file: Path,
    base_root: Path | None,
    output_dir: Path,
    preserve_structure: bool,
    pattern: str,
    operation: str,
) -> Path:
    rel_dir = Path(".")
    if preserve_structure and base_root:
        try:
            rel_dir = src_file.parent.relative_to(base_root)
        except ValueError:
            rel_dir = Path(".")

    stem = src_file.stem
    ext = src_file.suffix
    orig = src_file.name
    if operation == "decrypt" and orig.endswith(".nullcrypt"):
        default_name = orig[: -len(".nullcrypt")]
    elif operation == "protect_py":
        default_name = f"{stem}_protected{ext}"
    else:
        default_name = pattern.replace("{original}", orig).replace("{name}", stem).replace("{ext}", ext)
    return output_dir / rel_dir / default_name


def run_batch(
    files: list[Path],
    operation: str,  # "encrypt" | "decrypt" | "hash" | "protect_py"
    *,
    output_dir: Path | str,
    base_root: Path | None = None,
    preserve_structure: bool = True,
    naming_pattern: str = "{original}.nullcrypt",
    algorithm: str = "AES-256-GCM",
    kdf: str = "Argon2id",
    compression: str = "zlib",
    secret: str = "",
    threads: int = 4,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[int, int, str, str], None] | None = None,
) -> dict[str, Any]:
    """Process a queue of files concurrently using ThreadPoolExecutor."""
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    max_workers = max(1, min(32, int(threads)))
    total = len(files)
    succeeded: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []
    hash_results: list[tuple[str, str]] = []
    lock = threading.Lock()
    completed = 0

    def process_one(fp: Path) -> None:
        nonlocal completed
        if cancel_event and cancel_event.is_set():
            raise InterruptedError("Cancelled")

        if operation == "encrypt":
            dst = format_output_path(fp, base_root, out_root, preserve_structure, naming_pattern, "encrypt")
            encrypt_file(fp, dst, secret, algorithm=algorithm, kdf=kdf, compression=compression)
            res_detail = str(dst)
        elif operation == "decrypt":
            rel_dir = Path(".")
            if preserve_structure and base_root:
                try:
                    rel_dir = fp.parent.relative_to(base_root)
                except ValueError:
                    pass
            res = decrypt_file(fp, out_root / rel_dir, secret, as_dir=True)
            res_detail = str(res["output_file"])
        elif operation == "hash":
            dig = hash_file(fp, algorithm).hex()
            with lock:
                hash_results.append((str(fp), dig))
            res_detail = dig
        elif operation == "protect_py":
            if fp.suffix.lower() != ".py":
                raise ValueError("Not a .py file")
            src_code = fp.read_text(encoding="utf-8")
            res = protect_python_source(src_code, ProtectionOptions(strength=4))
            dst = format_output_path(fp, base_root, out_root, preserve_structure, naming_pattern, "protect_py")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(res["code"], encoding="utf-8")
            res_detail = str(dst)
        else:
            raise ValueError(f"Unknown batch operation: {operation}")

        with lock:
            completed += 1
            succeeded.append({"file": str(fp), "result": res_detail})
            if progress_cb:
                progress_cb(completed, total, fp.name, "OK")

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {pool.submit(process_one, fp): fp for fp in files}
        for fut in as_completed(futs):
            fp = futs[fut]
            try:
                fut.result()
            except Exception as exc:
                with lock:
                    completed += 1
                    failed.append({"file": str(fp), "reason": str(exc)})
                    if progress_cb:
                        progress_cb(completed, total, fp.name, f"ERR: {exc}")

    return {
        "total": total,
        "succeeded": succeeded,
        "failed": failed,
        "hashes": hash_results,
    }
