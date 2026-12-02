"""Secure File, Folder & Free-Space Shredder (DoD 5220.22-M, Gutmann 35-pass, PRNG, Zero)."""

from __future__ import annotations

import os
import secrets
import shutil
import threading
from pathlib import Path
from typing import Callable

CHUNK_SIZE = 8 * 1024 * 1024

# Authentic 27 deterministic Gutmann patterns (+ 4 random before & 4 random after = 35 passes)
_GUTMANN_FIXED_PATTERNS: list[bytes] = [
    b"\x55", b"\xAA", b"\x92\x49\x24", b"\x49\x24\x92", b"\x24\x92\x49",
    b"\x00", b"\x11", b"\x22", b"\x33", b"\x44", b"\x55", b"\x66", b"\x77",
    b"\x88", b"\x99", b"\xAA", b"\xBB", b"\xCC", b"\xDD", b"\xEE", b"\xFF",
    b"\x92\x49\x24", b"\x49\x24\x92", b"\x24\x92\x49",
    b"\x6D\xB6\xDB", b"\xB6\xDB\x6D", b"\xDB\x6D\xB6",
]


def _get_pass_patterns(method: str, custom_passes: int = 3) -> list[bytes | None]:
    """Return list of pass specs; None means cryptographically random bytes."""
    m = method.strip().lower()
    if m in ("zero", "zero-fill", "0"):
        return [b"\x00"]
    if m in ("prng", "random", "1"):
        return [None]
    if m in ("dod", "dod 5220.22-m", "dod5220.22-m", "7"):
        # DoD 5220.22-M ECE 7-pass standard
        return [b"\x00", b"\xFF", None, b"\x96", b"\x00", b"\xFF", None]
    if m in ("gutmann", "35"):
        return [None] * 4 + _GUTMANN_FIXED_PATTERNS + [None] * 4
    n = max(1, min(100, int(custom_passes)))
    return [None if i % 2 == 0 else b"\x00" for i in range(n)]


def shred_file(
    file_path: Path | str,
    method: str = "DoD 5220.22-M",
    custom_passes: int = 3,
    progress_cb: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, object]:
    """Overwrite file in 8MB chunks, rename randomly, unlink, and verify absence."""
    fp = Path(file_path)
    if not fp.is_file():
        raise FileNotFoundError(f"File not found: {fp}")
    size = fp.stat().st_size
    passes = _get_pass_patterns(method, custom_passes)
    total_passes = len(passes)

    if size > 0:
        with fp.open("r+b", buffering=0) as f:
            for idx, pat in enumerate(passes, 1):
                if cancel_event and cancel_event.is_set():
                    raise InterruptedError("Shredding cancelled by user")
                f.seek(0)
                rem = size
                while rem > 0:
                    wlen = min(CHUNK_SIZE, rem)
                    if pat is None:
                        buf = os.urandom(wlen)
                    else:
                        reps = (wlen // len(pat)) + 1
                        buf = (pat * reps)[:wlen]
                    f.write(buf)
                    rem -= wlen
                f.flush()
                os.fsync(f.fileno())
                if progress_cb:
                    progress_cb(idx, total_passes, f"Pass {idx}/{total_passes}: {fp.name}")
    else:
        if progress_cb:
            progress_cb(total_passes, total_passes, f"Zero-byte file: {fp.name}")

    # Truncate to 0, rename to random name to scrub directory entry, then unlink
    with fp.open("r+b", buffering=0) as f:
        f.truncate(0)
        f.flush()
        os.fsync(f.fileno())

    rand_path = fp.with_name(f".shred_{secrets.token_hex(12)}")
    try:
        fp.rename(rand_path)
        rand_path.unlink()
        target_check = rand_path
    except OSError:
        fp.unlink()
        target_check = fp

    verified = (not fp.exists()) and (not target_check.exists())
    return {
        "original_path": str(fp),
        "bytes_wiped": size,
        "passes_completed": total_passes,
        "verified_unlinked": verified,
    }


def shred_folder(
    folder_path: Path | str,
    method: str = "DoD 5220.22-M",
    custom_passes: int = 3,
    progress_cb: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, object]:
    """Recursively shred all files in folder and remove directories."""
    root = Path(folder_path)
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")
    files = sorted((p for p in root.rglob("*") if p.is_file()), key=lambda x: str(x))
    total = max(1, len(files))
    wiped_bytes = 0
    for idx, fp in enumerate(files, 1):
        if cancel_event and cancel_event.is_set():
            raise InterruptedError("Folder shredding cancelled by user")
        res = shred_file(fp, method=method, custom_passes=custom_passes, cancel_event=cancel_event)
        wiped_bytes += int(res["bytes_wiped"])
        if progress_cb:
            progress_cb(idx, total, f"Shredded {fp.name} ({idx}/{len(files)})")
    # Remove empty directory tree bottom-up
    for d in sorted((p for p in root.rglob("*") if p.is_dir()), key=lambda x: len(x.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    try:
        root.rmdir()
    except OSError:
        pass
    return {
        "folder": str(root),
        "files_shredded": len(files),
        "bytes_wiped": wiped_bytes,
        "verified_removed": not root.exists(),
    }


def wipe_free_space(
    target_dir: Path | str,
    max_mb: int = 512,
    method: str = "Zero-fill",
    progress_cb: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, object]:
    """Safely overwrite free space in target_dir up to max_mb (or available free - 64MB)."""
    root = Path(target_dir)
    root.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(root)
    safety_margin = 64 * 1024 * 1024
    max_bytes = min(max_mb * 1024 * 1024, max(0, usage.free - safety_margin))
    if max_bytes <= 0:
        raise RuntimeError("Insufficient free space above 64 MB safety margin")

    wipe_file = root / f".nc_freespace_wipe_{secrets.token_hex(8)}.tmp"
    use_prng = method.strip().lower() in ("prng", "random")
    written = 0
    try:
        with wipe_file.open("wb", buffering=0) as f:
            while written < max_bytes:
                if cancel_event and cancel_event.is_set():
                    break
                blk = min(CHUNK_SIZE, max_bytes - written)
                f.write(os.urandom(blk) if use_prng else (b"\x00" * blk))
                written += blk
                if progress_cb:
                    progress_cb(written, max_bytes, f"Wiping free space: {written // (1024 * 1024)} MB")
            f.flush()
            os.fsync(f.fileno())
    finally:
        if wipe_file.exists():
            try:
                wipe_file.unlink()
            except OSError:
                pass
    return {
        "target_dir": str(root),
        "bytes_wiped": written,
        "verified_cleaned": not wipe_file.exists(),
    }
