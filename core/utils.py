"""Shared utilities, logging, secure memory wiping, QR generation, and formatting."""

from __future__ import annotations

import base64
import ctypes
import json
import logging
import math
import os
import re
import sys
import tempfile
import threading
from collections import Counter
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

if getattr(sys, "frozen", False):
    APP_ROOT = Path(sys.executable).resolve().parent
    BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", APP_ROOT))
else:
    APP_ROOT = Path(__file__).resolve().parent.parent
    BUNDLE_ROOT = APP_ROOT

DATA_DIR = APP_ROOT / "data"
ASSETS_DIR = BUNDLE_ROOT / "assets" if (BUNDLE_ROOT / "assets").exists() else APP_ROOT / "assets"
LOG_PATH = APP_ROOT / "nullcrypt.log"
ACTIVITY_PATH = DATA_DIR / "activity.json"
SETTINGS_PATH = DATA_DIR / "settings.json"
VAULT_PATH = DATA_DIR / "vault.nullcrypt"

DATA_DIR.mkdir(parents=True, exist_ok=True)


def get_logger(name: str = "nullcrypt") -> logging.Logger:
    """Return local-only rotating logger writing to nullcrypt.log (max 5MB)."""
    logger = logging.getLogger(name)
    if not logging.getLogger("nullcrypt").handlers:
        root_log = logging.getLogger("nullcrypt")
        root_log.setLevel(logging.INFO)
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        try:
            fh = RotatingFileHandler(
                LOG_PATH, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
            )
            fh.setFormatter(fmt)
            root_log.addHandler(fh)
        except OSError:
            pass
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        root_log.addHandler(sh)
    return logger


log = get_logger("nullcrypt.core")


def secure_zero(buf: bytearray | memoryview | None) -> None:
    """Overwrite mutable byte buffer in-place using ctypes.memset."""
    if buf is None:
        return
    try:
        if isinstance(buf, bytearray):
            n = len(buf)
            if n > 0:
                arr = (ctypes.c_char * n).from_buffer(buf)
                ctypes.memset(ctypes.addressof(arr), 0, n)
        elif isinstance(buf, memoryview) and not buf.readonly:
            n = len(buf)
            if n > 0:
                arr = (ctypes.c_char * n).from_buffer(buf)
                ctypes.memset(ctypes.addressof(arr), 0, n)
    except Exception:
        if isinstance(buf, bytearray):
            for i in range(len(buf)):
                buf[i] = 0


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def calculate_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def format_bytes(num_bytes: int) -> str:
    """Human-readable byte size formatting without external dependencies."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if val < 1024.0 or unit == "PB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


def format_duration(seconds: float) -> str:
    """Human-readable crack-time / duration formatting."""
    if seconds < 1e-6:
        return "Instant (<1 µs)"
    if seconds < 1:
        return f"{seconds * 1000:.2f} ms"
    if seconds < 60:
        return f"{seconds:.2f} sec"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    days = seconds / 86400
    if days < 365.25:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1e3:
        return f"{years:.1f} years"
    if years < 1e6:
        return f"{years / 1e3:.2f}K years"
    if years < 1e9:
        return f"{years / 1e6:.2f}M years"
    if years < 1e12:
        return f"{years / 1e9:.2f}B years"
    return f"{years:.2e} years"


def bytes_to_format(data: bytes, fmt: str) -> str:
    """Serialize raw bytes into hex, base64, raw (escaped), or binary string."""
    f = fmt.strip().lower()
    if f in ("hex", "base16"):
        return data.hex()
    if f in ("base64", "b64"):
        return base64.b64encode(data).decode("ascii")
    if f in ("raw", "escaped", "raw bytes", "raw bytes (escaped)"):
        out: list[str] = []
        for b in data:
            if b == 0x5C:
                out.append("\\\\")
            elif b == 0x0A:
                out.append("\\n")
            elif b == 0x0D:
                out.append("\\r")
            elif b == 0x09:
                out.append("\\t")
            elif 32 <= b <= 126:
                out.append(chr(b))
            else:
                out.append(f"\\x{b:02x}")
        return "".join(out)
    if f in ("binary", "bin", "binary string"):
        return " ".join(f"{b:08b}" for b in data)
    raise ValueError(f"Unsupported output format: {fmt}")


def format_to_bytes(text: str, fmt: str) -> bytes:
    """Parse hex, base64, raw escaped, or binary string back into raw bytes."""
    f = fmt.strip().lower()
    s = text.strip()
    if f in ("hex", "base16"):
        cleaned = re.sub(r"[\s:,-]+", "", s)
        return bytes.fromhex(cleaned)
    if f in ("base64", "b64"):
        return base64.b64decode(s, validate=False)
    if f in ("raw", "escaped", "raw bytes", "raw bytes (escaped)"):
        out = bytearray()
        i = 0
        raw_s = text
        n = len(raw_s)
        while i < n:
            ch = raw_s[i]
            if ch == "\\" and i + 1 < n:
                nxt = raw_s[i + 1]
                if nxt == "\\":
                    out.append(0x5C)
                    i += 2
                    continue
                if nxt == "n":
                    out.append(0x0A)
                    i += 2
                    continue
                if nxt == "r":
                    out.append(0x0D)
                    i += 2
                    continue
                if nxt == "t":
                    out.append(0x09)
                    i += 2
                    continue
                if nxt == "x" and i + 3 < n:
                    hex_part = raw_s[i + 2 : i + 4]
                    out.append(int(hex_part, 16))
                    i += 4
                    continue
            out.extend(ch.encode("utf-8"))
            i += 1
        return bytes(out)
    if f in ("binary", "bin", "binary string"):
        bits = re.sub(r"\s+", "", s)
        if len(bits) % 8 != 0 or any(c not in "01" for c in bits):
            raise ValueError("Invalid 8-bit binary string.")
        return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
    raise ValueError(f"Unsupported input format: {fmt}")


def atomic_write_bytes(target_path: Path | str, data: bytes) -> None:
    """Atomically write bytes via temp file + fsync + replace."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".nc_tmp_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


class ActivityStore:
    """Thread-safe local operation statistics & recent history store."""

    def __init__(self, path: Path = ACTIVITY_PATH) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {
            "files_encrypted": 0,
            "keys_generated": 0,
            "total_operations": 0,
            "recent": [],
        }
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._data.update(raw)
            except Exception:
                pass

    def _save(self) -> None:
        atomic_write_bytes(
            self.path, json.dumps(self._data, indent=2).encode("utf-8")
        )

    def record(
        self,
        action: str,
        detail: str,
        *,
        files_inc: int = 0,
        keys_inc: int = 0,
        ops_inc: int = 1,
    ) -> None:
        with self._lock:
            self._data["files_encrypted"] = int(self._data.get("files_encrypted", 0)) + files_inc
            self._data["keys_generated"] = int(self._data.get("keys_generated", 0)) + keys_inc
            self._data["total_operations"] = int(self._data.get("total_operations", 0)) + ops_inc
            recent = list(self._data.get("recent", []))
            recent.insert(
                0,
                {
                    "timestamp": utc_now_iso(),
                    "action": action,
                    "detail": detail,
                },
            )
            self._data["recent"] = recent[:50]
            try:
                self._save()
            except Exception as exc:
                log.warning("Failed saving activity store: %s", exc)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "files_encrypted": int(self._data.get("files_encrypted", 0)),
                "keys_generated": int(self._data.get("keys_generated", 0)),
                "total_operations": int(self._data.get("total_operations", 0)),
                "recent": list(self._data.get("recent", []))[:10],
            }


activity_store = ActivityStore()


# ---------------------------------------------------------------------------
# Pure-Python ISO/IEC 18004 QR Code Generator (Byte Mode, Error Correction L)
# ---------------------------------------------------------------------------

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        # Multiply poly by (x - alpha^i) -> (x + alpha^i) in GF(256)
        nxt = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, root)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ecc_len: int) -> list[int]:
    gen = _rs_gen_poly(ecc_len)
    res = data + [0] * ecc_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


# Version table for EC Level L (1-10): (total_codewords, ecc_per_block, num_blocks_g1, data_g1, num_blocks_g2, data_g2, align_coords)
_QR_L_SPEC: dict[int, tuple[int, int, int, int, int, int, list[int]]] = {
    1: (26, 7, 1, 19, 0, 0, []),
    2: (44, 10, 1, 34, 0, 0, [6, 18]),
    3: (70, 15, 1, 55, 0, 0, [6, 22]),
    4: (100, 20, 1, 80, 0, 0, [6, 26]),
    5: (134, 26, 1, 108, 0, 0, [6, 30]),
    6: (172, 18, 2, 68, 0, 0, [6, 34]),
    7: (196, 20, 2, 78, 0, 0, [6, 22, 38]),
    8: (242, 24, 2, 97, 0, 0, [6, 24, 42]),
    9: (292, 30, 2, 116, 0, 0, [6, 26, 46]),
    10: (346, 18, 2, 68, 2, 69, [6, 28, 50]),
}


def _qr_bch_format(fmt_bits: int) -> int:
    # Level L = 01 (bits 4..3), Mask = 0..7 (bits 2..0)
    d = fmt_bits << 10
    g = 0b10100110111
    for i in range(4, -1, -1):
        if d & (1 << (i + 10)):
            d ^= g << i
    return ((fmt_bits << 10) | d) ^ 0b101010000010010


def _qr_bch_version(ver: int) -> int:
    d = ver << 12
    g = 0b1111100100101
    for i in range(5, -1, -1):
        if d & (1 << (i + 12)):
            d ^= g << i
    return (ver << 12) | d


def _encode_qr_matrix(payload: bytes) -> list[list[bool]]:
    # Pick smallest version (1..10) holding byte mode payload + header
    version = None
    for v in range(1, 11):
        _, _, b1, d1, b2, d2, _ = _QR_L_SPEC[v]
        total_data_bytes = b1 * d1 + b2 * d2
        cc_bits = 8 if v <= 9 else 16
        needed_bits = 4 + cc_bits + len(payload) * 8
        if needed_bits <= total_data_bytes * 8:
            version = v
            break
    if version is None:
        # Truncate gracefully if huge (>271 bytes) to fit v10 max
        payload = payload[:268]
        version = 10

    total_cw, ecc_cw, b1, d1, b2, d2, align = _QR_L_SPEC[version]
    total_data_cw = b1 * d1 + b2 * d2
    cc_bits = 8 if version <= 9 else 16

    bits: list[int] = [0, 1, 0, 0]  # Byte mode indicator 0100
    for i in range(cc_bits - 1, -1, -1):
        bits.append((len(payload) >> i) & 1)
    for byte in payload:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)

    max_bits = total_data_cw * 8
    term = min(4, max_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)
    pad_bytes = [0xEC, 0x11]
    idx = 0
    while len(bits) < max_bits:
        pb = pad_bytes[idx % 2]
        for i in range(7, -1, -1):
            bits.append((pb >> i) & 1)
        idx += 1

    data_cw = [
        sum(bits[i + j] << (7 - j) for j in range(8))
        for i in range(0, len(bits), 8)
    ]

    blocks_data: list[list[int]] = []
    blocks_ecc: list[list[int]] = []
    pos = 0
    for _ in range(b1):
        blk = data_cw[pos : pos + d1]
        pos += d1
        blocks_data.append(blk)
        blocks_ecc.append(_rs_encode(blk, ecc_cw))
    for _ in range(b2):
        blk = data_cw[pos : pos + d2]
        pos += d2
        blocks_data.append(blk)
        blocks_ecc.append(_rs_encode(blk, ecc_cw))

    final_cw: list[int] = []
    max_d = max(d1, d2)
    for i in range(max_d):
        for blk in blocks_data:
            if i < len(blk):
                final_cw.append(blk[i])
    for i in range(ecc_cw):
        for ecc in blocks_ecc:
            final_cw.append(ecc[i])

    stream_bits: list[int] = []
    for cw in final_cw:
        for i in range(7, -1, -1):
            stream_bits.append((cw >> i) & 1)

    dim = 17 + 4 * version
    modules = [[False] * dim for _ in range(dim)]
    is_func = [[False] * dim for _ in range(dim)]

    def set_fn(r: int, c: int, val: bool) -> None:
        modules[r][c] = val
        is_func[r][c] = True

    def place_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < dim and 0 <= c < dim:
                    val = (
                        0 <= dr <= 6
                        and 0 <= dc <= 6
                        and (
                            dr in (0, 6)
                            or dc in (0, 6)
                            or (2 <= dr <= 4 and 2 <= dc <= 4)
                        )
                    )
                    set_fn(r, c, val)

    place_finder(0, 0)
    place_finder(0, dim - 7)
    place_finder(dim - 7, 0)

    # Alignment patterns
    for ar in align:
        for ac in align:
            if (ar < 9 and ac < 9) or (ar < 9 and ac > dim - 10) or (ar > dim - 10 and ac < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = max(abs(dr), abs(dc)) != 1
                    set_fn(ar + dr, ac + dc, val)

    # Timing patterns
    for i in range(8, dim - 8):
        val = (i % 2) == 0
        if not is_func[6][i]:
            set_fn(6, i, val)
        if not is_func[i][6]:
            set_fn(i, 6, val)

    # Dark module & format placeholders
    set_fn(dim - 8, 8, True)
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][dim - 1 - i] = True
        is_func[dim - 1 - i][8] = True

    if version >= 7:
        v_bits = _qr_bch_version(version)
        for i in range(18):
            bit = bool((v_bits >> i) & 1)
            r = i // 3
            c = dim - 11 + (i % 3)
            set_fn(r, c, bit)
            set_fn(c, r, bit)

    # Place data bits zig-zag
    bit_idx = 0
    up = True
    col = dim - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(dim - 1, -1, -1) if up else range(dim)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    val = bool(stream_bits[bit_idx]) if bit_idx < len(stream_bits) else False
                    modules[row][c] = val
                    bit_idx += 1
        up = not up
        col -= 2

    def mask_cond(m: int, r: int, c: int) -> bool:
        if m == 0:
            return (r + c) % 2 == 0
        if m == 1:
            return r % 2 == 0
        if m == 2:
            return c % 3 == 0
        if m == 3:
            return (r + c) % 3 == 0
        if m == 4:
            return (r // 2 + c // 3) % 2 == 0
        if m == 5:
            return (r * c) % 2 + (r * c) % 3 == 0
        if m == 6:
            return ((r * c) % 2 + (r * c) % 3) % 2 == 0
        return ((r + c) % 2 + (r * c) % 3) % 2 == 0

    def apply_format(grid: list[list[bool]], mask_id: int) -> None:
        # Level L = 01 -> fmt_bits = (0b01 << 3) | mask_id
        fmt = _qr_bch_format((0b01 << 3) | mask_id)
        for i in range(6):
            grid[8][i] = bool((fmt >> (14 - i)) & 1)
        grid[8][7] = bool((fmt >> 8) & 1)
        grid[8][8] = bool((fmt >> 7) & 1)
        grid[7][8] = bool((fmt >> 6) & 1)
        for i in range(9, 15):
            grid[14 - i][8] = bool((fmt >> (14 - i)) & 1)
        for i in range(8):
            grid[dim - 1 - i][8] = bool((fmt >> (14 - i)) & 1)
        for i in range(8, 15):
            grid[8][dim - 15 + i] = bool((fmt >> (14 - i)) & 1)

    def penalty(grid: list[list[bool]]) -> int:
        score = 0
        for r in range(dim):
            run = 1
            for c in range(1, dim):
                if grid[r][c] == grid[r][c - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        for c in range(dim):
            run = 1
            for r in range(1, dim):
                if grid[r][c] == grid[r - 1][c]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        for r in range(dim - 1):
            for c in range(dim - 1):
                v = grid[r][c]
                if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                    score += 3
        return score

    best_grid = None
    best_pen = 10**9
    for m in range(8):
        cand = [
            [
                (not modules[r][c] if (not is_func[r][c] and mask_cond(m, r, c)) else modules[r][c])
                for c in range(dim)
            ]
            for r in range(dim)
        ]
        apply_format(cand, m)
        p = penalty(cand)
        if p < best_pen:
            best_pen = p
            best_grid = cand

    return best_grid if best_grid is not None else modules


def generate_qr_image(text: str, box_size: int = 8, border: int = 3) -> Image.Image:
    """Generate a scannable pure-B&W QR code PIL Image offline."""
    try:
        import qrcode  # type: ignore

        qr = qrcode.QRCode(border=border, box_size=box_size)
        qr.add_data(text)
        qr.make(fit=True)
        return qr.make_image(fill_color="black", back_color="white").convert("RGB")
    except ImportError:
        matrix = _encode_qr_matrix(text.encode("utf-8"))
        dim = len(matrix)
        img_dim = (dim + 2 * border) * box_size
        img = Image.new("RGB", (img_dim, img_dim), (255, 255, 255))
        draw = ImageDraw.Draw(img)
        for r in range(dim):
            for c in range(dim):
                if matrix[r][c]:
                    x0 = (c + border) * box_size
                    y0 = (r + border) * box_size
                    draw.rectangle((x0, y0, x0 + box_size - 1, y0 + box_size - 1), fill=(0, 0, 0))
        return img
