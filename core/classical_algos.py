"""Full Classical Cipher Suite (35+ Ciphers) & Cryptanalysis Workbench."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from core.encoding import morse_decode, morse_encode

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHA_25 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I/J merged for Playfair / 5x5 squares
ALPHA_36 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

ENGLISH_FREQ = {
    "E": 12.70, "T": 9.06, "A": 8.17, "O": 7.51, "I": 6.97, "N": 6.75, "S": 6.33,
    "H": 6.09, "R": 5.99, "D": 4.25, "L": 4.03, "C": 2.78, "U": 2.76, "M": 2.41,
    "W": 2.36, "F": 2.23, "G": 2.02, "Y": 1.97, "P": 1.93, "B": 1.29, "V": 0.98,
    "K": 0.77, "J": 0.15, "X": 0.15, "Q": 0.10, "Z": 0.07,
}


def _clean_az(text: str) -> str:
    return "".join(c for c in text.upper() if c in ALPHA)


def _mod_inv(a: int, m: int) -> int:
    a %= m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"{a} has no modular inverse mod {m}")


# ---------------------------------------------------------------------------
# 1. Monoalphabetic & Polyalphabetic Substitution
# ---------------------------------------------------------------------------
def caesar_encrypt(text: str, shift: int = 3) -> str:
    s = int(shift) % 26
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + s) % 26 + 65))
        elif "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + s) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def caesar_decrypt(text: str, shift: int = 3) -> str:
    return caesar_encrypt(text, -int(shift))


def rot13(text: str) -> str:
    return caesar_encrypt(text, 13)


def atbash(text: str) -> str:
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr(90 - (ord(ch) - 65)))
        elif "a" <= ch <= "z":
            out.append(chr(122 - (ord(ch) - 97)))
        else:
            out.append(ch)
    return "".join(out)


def affine_encrypt(text: str, a: int = 5, b: int = 8) -> str:
    if math.gcd(a, 26) != 1:
        raise ValueError("Affine multiplier 'a' must be coprime to 26")
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr(((a * (ord(ch) - 65) + b) % 26) + 65))
        elif "a" <= ch <= "z":
            out.append(chr(((a * (ord(ch) - 97) + b) % 26) + 97))
        else:
            out.append(ch)
    return "".join(out)


def affine_decrypt(text: str, a: int = 5, b: int = 8) -> str:
    a_inv = _mod_inv(a, 26)
    out = []
    for ch in text:
        if "A" <= ch <= "Z":
            out.append(chr(((a_inv * ((ord(ch) - 65) - b)) % 26) + 65))
        elif "a" <= ch <= "z":
            out.append(chr(((a_inv * ((ord(ch) - 97) - b)) % 26) + 97))
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    k = _clean_az(key) or "A"
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            shift = ord(k[ki % len(k)]) - 65
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_decrypt(text: str, key: str) -> str:
    k = _clean_az(key) or "A"
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            shift = ord(k[ki % len(k)]) - 65
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def beaufort_crypt(text: str, key: str) -> str:
    k = _clean_az(key) or "A"
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            k_val = ord(k[ki % len(k)]) - 65
            base = 65 if ch.isupper() else 97
            p_val = ord(ch) - base
            out.append(chr((k_val - p_val) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def autokey_encrypt(text: str, key: str) -> str:
    k = list(_clean_az(key) or "A")
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            shift = ord(k[ki]) - 65
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            k.append(ch.upper())
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def autokey_decrypt(text: str, key: str) -> str:
    k = list(_clean_az(key) or "A")
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            shift = ord(k[ki]) - 65
            base = 65 if ch.isupper() else 97
            p = chr((ord(ch) - base - shift) % 26 + base)
            out.append(p)
            k.append(p.upper())
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def running_key_encrypt(text: str, running_text: str) -> str:
    k = _clean_az(running_text) or "A"
    return vigenere_encrypt(text, k)


def running_key_decrypt(text: str, running_text: str) -> str:
    k = _clean_az(running_text) or "A"
    return vigenere_decrypt(text, k)


def trithemius_encrypt(text: str) -> str:
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + ki) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def trithemius_decrypt(text: str) -> str:
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base - ki) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def porta_crypt(text: str, key: str) -> str:
    k = _clean_az(key) or "A"
    out = []
    ki = 0
    for ch in text:
        if ch.upper() in ALPHA:
            shift = (ord(k[ki % len(k)]) - 65) // 2
            p = ord(ch.upper()) - 65
            if p < 13:
                c = 13 + ((p + shift) % 13)
            else:
                c = ((p - 13) - shift) % 13
            out.append(chr(c + (65 if ch.isupper() else 97)))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# 2. Grid / Square Ciphers: Playfair, Four-Square, Two-Square, Polybius, Bifid, Trifid, Slidefair
# ---------------------------------------------------------------------------
def _make_5x5_square(key: str) -> tuple[list[str], dict[str, tuple[int, int]]]:
    seen = set()
    seq = []
    for ch in (_clean_az(key).replace("J", "I") + ALPHA_25):
        if ch in ALPHA_25 and ch not in seen:
            seen.add(ch)
            seq.append(ch)
    pos = {seq[r * 5 + c]: (r, c) for r in range(5) for c in range(5)}
    return seq, pos


def playfair_encrypt(text: str, key: str) -> str:
    grid, pos = _make_5x5_square(key)
    clean = _clean_az(text).replace("J", "I")
    pairs = []
    i = 0
    while i < len(clean):
        a = clean[i]
        if i + 1 >= len(clean):
            pairs.append((a, "X" if a != "X" else "Q"))
            i += 1
        elif clean[i + 1] == a:
            pairs.append((a, "X" if a != "X" else "Q"))
            i += 1
        else:
            pairs.append((a, clean[i + 1]))
            i += 2
    out = []
    for a, b in pairs:
        ra, ca = pos[a]
        rb, cb = pos[b]
        if ra == rb:
            out.append(grid[ra * 5 + (ca + 1) % 5] + grid[rb * 5 + (cb + 1) % 5])
        elif ca == cb:
            out.append(grid[((ra + 1) % 5) * 5 + ca] + grid[((rb + 1) % 5) * 5 + cb])
        else:
            out.append(grid[ra * 5 + cb] + grid[rb * 5 + ca])
    return "".join(out)


def playfair_decrypt(text: str, key: str) -> str:
    grid, pos = _make_5x5_square(key)
    clean = _clean_az(text).replace("J", "I")
    if len(clean) % 2 != 0:
        clean += "X"
    out = []
    for i in range(0, len(clean), 2):
        a, b = clean[i], clean[i + 1]
        ra, ca = pos[a]
        rb, cb = pos[b]
        if ra == rb:
            out.append(grid[ra * 5 + (ca - 1) % 5] + grid[rb * 5 + (cb - 1) % 5])
        elif ca == cb:
            out.append(grid[((ra - 1) % 5) * 5 + ca] + grid[((rb - 1) % 5) * 5 + cb])
        else:
            out.append(grid[ra * 5 + cb] + grid[rb * 5 + ca])
    return "".join(out)


def four_square_encrypt(text: str, key1: str, key2: str) -> str:
    g_tl, p_tl = _make_5x5_square("")
    g_tr, _ = _make_5x5_square(key1)
    g_bl, _ = _make_5x5_square(key2)
    g_br, p_br = g_tl, p_tl
    clean = _clean_az(text).replace("J", "I")
    if len(clean) % 2 != 0:
        clean += "X"
    out = []
    for i in range(0, len(clean), 2):
        ra, ca = p_tl[clean[i]]
        rb, cb = p_br[clean[i + 1]]
        out.append(g_tr[ra * 5 + cb] + g_bl[rb * 5 + ca])
    return "".join(out)


def four_square_decrypt(text: str, key1: str, key2: str) -> str:
    g_tl, _ = _make_5x5_square("")
    _, p_tr = _make_5x5_square(key1)
    _, p_bl = _make_5x5_square(key2)
    g_br = g_tl
    clean = _clean_az(text).replace("J", "I")
    out = []
    for i in range(0, len(clean) - 1, 2):
        ra, cb = p_tr[clean[i]]
        rb, ca = p_bl[clean[i + 1]]
        out.append(g_tl[ra * 5 + ca] + g_br[rb * 5 + cb])
    return "".join(out)


def two_square_encrypt(text: str, key1: str, key2: str) -> str:
    g1, p1 = _make_5x5_square(key1)
    g2, p2 = _make_5x5_square(key2)
    clean = _clean_az(text).replace("J", "I")
    if len(clean) % 2 != 0:
        clean += "X"
    out = []
    for i in range(0, len(clean), 2):
        r1, c1 = p1[clean[i]]
        r2, c2 = p2[clean[i + 1]]
        if r1 == r2:
            out.append(g1[r1 * 5 + c2] + g2[r2 * 5 + c1])
        else:
            out.append(g1[r1 * 5 + c2] + g2[r2 * 5 + c1])
    return "".join(out)


def two_square_decrypt(text: str, key1: str, key2: str) -> str:
    # Horizontal Two-Square is an involution!
    return two_square_encrypt(text, key1, key2)


def polybius_encrypt(text: str, key: str = "") -> str:
    _, pos = _make_5x5_square(key)
    out = []
    for ch in _clean_az(text).replace("J", "I"):
        r, c = pos[ch]
        out.append(f"{r + 1}{c + 1}")
    return " ".join(out)


def polybius_decrypt(text: str, key: str = "") -> str:
    grid, _ = _make_5x5_square(key)
    digits = re.sub(r"\D", "", text)
    out = []
    for i in range(0, len(digits) - 1, 2):
        r, c = int(digits[i]) - 1, int(digits[i + 1]) - 1
        if 0 <= r < 5 and 0 <= c < 5:
            out.append(grid[r * 5 + c])
    return "".join(out)


def bifid_encrypt(text: str, key: str = "", period: int = 5) -> str:
    grid, pos = _make_5x5_square(key)
    clean = _clean_az(text).replace("J", "I")
    out = []
    p = max(1, int(period))
    for off in range(0, len(clean), p):
        blk = clean[off : off + p]
        rows = [pos[ch][0] for ch in blk]
        cols = [pos[ch][1] for ch in blk]
        comb = rows + cols
        for i in range(0, len(comb), 2):
            out.append(grid[comb[i] * 5 + comb[i + 1]])
    return "".join(out)


def bifid_decrypt(text: str, key: str = "", period: int = 5) -> str:
    grid, pos = _make_5x5_square(key)
    clean = _clean_az(text).replace("J", "I")
    out = []
    p = max(1, int(period))
    for off in range(0, len(clean), p):
        blk = clean[off : off + p]
        coords = []
        for ch in blk:
            r, c = pos[ch]
            coords.extend([r, c])
        half = len(coords) // 2
        for i in range(half):
            out.append(grid[coords[i] * 5 + coords[half + i]])
    return "".join(out)


def trifid_encrypt(text: str, key: str = "", period: int = 5) -> str:
    alpha27 = ALPHA + "+"
    seen = set()
    seq = []
    for ch in (_clean_az(key) + alpha27):
        if ch in alpha27 and ch not in seen:
            seen.add(ch)
            seq.append(ch)
    pos = {seq[i]: (i // 9, (i % 9) // 3, i % 3) for i in range(27)}
    clean = "".join(c if c in alpha27 else "+" for c in text.upper() if c in ALPHA or c == "+")
    p = max(1, int(period))
    out = []
    for off in range(0, len(clean), p):
        blk = clean[off : off + p]
        l1 = [pos[c][0] for c in blk]
        l2 = [pos[c][1] for c in blk]
        l3 = [pos[c][2] for c in blk]
        comb = l1 + l2 + l3
        for i in range(0, len(comb), 3):
            out.append(seq[comb[i] * 9 + comb[i + 1] * 3 + comb[i + 2]])
    return "".join(out)


def trifid_decrypt(text: str, key: str = "", period: int = 5) -> str:
    alpha27 = ALPHA + "+"
    seen = set()
    seq = []
    for ch in (_clean_az(key) + alpha27):
        if ch in alpha27 and ch not in seen:
            seen.add(ch)
            seq.append(ch)
    pos = {seq[i]: (i // 9, (i % 9) // 3, i % 3) for i in range(27)}
    clean = "".join(c for c in text.upper() if c in alpha27)
    p = max(1, int(period))
    out = []
    for off in range(0, len(clean), p):
        blk = clean[off : off + p]
        coords = []
        for c in blk:
            coords.extend(pos[c])
        n = len(blk)
        for i in range(n):
            out.append(seq[coords[i] * 9 + coords[n + i] * 3 + coords[2 * n + i]])
    return "".join(out)


def slidefair_encrypt(text: str, key: str) -> str:
    k = _clean_az(key) or "A"
    clean = _clean_az(text)
    if len(clean) % 2 != 0:
        clean += "X"
    out = []
    for idx, i in enumerate(range(0, len(clean), 2)):
        shift = ord(k[idx % len(k)]) - 65
        a = ord(clean[i]) - 65
        b = ord(clean[i + 1]) - 65
        # Digraphic shift interaction over 2x26 shifted slide
        if (a + shift) % 26 == b:
            c1 = (a + 1) % 26
            c2 = (b + 1) % 26
        else:
            c1 = (b - shift) % 26
            c2 = (a + shift) % 26
        out.append(chr(c1 + 65) + chr(c2 + 65))
    return "".join(out)


def slidefair_decrypt(text: str, key: str) -> str:
    k = _clean_az(key) or "A"
    clean = _clean_az(text)
    out = []
    for idx, i in enumerate(range(0, len(clean) - 1, 2)):
        shift = ord(k[idx % len(k)]) - 65
        c1 = ord(clean[i]) - 65
        c2 = ord(clean[i + 1]) - 65
        if (c1 + shift) % 26 == c2:
            a = (c1 - 1) % 26
            b = (c2 - 1) % 26
        else:
            a = (c2 - shift) % 26
            b = (c1 + shift) % 26
        out.append(chr(a + 65) + chr(b + 65))
    return "".join(out)


# ---------------------------------------------------------------------------
# 3. Hill Cipher (2x2, 3x3, 4x4 mod 26)
# ---------------------------------------------------------------------------
def _parse_hill_matrix(key_str: str) -> list[list[int]]:
    nums = [int(x) % 26 for x in re.findall(r"-?\d+", key_str)]
    if len(nums) in (4, 9, 16):
        n = int(len(nums) ** 0.5)
        return [nums[i * n : (i + 1) * n] for i in range(n)]
    clean = _clean_az(key_str)
    for n in (2, 3, 4):
        if len(clean) == n * n:
            vals = [ord(c) - 65 for c in clean]
            return [vals[i * n : (i + 1) * n] for i in range(n)]
    raise ValueError("Hill key must be 4, 9, or 16 integers (or 4/9/16 letters) for 2x2/3x3/4x4 matrix")


def _mat_det_mod(m: list[list[int]], mod: int = 26) -> int:
    n = len(m)
    if n == 1:
        return m[0][0] % mod
    if n == 2:
        return (m[0][0] * m[1][1] - m[0][1] * m[1][0]) % mod
    det = 0
    for c in range(n):
        minor = [row[:c] + row[c + 1 :] for row in m[1:]]
        det = (det + ((-1) ** c) * m[0][c] * _mat_det_mod(minor, mod)) % mod
    return det


def _mat_inv_mod(m: list[list[int]], mod: int = 26) -> list[list[int]]:
    n = len(m)
    det = _mat_det_mod(m, mod)
    det_inv = _mod_inv(det, mod)
    adj = [[0] * n for _ in range(n)]
    for r in range(n):
        for c in range(n):
            minor = [row[:c] + row[c + 1 :] for idx, row in enumerate(m) if idx != r]
            cof = (((-1) ** (r + c)) * _mat_det_mod(minor, mod)) % mod
            adj[c][r] = (cof * det_inv) % mod
    return adj


def hill_encrypt(text: str, matrix_key: str = "3 3 2 5") -> str:
    mat = _parse_hill_matrix(matrix_key)
    _mat_inv_mod(mat, 26)  # verify invertible mod 26
    n = len(mat)
    clean = _clean_az(text)
    while len(clean) % n != 0:
        clean += "X"
    out = []
    for off in range(0, len(clean), n):
        vec = [ord(clean[off + i]) - 65 for i in range(n)]
        for r in range(n):
            val = sum(mat[r][c] * vec[c] for c in range(n)) % 26
            out.append(chr(val + 65))
    return "".join(out)


def hill_decrypt(text: str, matrix_key: str = "3 3 2 5") -> str:
    inv = _mat_inv_mod(_parse_hill_matrix(matrix_key), 26)
    n = len(inv)
    clean = _clean_az(text)
    out = []
    for off in range(0, len(clean), n):
        vec = [ord(clean[off + i]) - 65 for i in range(n)]
        for r in range(n):
            val = sum(inv[r][c] * vec[c] for c in range(n)) % 26
            out.append(chr(val + 65))
    return "".join(out)


# ---------------------------------------------------------------------------
# 4. Transposition Ciphers: Rail Fence, Route, Columnar, Double, Myszkowski
# ---------------------------------------------------------------------------
def rail_fence_encrypt(text: str, rails: int = 3) -> str:
    r = max(2, int(rails))
    fence = [[] for _ in range(r)]
    rail = 0
    step = 1
    for ch in text:
        fence[rail].append(ch)
        if rail == 0:
            step = 1
        elif rail == r - 1:
            step = -1
        rail += step
    return "".join("".join(row) for row in fence)


def rail_fence_decrypt(text: str, rails: int = 3) -> str:
    r = max(2, int(rails))
    n = len(text)
    if n == 0:
        return ""
    pattern = []
    rail = 0
    step = 1
    for _ in range(n):
        pattern.append(rail)
        if rail == 0:
            step = 1
        elif rail == r - 1:
            step = -1
        rail += step
    counts = [pattern.count(i) for i in range(r)]
    slices = []
    idx = 0
    for c in counts:
        slices.append(list(text[idx : idx + c]))
        idx += c
    pos = [0] * r
    out = []
    for p in pattern:
        out.append(slices[p][pos[p]])
        pos[p] += 1
    return "".join(out)


def route_encrypt(text: str, cols: int = 5) -> str:
    cols = max(2, int(cols))
    rows = math.ceil(len(text) / cols)
    padded = text.ljust(rows * cols, "X")
    grid = [list(padded[r * cols : (r + 1) * cols]) for r in range(rows)]
    # Clockwise spiral route read-out
    out = []
    top, bottom, left, right = 0, rows - 1, 0, cols - 1
    while top <= bottom and left <= right:
        for c in range(left, right + 1):
            out.append(grid[top][c])
        top += 1
        for r in range(top, bottom + 1):
            out.append(grid[r][right])
        right -= 1
        if top <= bottom:
            for c in range(right, left - 1, -1):
                out.append(grid[bottom][c])
            bottom -= 1
        if left <= right:
            for r in range(bottom, top - 1, -1):
                out.append(grid[r][left])
            left += 1
    return "".join(out)


def route_decrypt(text: str, cols: int = 5) -> str:
    cols = max(2, int(cols))
    rows = max(1, math.ceil(len(text) / cols))
    grid = [[""] * cols for _ in range(rows)]
    top, bottom, left, right = 0, rows - 1, 0, cols - 1
    idx = 0
    while top <= bottom and left <= right and idx < len(text):
        for c in range(left, right + 1):
            if idx < len(text):
                grid[top][c] = text[idx]; idx += 1
        top += 1
        for r in range(top, bottom + 1):
            if idx < len(text):
                grid[r][right] = text[idx]; idx += 1
        right -= 1
        if top <= bottom:
            for c in range(right, left - 1, -1):
                if idx < len(text):
                    grid[bottom][c] = text[idx]; idx += 1
            bottom -= 1
        if left <= right:
            for r in range(bottom, top - 1, -1):
                if idx < len(text):
                    grid[r][left] = text[idx]; idx += 1
            left += 1
    return "".join("".join(row) for row in grid)


def _col_order(key: str) -> list[int]:
    k = key or "KEY"
    return [i for i, _ in sorted(enumerate(k), key=lambda x: (x[1], x[0]))]


def columnar_encrypt(text: str, key: str) -> str:
    order = _col_order(key)
    ncols = len(order)
    rows = math.ceil(len(text) / ncols)
    out = []
    for c in order:
        for r in range(rows):
            idx = r * ncols + c
            if idx < len(text):
                out.append(text[idx])
    return "".join(out)


def columnar_decrypt(text: str, key: str) -> str:
    order = _col_order(key)
    ncols = len(order)
    n = len(text)
    rows = math.ceil(n / ncols)
    full_cols = n % ncols or ncols
    grid = [[""] * ncols for _ in range(rows)]
    idx = 0
    for c in order:
        col_len = rows if c < full_cols or n % ncols == 0 else rows - 1
        for r in range(col_len):
            grid[r][c] = text[idx]
            idx += 1
    return "".join(grid[r][c] for r in range(rows) for c in range(ncols) if grid[r][c] != "")


def double_transposition_encrypt(text: str, key1: str, key2: str) -> str:
    return columnar_encrypt(columnar_encrypt(text, key1), key2)


def double_transposition_decrypt(text: str, key1: str, key2: str) -> str:
    return columnar_decrypt(columnar_decrypt(text, key2), key1)


def myszkowski_encrypt(text: str, key: str) -> str:
    k = list((key or "KEY").upper())
    ncols = len(k)
    n = len(text)
    rows = math.ceil(n / ncols)
    ranks = sorted(set(k))
    out = []
    for ch_rank in ranks:
        cols = [c for c, kc in enumerate(k) if kc == ch_rank]
        for r in range(rows):
            for c in cols:
                idx = r * ncols + c
                if idx < n:
                    out.append(text[idx])
    return "".join(out)


def myszkowski_decrypt(text: str, key: str) -> str:
    k = list((key or "KEY").upper())
    ncols = len(k)
    n = len(text)
    rows = math.ceil(n / ncols)
    ranks = sorted(set(k))
    grid = [[""] * ncols for _ in range(rows)]
    idx = 0
    for ch_rank in ranks:
        cols = [c for c, kc in enumerate(k) if kc == ch_rank]
        for r in range(rows):
            for c in cols:
                cell = r * ncols + c
                if cell < n and idx < n:
                    grid[r][c] = text[idx]
                    idx += 1
    return "".join(grid[r][c] for r in range(rows) for c in range(ncols) if r * ncols + c < n)


# ---------------------------------------------------------------------------
# 5. ADFGVX, Nihilist, Straddling Checkerboard, VIC Cipher
# ---------------------------------------------------------------------------
def _make_6x6_square(key: str) -> tuple[list[str], dict[str, tuple[int, int]]]:
    seen = set()
    seq = []
    for ch in (key.upper() + ALPHA_36):
        if ch in ALPHA_36 and ch not in seen:
            seen.add(ch)
            seq.append(ch)
    pos = {seq[r * 6 + c]: (r, c) for r in range(6) for c in range(6)}
    return seq, pos


def adfgvx_encrypt(text: str, square_key: str, trans_key: str) -> str:
    _, pos = _make_6x6_square(square_key)
    hdr = "ADFGVX"
    sub = []
    for ch in text.upper():
        if ch in pos:
            r, c = pos[ch]
            sub.append(hdr[r] + hdr[c])
    return columnar_encrypt("".join(sub), trans_key)


def adfgvx_decrypt(text: str, square_key: str, trans_key: str) -> str:
    grid, _ = _make_6x6_square(square_key)
    hdr = "ADFGVX"
    untrans = columnar_decrypt(re.sub(r"\s+", "", text.upper()), trans_key)
    out = []
    for i in range(0, len(untrans) - 1, 2):
        r = hdr.index(untrans[i])
        c = hdr.index(untrans[i + 1])
        out.append(grid[r * 6 + c])
    return "".join(out)


def nihilist_encrypt(text: str, square_key: str, add_key: str) -> str:
    _, pos = _make_5x5_square(square_key)
    k_clean = _clean_az(add_key).replace("J", "I") or "KEY"
    k_nums = [(pos[c][0] + 1) * 10 + (pos[c][1] + 1) for c in k_clean]
    clean = _clean_az(text).replace("J", "I")
    out = []
    for i, ch in enumerate(clean):
        num = (pos[ch][0] + 1) * 10 + (pos[ch][1] + 1)
        out.append(str(num + k_nums[i % len(k_nums)]))
    return " ".join(out)


def nihilist_decrypt(text: str, square_key: str, add_key: str) -> str:
    grid, pos = _make_5x5_square(square_key)
    k_clean = _clean_az(add_key).replace("J", "I") or "KEY"
    k_nums = [(pos[c][0] + 1) * 10 + (pos[c][1] + 1) for c in k_clean]
    nums = [int(t) for t in text.strip().split()]
    out = []
    for i, val in enumerate(nums):
        pnum = val - k_nums[i % len(k_nums)]
        r, c = (pnum // 10) - 1, (pnum % 10) - 1
        out.append(grid[r * 5 + c])
    return "".join(out)


def _build_checkerboard(key: str = "ESTONIAR"):
    # Classic 10-column straddling checkerboard with blank prefixes at col 2 and col 6
    seen = set()
    seq = []
    for ch in (_clean_az(key) + ALPHA + "./"):
        if ch not in seen and len(seq) < 28:
            seen.add(ch)
            seq.append(ch)
    # Row 0 (single digits except prefixes 2 and 6 -> 8 chars)
    enc: dict[str, str] = {}
    dec: dict[str, str] = {}
    idx = 0
    for c in range(10):
        if c in (2, 6):
            continue
        ch = seq[idx]; idx += 1
        enc[ch] = str(c); dec[str(c)] = ch
    for prefix in (2, 6):
        for c in range(10):
            ch = seq[idx]; idx += 1
            code = f"{prefix}{c}"
            enc[ch] = code; dec[code] = ch
    return enc, dec


def checkerboard_encrypt(text: str, key: str = "ESTONIAR") -> str:
    enc, _ = _build_checkerboard(key)
    return "".join(enc.get(c, "") for c in text.upper() if c in enc)


def checkerboard_decrypt(text: str, key: str = "ESTONIAR") -> str:
    _, dec = _build_checkerboard(key)
    digits = re.sub(r"\D", "", text)
    out = []
    i = 0
    while i < len(digits):
        if digits[i] in ("2", "6") and i + 1 < len(digits):
            out.append(dec.get(digits[i : i + 2], "?"))
            i += 2
        else:
            out.append(dec.get(digits[i], "?"))
            i += 1
    return "".join(out)


def vic_encrypt(text: str, key_phrase: str = "NULLCRYPT", trans_key1: str = "DRAGON", trans_key2: str = "VORTEX") -> str:
    digits = checkerboard_encrypt(text, key_phrase)
    # Chain addition mod 10 mask seeded from key_phrase
    seed = [ord(c) % 10 for c in (_clean_az(key_phrase) or "101101")[:10]]
    while len(seed) < len(digits):
        seed.append((seed[-2] + seed[-1]) % 10)
    masked = "".join(str((int(digits[i]) + seed[i]) % 10) for i in range(len(digits)))
    return double_transposition_encrypt(masked, trans_key1, trans_key2)


def vic_decrypt(text: str, key_phrase: str = "NULLCRYPT", trans_key1: str = "DRAGON", trans_key2: str = "VORTEX") -> str:
    untrans = double_transposition_decrypt(text, trans_key1, trans_key2)
    seed = [ord(c) % 10 for c in (_clean_az(key_phrase) or "101101")[:10]]
    while len(seed) < len(untrans):
        seed.append((seed[-2] + seed[-1]) % 10)
    digits = "".join(str((int(untrans[i]) - seed[i]) % 10) for i in range(len(untrans)))
    return checkerboard_decrypt(digits, key_phrase)


# ---------------------------------------------------------------------------
# 6. Bacon, Pigpen, Tap Code, Polybius Phone, Book Cipher
# ---------------------------------------------------------------------------
def bacon_encrypt(text: str) -> str:
    out = []
    for ch in _clean_az(text):
        val = ord(ch) - 65
        out.append("".join("b" if (val >> i) & 1 else "a" for i in range(4, -1, -1)))
    return " ".join(out)


def bacon_decrypt(text: str) -> str:
    clean = re.sub(r"[^abAB]", "", text).lower()
    out = []
    for i in range(0, len(clean) - 4, 5):
        grp = clean[i : i + 5]
        val = sum((1 if grp[j] == "b" else 0) << (4 - j) for j in range(5))
        if 0 <= val < 26:
            out.append(chr(val + 65))
    return "".join(out)


_PIGPEN_GLYPHS = {
    "A": "⌋", "B": "⊔", "C": "⌊", "D": "コ", "E": "□", "F": "⊏",
    "G": "⌉", "H": "⊓", "I": "⌈",
    "J": "⌋•", "K": "⊔•", "L": "⌊•", "M": "コ•", "N": "□•", "O": "⊏•",
    "P": "⌉•", "Q": "⊓•", "R": "⌈•",
    "S": "∨", "T": ">", "U": "<", "V": "∧",
    "W": "∨•", "X": ">•", "Y": "<•", "Z": "∧•",
}
_PIGPEN_REV = {v: k for k, v in _PIGPEN_GLYPHS.items()}


def pigpen_encrypt(text: str) -> str:
    return " ".join(_PIGPEN_GLYPHS[c] for c in _clean_az(text))


def pigpen_decrypt(text: str) -> str:
    return "".join(_PIGPEN_REV.get(tok, tok) for tok in text.strip().split())


def tap_code_encrypt(text: str) -> str:
    # C and K share cell (1,3)
    grid = "ABCDEFGHIJLMNOPQRSTUVWXYZ"
    pos = {ch: (i // 5 + 1, i % 5 + 1) for i, ch in enumerate(grid)}
    pos["K"] = pos["C"]
    out = []
    for ch in _clean_az(text):
        r, c = pos[ch]
        out.append("." * r + " " + "." * c)
    return " / ".join(out)


def tap_code_decrypt(text: str) -> str:
    grid = "ABCDEFGHIJLMNOPQRSTUVWXYZ"
    out = []
    for group in text.strip().split("/"):
        parts = group.strip().split()
        if len(parts) == 2:
            r, c = len(parts[0]) - 1, len(parts[1]) - 1
            if 0 <= r < 5 and 0 <= c < 5:
                out.append(grid[r * 5 + c])
    return "".join(out)


_PHONE_MAP = {
    "A": "21", "B": "22", "C": "23",
    "D": "31", "E": "32", "F": "33",
    "G": "41", "H": "42", "I": "43",
    "J": "51", "K": "52", "L": "53",
    "M": "61", "N": "62", "O": "63",
    "P": "71", "Q": "72", "R": "73", "S": "74",
    "T": "81", "U": "82", "V": "83",
    "W": "91", "X": "92", "Y": "93", "Z": "94",
}
_PHONE_REV = {v: k for k, v in _PHONE_MAP.items()}


def phone_encrypt(text: str) -> str:
    return " ".join(_PHONE_MAP[c] for c in _clean_az(text))


def phone_decrypt(text: str) -> str:
    return "".join(_PHONE_REV.get(tok, "?") for tok in text.strip().split())


def book_cipher_encrypt(text: str, key_text: str) -> str:
    words = re.findall(r"[A-Za-z]+", key_text.upper())
    first_map: dict[str, list[int]] = {}
    for idx, w in enumerate(words, 1):
        first_map.setdefault(w[0], []).append(idx)
    used: dict[str, int] = {}
    out = []
    for ch in _clean_az(text):
        if ch not in first_map:
            raise ValueError(f"Book key-text has no word starting with '{ch}'")
        lst = first_map[ch]
        u = used.get(ch, 0)
        out.append(str(lst[u % len(lst)]))
        used[ch] = u + 1
    return " ".join(out)


def book_cipher_decrypt(text: str, key_text: str) -> str:
    words = re.findall(r"[A-Za-z]+", key_text.upper())
    out = []
    for tok in text.strip().split():
        idx = int(tok)
        if 1 <= idx <= len(words):
            out.append(words[idx - 1][0])
    return "".join(out)


# ---------------------------------------------------------------------------
# 7. Enigma Machine Simulation (3-Rotor Wehrmacht I-V, Reflectors UKW-B/C)
# ---------------------------------------------------------------------------
_ENIGMA_ROTORS = {
    "I": ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
    "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
    "IV": ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
    "V": ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"),
}
_ENIGMA_REFLECTORS = {
    "B": "YRUHQSLDPXNGOKMIEBFZCWVJAT",
    "C": "FVPJIAOYEDRZXWGCTKUQSBNMHL",
}


def enigma_crypt(
    text: str,
    rotors: str = "I II III",
    positions: str = "AAA",
    rings: str = "AAA",
    reflector: str = "B",
    plugboard: str = "",
) -> str:
    r_names = [x.strip().upper() for x in rotors.replace(",", " ").split()][:3]
    while len(r_names) < 3:
        r_names.append("I")
    pos_str = (_clean_az(positions) + "AAA")[:3]
    ring_str = (_clean_az(rings) + "AAA")[:3]
    refl = _ENIGMA_REFLECTORS.get(reflector.strip().upper(), _ENIGMA_REFLECTORS["B"])

    pb: dict[int, int] = {i: i for i in range(26)}
    for pair in plugboard.upper().split():
        if len(pair) == 2 and pair[0] in ALPHA and pair[1] in ALPHA:
            a, b = ord(pair[0]) - 65, ord(pair[1]) - 65
            pb[a] = b
            pb[b] = a

    wiring = []
    inv_wiring = []
    notches = []
    pos = [ord(c) - 65 for c in pos_str]
    ring = [ord(c) - 65 for c in ring_str]
    for name in r_names:
        w_str, n_ch = _ENIGMA_ROTORS.get(name, _ENIGMA_ROTORS["I"])
        w = [ord(c) - 65 for c in w_str]
        iw = [0] * 26
        for i, v in enumerate(w):
            iw[v] = i
        wiring.append(w)
        inv_wiring.append(iw)
        notches.append(ord(n_ch) - 65)

    out = []
    for ch in _clean_az(text):
        # Double-stepping anomaly
        mid_notch = pos[1] == notches[1]
        right_notch = pos[2] == notches[2]
        if mid_notch:
            pos[0] = (pos[0] + 1) % 26
            pos[1] = (pos[1] + 1) % 26
        elif right_notch:
            pos[1] = (pos[1] + 1) % 26
        pos[2] = (pos[2] + 1) % 26

        sig = pb[ord(ch) - 65]
        # Forward right -> middle -> left
        for r in (2, 1, 0):
            shift = pos[r] - ring[r]
            sig = (wiring[r][(sig + shift) % 26] - shift) % 26
        sig = ord(refl[sig]) - 65
        # Backward left -> middle -> right
        for r in (0, 1, 2):
            shift = pos[r] - ring[r]
            sig = (inv_wiring[r][(sig + shift) % 26] - shift) % 26
        sig = pb[sig]
        out.append(chr(sig + 65))
    return "".join(out)


# ---------------------------------------------------------------------------
# 8. Lorenz SZ40/42 Cipher Simulation (5-bit Baudot chi/psi/mu wheels)
# ---------------------------------------------------------------------------
_LORENZ_CHI_LENS = [41, 31, 29, 26, 23]
_LORENZ_PSI_LENS = [43, 47, 51, 53, 59]
_LORENZ_MU_LENS = [61, 37]


def lorenz_crypt(text: str, key_seed: str = "LORENZ1942") -> str:
    """5-bit Vernam-rotor Lorenz SZ40/42 simulation preserving ASCII bytes via 5-bit nibbles."""
    # Derive authentic deterministic pin cam patterns for 5 chi, 5 psi, 2 mu wheels
    import hashlib

    raw = hashlib.shake_256(key_seed.encode("utf-8")).digest(256)
    bit_pool = [(raw[i // 8] >> (i % 8)) & 1 for i in range(256 * 8)]
    off = 0
    chi_w, psi_w, mu_w = [], [], []
    for l in _LORENZ_CHI_LENS:
        chi_w.append(bit_pool[off : off + l]); off += l
    for l in _LORENZ_PSI_LENS:
        psi_w.append(bit_pool[off : off + l]); off += l
    for l in _LORENZ_MU_LENS:
        mu_w.append(bit_pool[off : off + l]); off += l

    c_pos = [0] * 5
    p_pos = [0] * 5
    m_pos = [0] * 2

    def next_5bit() -> int:
        chi = 0
        psi = 0
        for i in range(5):
            chi |= chi_w[i][c_pos[i]] << i
            psi |= psi_w[i][p_pos[i]] << i
            c_pos[i] = (c_pos[i] + 1) % _LORENZ_CHI_LENS[i]
        # Irregular psi stepping driven by mu61 & mu37
        m37 = mu_w[1][m_pos[1]]
        m61 = mu_w[0][m_pos[0]]
        m_pos[0] = (m_pos[0] + 1) % _LORENZ_MU_LENS[0]
        if m61 == 1:
            m_pos[1] = (m_pos[1] + 1) % _LORENZ_MU_LENS[1]
        if m37 == 1:
            for i in range(5):
                p_pos[i] = (p_pos[i] + 1) % _LORENZ_PSI_LENS[i]
        return chi ^ psi

    # Operate on 5-bit chunks of A-Z + 6 punctuation symbols (32-char Baudot alphabet)
    b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ .,-?!"
    b32_map = {c: i for i, c in enumerate(b32)}
    out = []
    for ch in text.upper():
        v = b32_map.get(ch, 26)
        ks = next_5bit()
        out.append(b32[v ^ ks])
    return "".join(out)


# ---------------------------------------------------------------------------
# Unified Dispatch & Cryptanalysis Tools
# ---------------------------------------------------------------------------
CLASSICAL_CIPHERS: list[str] = [
    "Caesar", "ROT13", "Atbash", "Affine", "Vigenere", "Beaufort", "Autokey",
    "Running Key", "Playfair", "Four-Square", "Two-Square", "Polybius Square",
    "Bifid", "Trifid", "Hill", "Rail Fence", "Route", "Columnar Transposition",
    "Double Transposition", "Myszkowski Transposition", "ADFGVX", "Nihilist",
    "Straddling Checkerboard", "Porta", "Trithemius", "Bacon", "Morse",
    "Pigpen", "Tap Code", "Polybius Phone", "Book Cipher", "Enigma", "Lorenz",
    "VIC Cipher", "Slidefair",
]


def classical_encrypt(name: str, text: str, key: str = "KEY", key2: str = "SECRET", **opts) -> str:
    n = name.strip()
    if n == "Caesar":
        return caesar_encrypt(text, int(key) if key.lstrip("-").isdigit() else 3)
    if n == "ROT13":
        return rot13(text)
    if n == "Atbash":
        return atbash(text)
    if n == "Affine":
        parts = [int(x) for x in re.findall(r"-?\d+", key)]
        a, b = (parts[0], parts[1]) if len(parts) >= 2 else (5, 8)
        return affine_encrypt(text, a, b)
    if n == "Vigenere":
        return vigenere_encrypt(text, key)
    if n == "Beaufort":
        return beaufort_crypt(text, key)
    if n == "Autokey":
        return autokey_encrypt(text, key)
    if n == "Running Key":
        return running_key_encrypt(text, key)
    if n == "Playfair":
        return playfair_encrypt(text, key)
    if n == "Four-Square":
        return four_square_encrypt(text, key, key2)
    if n == "Two-Square":
        return two_square_encrypt(text, key, key2)
    if n == "Polybius Square":
        return polybius_encrypt(text, key)
    if n == "Bifid":
        return bifid_encrypt(text, key, int(opts.get("period", 5)))
    if n == "Trifid":
        return trifid_encrypt(text, key, int(opts.get("period", 5)))
    if n == "Hill":
        return hill_encrypt(text, key or "3 3 2 5")
    if n == "Rail Fence":
        return rail_fence_encrypt(text, int(key) if key.isdigit() else 3)
    if n == "Route":
        return route_encrypt(text, int(key) if key.isdigit() else 5)
    if n == "Columnar Transposition":
        return columnar_encrypt(text, key)
    if n == "Double Transposition":
        return double_transposition_encrypt(text, key, key2)
    if n == "Myszkowski Transposition":
        return myszkowski_encrypt(text, key)
    if n == "ADFGVX":
        return adfgvx_encrypt(text, key, key2)
    if n == "Nihilist":
        return nihilist_encrypt(text, key, key2)
    if n == "Straddling Checkerboard":
        return checkerboard_encrypt(text, key or "ESTONIAR")
    if n == "Porta":
        return porta_crypt(text, key)
    if n == "Trithemius":
        return trithemius_encrypt(text)
    if n == "Bacon":
        return bacon_encrypt(text)
    if n == "Morse":
        return morse_encode(text)
    if n == "Pigpen":
        return pigpen_encrypt(text)
    if n == "Tap Code":
        return tap_code_encrypt(text)
    if n == "Polybius Phone":
        return phone_encrypt(text)
    if n == "Book Cipher":
        return book_cipher_encrypt(text, key)
    if n == "Enigma":
        return enigma_crypt(
            text,
            rotors=opts.get("rotors", "I II III"),
            positions=key or "AAA",
            rings=opts.get("rings", "AAA"),
            reflector=opts.get("reflector", "B"),
            plugboard=key2 or "",
        )
    if n == "Lorenz":
        return lorenz_crypt(text, key or "LORENZ1942")
    if n == "VIC Cipher":
        return vic_encrypt(text, key or "NULLCRYPT", key2 or "DRAGON", opts.get("key3", "VORTEX"))
    if n == "Slidefair":
        return slidefair_encrypt(text, key)
    raise KeyError(f"Unknown classical cipher: {name}")


def classical_decrypt(name: str, text: str, key: str = "KEY", key2: str = "SECRET", **opts) -> str:
    n = name.strip()
    if n == "Caesar":
        return caesar_decrypt(text, int(key) if key.lstrip("-").isdigit() else 3)
    if n == "ROT13":
        return rot13(text)
    if n == "Atbash":
        return atbash(text)
    if n == "Affine":
        parts = [int(x) for x in re.findall(r"-?\d+", key)]
        a, b = (parts[0], parts[1]) if len(parts) >= 2 else (5, 8)
        return affine_decrypt(text, a, b)
    if n == "Vigenere":
        return vigenere_decrypt(text, key)
    if n == "Beaufort":
        return beaufort_crypt(text, key)
    if n == "Autokey":
        return autokey_decrypt(text, key)
    if n == "Running Key":
        return running_key_decrypt(text, key)
    if n == "Playfair":
        return playfair_decrypt(text, key)
    if n == "Four-Square":
        return four_square_decrypt(text, key, key2)
    if n == "Two-Square":
        return two_square_decrypt(text, key, key2)
    if n == "Polybius Square":
        return polybius_decrypt(text, key)
    if n == "Bifid":
        return bifid_decrypt(text, key, int(opts.get("period", 5)))
    if n == "Trifid":
        return trifid_decrypt(text, key, int(opts.get("period", 5)))
    if n == "Hill":
        return hill_decrypt(text, key or "3 3 2 5")
    if n == "Rail Fence":
        return rail_fence_decrypt(text, int(key) if key.isdigit() else 3)
    if n == "Route":
        return route_decrypt(text, int(key) if key.isdigit() else 5)
    if n == "Columnar Transposition":
        return columnar_decrypt(text, key)
    if n == "Double Transposition":
        return double_transposition_decrypt(text, key, key2)
    if n == "Myszkowski Transposition":
        return myszkowski_decrypt(text, key)
    if n == "ADFGVX":
        return adfgvx_decrypt(text, key, key2)
    if n == "Nihilist":
        return nihilist_decrypt(text, key, key2)
    if n == "Straddling Checkerboard":
        return checkerboard_decrypt(text, key or "ESTONIAR")
    if n == "Porta":
        return porta_crypt(text, key)
    if n == "Trithemius":
        return trithemius_decrypt(text)
    if n == "Bacon":
        return bacon_decrypt(text)
    if n == "Morse":
        return morse_decode(text)
    if n == "Pigpen":
        return pigpen_decrypt(text)
    if n == "Tap Code":
        return tap_code_decrypt(text)
    if n == "Polybius Phone":
        return phone_decrypt(text)
    if n == "Book Cipher":
        return book_cipher_decrypt(text, key)
    if n == "Enigma":
        return enigma_crypt(
            text,
            rotors=opts.get("rotors", "I II III"),
            positions=key or "AAA",
            rings=opts.get("rings", "AAA"),
            reflector=opts.get("reflector", "B"),
            plugboard=key2 or "",
        )
    if n == "Lorenz":
        return lorenz_crypt(text, key or "LORENZ1942")
    if n == "VIC Cipher":
        return vic_decrypt(text, key or "NULLCRYPT", key2 or "DRAGON", opts.get("key3", "VORTEX"))
    if n == "Slidefair":
        return slidefair_decrypt(text, key)
    raise KeyError(f"Unknown classical cipher: {name}")


# ---------------------------------------------------------------------------
# Cryptanalysis Helpers
# ---------------------------------------------------------------------------
_COMMON_WORDS = {"THE", "AND", "FOR", "ARE", "BUT", "NOT", "YOU", "ALL", "CAN", "HER", "WAS", "ONE", "OUR", "OUT", "THAT", "WITH", "THIS", "FROM", "HAVE"}


def score_english(text: str) -> float:
    """Return English naturalness score (higher is more English-like)."""
    clean = _clean_az(text)
    if not clean:
        return -1000.0
    n = len(clean)
    counts = Counter(clean)
    chi2 = 0.0
    for ch, exp_pct in ENGLISH_FREQ.items():
        exp = n * (exp_pct / 100.0)
        obs = counts.get(ch, 0)
        chi2 += ((obs - exp) ** 2) / max(exp, 0.5)
    word_hits = sum(10.0 for w in _COMMON_WORDS if w in text.upper())
    return round(word_hits - chi2, 2)


def letter_frequency(text: str) -> dict[str, tuple[int, float]]:
    clean = _clean_az(text)
    total = max(1, len(clean))
    c = Counter(clean)
    return {ch: (c.get(ch, 0), round(100.0 * c.get(ch, 0) / total, 2)) for ch in ALPHA}


def index_of_coincidence(text: str) -> float:
    clean = _clean_az(text)
    n = len(clean)
    if n < 2:
        return 0.0
    c = Counter(clean)
    num = sum(v * (v - 1) for v in c.values())
    return round(num / (n * (n - 1)), 5)


def kasiski_examination(ciphertext: str, min_len: int = 3, max_key_len: int = 20) -> dict[str, Any]:
    clean = _clean_az(ciphertext)
    positions: dict[str, list[int]] = {}
    for seq_len in (min_len, min_len + 1):
        for i in range(len(clean) - seq_len + 1):
            sub = clean[i : i + seq_len]
            positions.setdefault(sub, []).append(i)
    repeats = {k: v for k, v in positions.items() if len(v) >= 2}
    spacings: list[int] = []
    for idxs in repeats.values():
        for a, b in zip(idxs, idxs[1:]):
            spacings.append(b - a)
    factor_counts: Counter[int] = Counter()
    for sp in spacings:
        for f in range(2, min(sp, max_key_len) + 1):
            if sp % f == 0:
                factor_counts[f] += 1
    return {
        "repeated_sequences": {k: v for k, v in list(repeats.items())[:15]},
        "spacings": spacings[:30],
        "likely_key_lengths": factor_counts.most_common(8),
    }


def brute_force_classical(ciphertext: str, cipher: str = "Caesar") -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    c = cipher.strip()
    if c == "Caesar":
        for s in range(1, 26):
            pt = caesar_decrypt(ciphertext, s)
            results.append({"key": f"shift={s}", "plaintext": pt, "score": score_english(pt)})
    elif c == "Affine":
        coprimes = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
        for a in coprimes:
            for b in range(26):
                pt = affine_decrypt(ciphertext, a, b)
                results.append({"key": f"a={a}, b={b}", "plaintext": pt, "score": score_english(pt)})
    elif c == "Rail Fence":
        for r in range(2, min(21, max(3, len(ciphertext)))):
            pt = rail_fence_decrypt(ciphertext, r)
            results.append({"key": f"rails={r}", "plaintext": pt, "score": score_english(pt)})
    elif c == "Atbash":
        pt = atbash(ciphertext)
        results.append({"key": "atbash", "plaintext": pt, "score": score_english(pt)})
    elif c == "ROT13":
        pt = rot13(ciphertext)
        results.append({"key": "rot13", "plaintext": pt, "score": score_english(pt)})
    elif c == "XOR-SingleByte":
        raw = ciphertext.encode("latin-1", errors="ignore")
        for b in range(256):
            pt_b = bytes(x ^ b for x in raw)
            pt = pt_b.decode("utf-8", errors="ignore")
            results.append({"key": f"0x{b:02x}", "plaintext": pt, "score": score_english(pt)})
    results.sort(key=lambda x: x["score"], reverse=True)
    return results[:25]


def known_plaintext_attack(ciphertext: str, known_plaintext: str, cipher: str = "Vigenere") -> dict[str, Any]:
    ct = _clean_az(ciphertext)
    kp = _clean_az(known_plaintext)
    if not ct or not kp:
        raise ValueError("Provide alphabetic ciphertext and known plaintext")
    if cipher == "Caesar":
        shifts = [(ord(c) - ord(p)) % 26 for c, p in zip(ct, kp)]
        return {"recovered_key": f"shift={shifts[0]}", "consistent": len(set(shifts)) == 1, "preview": caesar_decrypt(ciphertext, shifts[0])}
    if cipher == "Vigenere":
        key_stream = "".join(chr(((ord(c) - ord(p)) % 26) + 65) for c, p in zip(ct, kp))
        return {"recovered_key_stream": key_stream, "preview": vigenere_decrypt(ciphertext, key_stream)}
    if cipher == "Affine":
        for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
            for b in range(26):
                if affine_encrypt(kp, a, b) == ct[: len(kp)]:
                    return {"recovered_key": f"a={a}, b={b}", "preview": affine_decrypt(ciphertext, a, b)}
        return {"recovered_key": None, "preview": "No affine (a, b) match found"}
    if cipher == "XOR":
        kb = bytes(a ^ b for a, b in zip(ciphertext.encode("utf-8"), known_plaintext.encode("utf-8")))
        return {"recovered_key_hex": kb.hex(), "recovered_key_ascii": kb.decode("utf-8", errors="replace")}
    raise ValueError(f"Known-plaintext helper not applicable to {cipher}")
