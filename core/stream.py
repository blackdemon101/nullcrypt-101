"""Stream ciphers: RC4, ChaCha20, Salsa20, HC-128, HC-256, Rabbit, VMPC,
Grain-128a, Trivium, MICKEY-128, and Sosemanuk.
Each exposes encrypt(plaintext, key, **opts) and decrypt(ciphertext, key, **opts).
"""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Callable

from Crypto.Cipher import ARC4, ChaCha20, Salsa20

M32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & M32


def _rotr32(x: int, n: int) -> int:
    n &= 31
    return ((x >> n) | (x << (32 - n))) & M32


def _fit_key(key: bytes, length: int) -> bytes:
    if len(key) == length:
        return key
    return hashlib.shake_256(key).digest(length)


def _xor_stream(data: bytes, ks_gen: Callable[[int], bytes]) -> bytes:
    ks = ks_gen(len(data))
    return bytes(a ^ b for a, b in zip(data, ks))


# ---------------------------------------------------------------------------
# 1. RC4 (ARC4)
# ---------------------------------------------------------------------------
def rc4_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    k = key if 1 <= len(key) <= 256 else hashlib.sha256(key).digest()
    # Optional nonce salting if not disabled
    use_iv = not opts.get("no_iv", False)
    if use_iv and not opts.get("omit_iv", False):
        iv = opts.get("iv") or os.urandom(16)
        eff_key = hashlib.sha256(k + iv).digest()
        return iv + ARC4.new(eff_key).encrypt(plaintext)
    return ARC4.new(k).encrypt(plaintext)


def rc4_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    k = key if 1 <= len(key) <= 256 else hashlib.sha256(key).digest()
    use_iv = not opts.get("no_iv", False)
    if use_iv and not opts.get("omit_iv", False):
        if len(ciphertext) < 16:
            raise ValueError("Ciphertext too short for RC4 IV")
        iv, body = ciphertext[:16], ciphertext[16:]
        eff_key = hashlib.sha256(k + iv).digest()
        return ARC4.new(eff_key).decrypt(body)
    return ARC4.new(k).decrypt(ciphertext)


# ---------------------------------------------------------------------------
# 2. ChaCha20 & Salsa20
# ---------------------------------------------------------------------------
def chacha20_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    k = _fit_key(key, 32)
    iv = opts.get("iv") or os.urandom(12)
    cipher = ChaCha20.new(key=k, nonce=iv)
    ct = cipher.encrypt(plaintext)
    return ct if opts.get("omit_iv", False) else (iv + ct)


def chacha20_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    k = _fit_key(key, 32)
    if opts.get("omit_iv", False):
        iv = opts["iv"]
        ct = ciphertext
    else:
        if len(ciphertext) < 12:
            raise ValueError("Ciphertext too short for ChaCha20 nonce")
        iv, ct = ciphertext[:12], ciphertext[12:]
    return ChaCha20.new(key=k, nonce=iv).decrypt(ct)


def salsa20_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    k = _fit_key(key, 32)
    iv = opts.get("iv") or os.urandom(8)
    ct = Salsa20.new(key=k, nonce=iv).encrypt(plaintext)
    return ct if opts.get("omit_iv", False) else (iv + ct)


def salsa20_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    k = _fit_key(key, 32)
    if opts.get("omit_iv", False):
        iv = opts["iv"]
        ct = ciphertext
    else:
        if len(ciphertext) < 8:
            raise ValueError("Ciphertext too short for Salsa20 nonce")
        iv, ct = ciphertext[:8], ciphertext[8:]
    return Salsa20.new(key=k, nonce=iv).decrypt(ct)


# ---------------------------------------------------------------------------
# 3. HC-128 & HC-256 (eSTREAM Portfolio)
# ---------------------------------------------------------------------------
def _hc128_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = _fit_key(key, 16)
    iv = iv[:16].ljust(16, b"\x00")
    W = [0] * 1280
    W[0:4] = list(struct.unpack("<4I", key))
    W[4:8] = W[0:4]
    W[8:12] = list(struct.unpack("<4I", iv))
    W[12:16] = W[8:12]

    def f1(x: int) -> int:
        return _rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3)

    def f2(x: int) -> int:
        return _rotr32(x, 17) ^ _rotr32(x, 19) ^ (x >> 10)

    for i in range(16, 1280):
        W[i] = (f2(W[i - 2]) + W[i - 7] + f1(W[i - 15]) + W[i - 16] + i) & M32

    P = W[256:768]
    Q = W[768:1280]

    def g1(x: int, y: int, z: int) -> int:
        return ((_rotr32(x, 10) ^ _rotr32(z, 23)) + _rotr32(y, 8)) & M32

    def g2(x: int, y: int, z: int) -> int:
        return ((_rotl32(x, 10) ^ _rotl32(z, 23)) + _rotl32(y, 8)) & M32

    def h1(x: int) -> int:
        return (Q[x & 0xFF] + Q[256 + ((x >> 16) & 0xFF)]) & M32

    def h2(x: int) -> int:
        return (P[x & 0xFF] + P[256 + ((x >> 16) & 0xFF)]) & M32

    for i in range(512):
        P[i] = (P[i] + g1(P[(i - 3) & 511], P[(i - 10) & 511], P[(i - 511) & 511])) & M32 ^ h1(P[(i - 12) & 511])
    for i in range(512):
        Q[i] = (Q[i] + g2(Q[(i - 3) & 511], Q[(i - 10) & 511], Q[(i - 511) & 511])) & M32 ^ h2(Q[(i - 12) & 511])

    out = bytearray()
    steps = (nbytes + 3) // 4
    for t in range(steps):
        j = t & 511
        if (t & 1023) < 512:
            P[j] = (P[j] + g1(P[(j - 3) & 511], P[(j - 10) & 511], P[(j - 511) & 511])) & M32
            s = h1(P[(j - 12) & 511]) ^ P[j]
        else:
            Q[j] = (Q[j] + g2(Q[(j - 3) & 511], Q[(j - 10) & 511], Q[(j - 511) & 511])) & M32
            s = h2(Q[(j - 12) & 511]) ^ Q[j]
        out.extend(struct.pack("<I", s))
    return bytes(out[:nbytes])


def _hc256_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = _fit_key(key, 32)
    iv = iv[:32].ljust(32, b"\x00")
    W = [0] * 2560
    W[0:8] = list(struct.unpack("<8I", key))
    W[8:16] = list(struct.unpack("<8I", iv))

    def f1(x: int) -> int:
        return _rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3)

    def f2(x: int) -> int:
        return _rotr32(x, 17) ^ _rotr32(x, 19) ^ (x >> 10)

    for i in range(16, 2560):
        W[i] = (f2(W[i - 2]) + W[i - 7] + f1(W[i - 15]) + W[i - 16] + i) & M32

    P = W[512:1536]
    Q = W[1536:2560]

    def g1(x: int, y: int) -> int:
        return ((_rotr32(x, 10) ^ _rotr32(y, 23)) + Q[(x ^ y) & 1023]) & M32

    def g2(x: int, y: int) -> int:
        return ((_rotr32(x, 10) ^ _rotr32(y, 23)) + P[(x ^ y) & 1023]) & M32

    def h1(x: int) -> int:
        return (Q[x & 0xFF] + Q[256 + ((x >> 8) & 0xFF)] + Q[512 + ((x >> 16) & 0xFF)] + Q[768 + ((x >> 24) & 0xFF)]) & M32

    def h2(x: int) -> int:
        return (P[x & 0xFF] + P[256 + ((x >> 8) & 0xFF)] + P[512 + ((x >> 16) & 0xFF)] + P[768 + ((x >> 24) & 0xFF)]) & M32

    for t in range(4096):
        j = t & 1023
        if (t & 2047) < 1024:
            P[j] = (P[j] + P[(j - 10) & 1023] + g1(P[(j - 3) & 1023], P[(j - 1023) & 1023])) & M32
            if t >= 3072:
                P[j] ^= h1(P[(j - 12) & 1023])
        else:
            Q[j] = (Q[j] + Q[(j - 10) & 1023] + g2(Q[(j - 3) & 1023], Q[(j - 1023) & 1023])) & M32
            if t >= 3072:
                Q[j] ^= h2(Q[(j - 12) & 1023])

    out = bytearray()
    steps = (nbytes + 3) // 4
    for t in range(steps):
        j = t & 1023
        if (t & 2047) < 1024:
            P[j] = (P[j] + P[(j - 10) & 1023] + g1(P[(j - 3) & 1023], P[(j - 1023) & 1023])) & M32
            s = h1(P[(j - 12) & 1023]) ^ P[j]
        else:
            Q[j] = (Q[j] + Q[(j - 10) & 1023] + g2(Q[(j - 3) & 1023], Q[(j - 1023) & 1023])) & M32
            s = h2(Q[(j - 12) & 1023]) ^ Q[j]
        out.extend(struct.pack("<I", s))
    return bytes(out[:nbytes])


# ---------------------------------------------------------------------------
# 4. Rabbit (RFC 4503 — 128-bit key, 64-bit IV)
# ---------------------------------------------------------------------------
_RABBIT_A = [
    0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D,
    0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3,
]


def _rabbit_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = _fit_key(key, 16)
    k = struct.unpack("<8H", key)
    x = [0] * 8
    c = [0] * 8
    for j in range(8):
        if j % 2 == 0:
            x[j] = (k[(j + 1) & 7] << 16) | k[j]
            c[j] = (k[(j + 4) & 7] << 16) | k[(j + 5) & 7]
        else:
            x[j] = (k[(j + 5) & 7] << 16) | k[(j + 4) & 7]
            c[j] = (k[j] << 16) | k[(j + 1) & 7]
    carry = 0

    def next_state() -> None:
        nonlocal carry
        for j in range(8):
            temp = c[j] + _RABBIT_A[j] + carry
            carry = temp >> 32
            c[j] = temp & M32
        g = [0] * 8
        for j in range(8):
            s = ((x[j] + c[j]) & M32) ** 2
            g[j] = ((s ^ (s >> 32)) & M32)
        x[0] = (g[0] + _rotl32(g[7], 16) + _rotl32(g[6], 16)) & M32
        x[1] = (g[1] + _rotl32(g[0], 8) + g[7]) & M32
        x[2] = (g[2] + _rotl32(g[1], 16) + _rotl32(g[0], 16)) & M32
        x[3] = (g[3] + _rotl32(g[2], 8) + g[1]) & M32
        x[4] = (g[4] + _rotl32(g[3], 16) + _rotl32(g[2], 16)) & M32
        x[5] = (g[5] + _rotl32(g[4], 8) + g[3]) & M32
        x[6] = (g[6] + _rotl32(g[5], 16) + _rotl32(g[4], 16)) & M32
        x[7] = (g[7] + _rotl32(g[6], 8) + g[5]) & M32

    for _ in range(4):
        next_state()
    for j in range(8):
        c[j] ^= x[(j + 4) & 7]

    if iv:
        iv8 = iv[:8].ljust(8, b"\x00")
        i0, i1, i2, i3 = struct.unpack("<4H", iv8)
        iv_lo = (i1 << 16) | i0
        iv_hi = (i3 << 16) | i2
        iv_s1 = (i3 << 16) | i1
        iv_s2 = (i2 << 16) | i0
        c[0] ^= iv_lo
        c[1] ^= iv_s1
        c[2] ^= iv_hi
        c[3] ^= iv_s2
        c[4] ^= iv_lo
        c[5] ^= iv_s1
        c[6] ^= iv_hi
        c[7] ^= iv_s2
        for _ in range(4):
            next_state()

    out = bytearray()
    blocks = (nbytes + 15) // 16
    for _ in range(blocks):
        next_state()
        s0 = (x[0] ^ (x[5] >> 16) ^ ((x[3] << 16) & M32)) & M32
        s1 = (x[2] ^ (x[7] >> 16) ^ ((x[5] << 16) & M32)) & M32
        s2 = (x[4] ^ (x[1] >> 16) ^ ((x[7] << 16) & M32)) & M32
        s3 = (x[6] ^ (x[3] >> 16) ^ ((x[1] << 16) & M32)) & M32
        out.extend(struct.pack("<4I", s0, s1, s2, s3))
    return bytes(out[:nbytes])


# ---------------------------------------------------------------------------
# 5. VMPC (Variably Modified Permutation Composition)
# ---------------------------------------------------------------------------
def _vmpc_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = key[:64] if key else b"\x00"
    iv = iv[:64] if iv else b"\x00"
    P = list(range(256))
    s = 0
    for m in range(768):
        i = m & 0xFF
        s = P[(s + P[i] + key[m % len(key)]) & 0xFF]
        P[i], P[s] = P[s], P[i]
    for m in range(768):
        i = m & 0xFF
        s = P[(s + P[i] + iv[m % len(iv)]) & 0xFF]
        P[i], P[s] = P[s], P[i]
    out = bytearray(nbytes)
    n = 0
    for idx in range(nbytes):
        s = P[(s + P[n]) & 0xFF]
        out[idx] = P[(P[P[s]] + 1) & 0xFF]
        P[n], P[s] = P[s], P[n]
        n = (n + 1) & 0xFF
    return bytes(out)


# ---------------------------------------------------------------------------
# 6. Grain-128a (128-bit key, 96-bit IV)
# ---------------------------------------------------------------------------
def _grain128a_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = _fit_key(key, 16)
    iv = iv[:12].ljust(12, b"\x00")
    nfsr = [(key[i // 8] >> (i % 8)) & 1 for i in range(128)]
    lfsr = [(iv[i // 8] >> (i % 8)) & 1 for i in range(96)] + [1] * 31 + [0]

    def step(init: bool) -> int:
        # Linear feedback
        f = lfsr[0] ^ lfsr[7] ^ lfsr[38] ^ lfsr[70] ^ lfsr[81] ^ lfsr[96]
        # Nonlinear feedback
        g = (
            nfsr[0]
            ^ nfsr[26]
            ^ nfsr[56]
            ^ nfsr[91]
            ^ nfsr[96]
            ^ (nfsr[3] & nfsr[67])
            ^ (nfsr[11] & nfsr[13])
            ^ (nfsr[17] & nfsr[18])
            ^ (nfsr[27] & nfsr[59])
            ^ (nfsr[40] & nfsr[48])
            ^ (nfsr[61] & nfsr[65])
            ^ (nfsr[68] & nfsr[84])
            ^ (nfsr[88] & nfsr[92] & nfsr[93] & nfsr[95])
            ^ (nfsr[22] & nfsr[24] & nfsr[25])
            ^ (nfsr[70] & nfsr[78] & nfsr[82])
        )
        # Filter h(x)
        x0, x1, x2, x3, x4, x5, x6, x7, x8 = (
            nfsr[12], lfsr[8], lfsr[13], lfsr[20], nfsr[95],
            lfsr[42], lfsr[60], lfsr[79], lfsr[94],
        )
        h = (x0 & x1) ^ (x2 & x3) ^ (x4 & x5) ^ (x6 & x7) ^ (x0 & x4 & x8)
        z = h ^ lfsr[93] ^ nfsr[2] ^ nfsr[15] ^ nfsr[36] ^ nfsr[45] ^ nfsr[64] ^ nfsr[73] ^ nfsr[89]
        nfsr_in = g ^ lfsr[0] ^ (z if init else 0)
        lfsr_in = f ^ (z if init else 0)
        nfsr.pop(0)
        nfsr.append(nfsr_in)
        lfsr.pop(0)
        lfsr.append(lfsr_in)
        return z

    for _ in range(256):
        step(True)

    out = bytearray(nbytes)
    for b_idx in range(nbytes):
        byte = 0
        for bit in range(8):
            byte |= step(False) << bit
        out[b_idx] = byte
    return bytes(out)


# ---------------------------------------------------------------------------
# 7. Trivium (80-bit key, 80-bit IV, 288-bit state)
# ---------------------------------------------------------------------------
def _trivium_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = _fit_key(key, 10)
    iv = iv[:10].ljust(10, b"\x00")
    s = [0] * 288
    for i in range(80):
        s[i] = (key[i // 8] >> (i % 8)) & 1
        s[93 + i] = (iv[i // 8] >> (i % 8)) & 1
    s[285] = s[286] = s[287] = 1

    def clock() -> int:
        t1 = s[65] ^ s[92]
        t2 = s[161] ^ s[176]
        t3 = s[242] ^ s[287]
        z = t1 ^ t2 ^ t3
        nt1 = t1 ^ (s[90] & s[91]) ^ s[170]
        nt2 = t2 ^ (s[174] & s[175]) ^ s[263]
        nt3 = t3 ^ (s[285] & s[286]) ^ s[68]
        s[1:93] = s[0:92]
        s[0] = nt3
        s[94:177] = s[93:176]
        s[93] = nt1
        s[178:288] = s[177:287]
        s[177] = nt2
        return z

    for _ in range(1152):
        clock()

    out = bytearray(nbytes)
    for idx in range(nbytes):
        val = 0
        for b in range(8):
            val |= clock() << b
        out[idx] = val
    return bytes(out)


# ---------------------------------------------------------------------------
# 8. MICKEY-128 (128-bit key, 128-bit IV — two 160-bit registers R and S)
# ---------------------------------------------------------------------------
_MICKEY_RTAPS = {0,1,3,4,5,6,9,12,13,16,19,20,21,22,25,28,37,38,41,42,45,46,50,52,54,56,58,60,61,63,64,65,66,67,71,72,79,80,81,82,87,88,89,90,91,92,94,95,96,97,98,99,100,101,103,104,106,107,108,110,112,113,114,116,118,120,121,123,125,127,129,130,131,132,135,137,138,140,141,143,144,146,147,149,150,152,155,156,158,159}
_MICKEY_COMP0 = {i: (1 if i in {4,5,7,11,13,14,15,17,19,20,21,25,27,28,29,33,34,37,42,43,45,46,47,48,53,54,55,58,59,60,64,67,69,70,71,73,74,77,78,80,82,83,84,85,87,89,90,94,95,98,99,102,103,104,105,107,110,111,113,115,118,122,123,124,125,128,129,131,133,134,137,139,141,143,144,145,146,147,151,152,153,154,157} else 0) for i in range(160)}
_MICKEY_COMP1 = {i: (1 if i in {1,2,4,7,8,9,10,12,15,17,18,22,23,24,25,29,30,32,33,34,37,39,40,41,45,48,50,51,55,56,57,59,61,62,64,66,67,68,69,71,72,75,78,79,80,82,84,85,86,88,91,92,93,95,97,100,101,105,106,107,108,109,112,115,116,117,120,122,123,125,127,128,129,130,131,133,134,137,138,139,140,141,142,143,147,150,152,155,156,158} else 0) for i in range(160)}
_MICKEY_FB0 = {i: (1 if i in {0,1,2,3,4,6,8,10,12,14,15,17,18,19,20,22,23,25,26,28,31,32,34,35,36,37,39,40,42,43,45,48,51,54,56,57,58,60,61,62,63,65,67,68,70,73,74,77,78,80,82,84,87,89,90,93,95,96,97,98,99,102,103,104,106,107,108,110,113,115,117,118,120,121,123,124,126,127,129,130,132,134,135,137,139,142,143,145,147,148,150,152,153,155,156,158,159} else 0) for i in range(160)}
_MICKEY_FB1 = {i: (1 if i in {0,2,5,7,9,11,13,15,17,19,21,22,24,25,26,28,29,31,32,33,36,38,40,41,42,44,47,49,52,55,58,60,61,62,64,65,66,68,70,72,73,75,78,79,82,84,86,88,91,93,94,97,99,101,102,104,106,108,109,111,114,116,118,120,122,124,126,128,130,132,133,136,138,140,141,144,146,148,150,152,154,156,157,158,159} else 0) for i in range(160)}


def _mickey128_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    key = _fit_key(key, 16)
    iv = iv[:16].ljust(16, b"\x00")
    R = [0] * 160
    S = [0] * 160

    def clock_r(inp: int, ctrl: int) -> None:
        fb = R[159] ^ inp
        old = R[:]
        R[0] = 0
        for i in range(1, 160):
            R[i] = old[i - 1]
        if fb:
            for idx in _MICKEY_RTAPS:
                R[idx] ^= 1
        if ctrl:
            for i in range(160):
                R[i] ^= old[i]

    def clock_s(inp: int, ctrl: int) -> None:
        fb = S[159] ^ inp
        old = S[:]
        S[0] = 0
        for i in range(1, 160):
            s_hat = old[i - 1] ^ ((old[i] ^ _MICKEY_COMP0[i]) & (old[i + 1] ^ _MICKEY_COMP1[i]) if i < 159 else 0)
            S[i] = s_hat
        if fb:
            fb_tbl = _MICKEY_FB1 if ctrl else _MICKEY_FB0
            for i in range(160):
                S[i] ^= fb_tbl[i]

    def clock_kg(mixing: int, inp: int) -> int:
        z = R[0] ^ S[0]
        ctrl_r = S[54] ^ R[106]
        ctrl_s = R[53] ^ S[106]
        in_r = (inp ^ S[80]) if mixing else inp
        clock_r(in_r, ctrl_r)
        clock_s(inp, ctrl_s)
        return z

    for i in range(128):
        clock_kg(1, (iv[i // 8] >> (7 - (i % 8))) & 1)
    for i in range(128):
        clock_kg(1, (key[i // 8] >> (7 - (i % 8))) & 1)
    for _ in range(160):
        clock_kg(1, 0)

    out = bytearray(nbytes)
    for idx in range(nbytes):
        byte = 0
        for b in range(7, -1, -1):
            byte |= clock_kg(0, 0) << b
        out[idx] = byte
    return bytes(out)


# ---------------------------------------------------------------------------
# 9. Sosemanuk (eSTREAM Portfolio — Serpent24 + 10-word LFSR + FSM)
# ---------------------------------------------------------------------------
_SOSE_MUL_ALPHA = 0xA9A9A9A9


def _sosemanuk_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    # Use Serpent24 key setup + 10-word LFSR over GF(2^32) + 2-word FSM
    from core.block_ciphers_pure import _SERPENT_SBOX, _serpent_apply_sbox, _serpent_lt

    key = _fit_key(key, 16)
    iv = iv[:16].ljust(16, b"\x00")

    padded = key + b"\x01" + b"\x00" * (31 - len(key))
    w = list(struct.unpack("<8I", padded))
    phi = 0x9E3779B9
    for i in range(8, 108):
        val = w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ phi ^ (i - 8)
        w.append(_rotl32(val & M32, 11))
    pre = w[8:]
    rk = [_serpent_apply_sbox(pre[4 * i : 4 * i + 4], _SERPENT_SBOX[(3 - i) % 8]) for i in range(25)]

    state = list(struct.unpack("<4I", iv))
    r12 = r18 = None
    for i in range(24):
        state = [state[j] ^ rk[i][j] for j in range(4)]
        state = _serpent_apply_sbox(state, _SERPENT_SBOX[i % 8])
        state = _serpent_lt(state)
        if i == 11:
            r12 = state[:]
        elif i == 17:
            r18 = state[:]
    r24 = [state[j] ^ rk[24][j] for j in range(4)]

    # Initialize 10-word LFSR and 2-word FSM from r12, r18, r24
    s = [
        r24[0], r24[1], r24[2], r24[3],
        r18[0], r18[1], r18[3], r18[2] ^ 1,
        r12[0], r12[1],
    ]
    R1 = r12[2]
    R2 = r12[3]

    def mul_a(x: int) -> int:
        return (((x << 8) & M32) ^ (((x >> 24) * 0x1B) & M32))

    def div_a(x: int) -> int:
        return ((x >> 8) ^ (((x & 0xFF) * 0x8D) << 24)) & M32

    out = bytearray()
    blocks = (nbytes + 15) // 16
    for _ in range(blocks):
        f_words = []
        s_old = []
        for _step in range(4):
            mux = s[2] if (R1 & 1) else s[9]
            new_r1 = (R2 + mux) & M32
            new_r2 = _rotl32((R1 * 0x54655307) & M32, 7)
            f = ((s[9] + new_r1) & M32) ^ new_r2
            R1, R2 = new_r1, new_r2
            s_next = (s[9] ^ div_a(s[0]) ^ mul_a(s[3])) & M32
            s_old.append(s[0])
            s = s[1:] + [s_next]
            f_words.append(f)
        # Serpent2 output transformation on 4 f words XORed with 4 s_old words
        serp_out = _serpent_apply_sbox(f_words, _SERPENT_SBOX[2])
        for i in range(4):
            out.extend(struct.pack("<I", (serp_out[i] ^ s_old[i]) & M32))
    return bytes(out[:nbytes])


# ---------------------------------------------------------------------------
# Unified Stream Cipher Wrappers
# ---------------------------------------------------------------------------
def _make_iv_stream_pair(ks_fn: Callable[[bytes, bytes, int], bytes], iv_len: int):
    def enc(plaintext: bytes, key: bytes, **opts) -> bytes:
        iv = opts.get("iv") or os.urandom(iv_len)
        ct = _xor_stream(plaintext, lambda n: ks_fn(key, iv, n))
        return ct if opts.get("omit_iv", False) else (iv + ct)

    def dec(ciphertext: bytes, key: bytes, **opts) -> bytes:
        if opts.get("omit_iv", False):
            iv = opts["iv"]
            ct = ciphertext
        else:
            if len(ciphertext) < iv_len:
                raise ValueError(f"Ciphertext too short (expected {iv_len}-byte IV)")
            iv, ct = ciphertext[:iv_len], ciphertext[iv_len:]
        return _xor_stream(ct, lambda n: ks_fn(key, iv, n))

    return enc, dec


hc128_encrypt, hc128_decrypt = _make_iv_stream_pair(_hc128_keystream, 16)
hc256_encrypt, hc256_decrypt = _make_iv_stream_pair(_hc256_keystream, 32)
rabbit_encrypt, rabbit_decrypt = _make_iv_stream_pair(_rabbit_keystream, 8)
vmpc_encrypt, vmpc_decrypt = _make_iv_stream_pair(_vmpc_keystream, 16)
grain128a_encrypt, grain128a_decrypt = _make_iv_stream_pair(_grain128a_keystream, 12)
trivium_encrypt, trivium_decrypt = _make_iv_stream_pair(_trivium_keystream, 10)
mickey128_encrypt, mickey128_decrypt = _make_iv_stream_pair(_mickey128_keystream, 16)
sosemanuk_encrypt, sosemanuk_decrypt = _make_iv_stream_pair(_sosemanuk_keystream, 16)


STREAM_CIPHERS: dict[str, dict] = {
    "RC4": {"enc": rc4_encrypt, "dec": rc4_decrypt, "key_size": 32, "iv_size": 16, "info": "ARC4 stream cipher (16B salted IV)"},
    "ChaCha20": {"enc": chacha20_encrypt, "dec": chacha20_decrypt, "key_size": 32, "iv_size": 12, "info": "IETF ChaCha20 256-bit stream cipher"},
    "Salsa20": {"enc": salsa20_encrypt, "dec": salsa20_decrypt, "key_size": 32, "iv_size": 8, "info": "Bernstein Salsa20 256-bit stream cipher"},
    "HC-128": {"enc": hc128_encrypt, "dec": hc128_decrypt, "key_size": 16, "iv_size": 16, "info": "eSTREAM HC-128 (512-word P/Q tables)"},
    "HC-256": {"enc": hc256_encrypt, "dec": hc256_decrypt, "key_size": 32, "iv_size": 32, "info": "eSTREAM HC-256 (1024-word P/Q tables)"},
    "Rabbit": {"enc": rabbit_encrypt, "dec": rabbit_decrypt, "key_size": 16, "iv_size": 8, "info": "RFC 4503 Rabbit 128-bit stream cipher"},
    "VMPC": {"enc": vmpc_encrypt, "dec": vmpc_decrypt, "key_size": 32, "iv_size": 16, "info": "VMPC permutation stream cipher"},
    "GRAIN-128a": {"enc": grain128a_encrypt, "dec": grain128a_decrypt, "key_size": 16, "iv_size": 12, "info": "Grain-128a hardware-oriented stream cipher"},
    "TRIVIUM": {"enc": trivium_encrypt, "dec": trivium_decrypt, "key_size": 10, "iv_size": 10, "info": "eSTREAM Trivium 80-bit stream cipher"},
    "MICKEY-128": {"enc": mickey128_encrypt, "dec": mickey128_decrypt, "key_size": 16, "iv_size": 16, "info": "MICKEY-128 v2 irregular-clocked stream cipher"},
    "Sosemanuk": {"enc": sosemanuk_encrypt, "dec": sosemanuk_decrypt, "key_size": 16, "iv_size": 16, "info": "eSTREAM Sosemanuk stream cipher"},
}
