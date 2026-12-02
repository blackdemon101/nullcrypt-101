"""Full Symmetric, Stream, XOR & Custom Cipher Registry for NULLCRYPT 101.
Every algorithm exposes: encrypt(plaintext: bytes, key: bytes, **opts) -> bytes
and decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from typing import Callable

from Crypto.Cipher import AES, ARC2, Blowfish, CAST, ChaCha20_Poly1305, DES, DES3
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.decrepit.ciphers import algorithms as dec_alg
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from core.block_ciphers_pure import (
    ARIACipher,
    CAST256Cipher,
    GOST28147Cipher,
    PRESENTCipher,
    RC5Cipher,
    RC6Cipher,
    SerpentCipher,
    SIMONCipher,
    SkipjackCipher,
    SPECKCipher,
    TEACipher,
    ThreefishCipher,
    TwofishCipher,
    XTEACipher,
    cbc_decrypt,
    cbc_encrypt,
    ecb_decrypt,
    ecb_encrypt,
)
from core.kdf import KDF_NAME_TO_ID, KdfId, derive_key
from core.stream import STREAM_CIPHERS


@dataclass(frozen=True)
class AlgorithmSpec:
    algo_id: int
    name: str
    category: str  # "Symmetric", "Stream", "XOR", "Custom", "Asymmetric"
    key_size: int  # canonical key bytes
    iv_size: int   # IV/nonce bytes stored/expected
    block_size: int
    description: str
    encrypt_fn: Callable[..., bytes]
    decrypt_fn: Callable[..., bytes]


def _fit_key(key: bytes, target_len: int) -> bytes:
    if len(key) == target_len:
        return key
    return hashlib.shake_256(key).digest(target_len)


def _fit_3des_key(key: bytes) -> bytes:
    k = _fit_key(key, 24)
    try:
        adjusted = DES3.adjust_key_parity(k)
        DES3.new(adjusted, DES3.MODE_ECB)
        return adjusted
    except ValueError:
        return DES3.adjust_key_parity(hashlib.sha256(b"3DES-SAFE:" + key).digest()[:24])


def _resolve_raw_or_kdf_encrypt(key: bytes | str, key_len: int, opts: dict) -> tuple[bytes, bytes]:
    """Return (derived_key, prefix_salt_bytes). If no KDF, prefix is empty."""
    kdf_opt = opts.get("kdf", "none")
    k_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if kdf_opt and str(kdf_opt).lower() not in ("none", "raw"):
        salt = opts.get("kdf_salt") or os.urandom(16)
        dk = derive_key(k_bytes, salt, kdf_opt, key_len)
        kid = int(KDF_NAME_TO_ID[str(kdf_opt).lower()])
        prefix = b"" if opts.get("omit_kdf_header", False) else (bytes([kid]) + salt)
        return dk, prefix
    return _fit_key(k_bytes, key_len), b""


def _resolve_raw_or_kdf_decrypt(data: bytes, key: bytes | str, key_len: int, opts: dict) -> tuple[bytes, bytes]:
    kdf_opt = opts.get("kdf", "none")
    k_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if kdf_opt and str(kdf_opt).lower() not in ("none", "raw"):
        if opts.get("omit_kdf_header", False):
            salt = opts["kdf_salt"]
            return derive_key(k_bytes, salt, kdf_opt, key_len), data
        if len(data) < 17:
            raise ValueError("Ciphertext missing KDF header")
        kid = KdfId(data[0])
        salt = data[1:17]
        return derive_key(k_bytes, salt, kid, key_len), data[17:]
    return _fit_key(k_bytes, key_len), data


# ---------------------------------------------------------------------------
# AES (128 / 192 / 256 x 10 modes)
# ---------------------------------------------------------------------------
def _make_aes(key_bits: int, mode_name: str):
    key_len = key_bits // 8

    def enc(plaintext: bytes, key: bytes, **opts) -> bytes:
        actual_key_len = key_len * 2 if mode_name == "SIV" else key_len
        dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, actual_key_len, opts)
        omit_iv = opts.get("omit_iv", False)

        if mode_name == "ECB":
            ct = AES.new(dk, AES.MODE_ECB).encrypt(pad(plaintext, 16))
            return kdf_prefix + ct

        if mode_name in ("CBC", "CFB", "OFB"):
            iv = opts.get("iv") or os.urandom(16)
            m = {"CBC": AES.MODE_CBC, "CFB": AES.MODE_CFB, "OFB": AES.MODE_OFB}[mode_name]
            data_in = pad(plaintext, 16) if mode_name == "CBC" else plaintext
            ct = AES.new(dk, m, iv=iv).encrypt(data_in)
            return kdf_prefix + (ct if omit_iv else iv + ct)

        if mode_name == "CTR":
            nonce = opts.get("iv") or os.urandom(8)
            ct = AES.new(dk, AES.MODE_CTR, nonce=nonce[:8]).encrypt(plaintext)
            return kdf_prefix + (ct if omit_iv else nonce[:8] + ct)

        if mode_name == "GCM":
            nonce = opts.get("iv") or os.urandom(12)
            c = AES.new(dk, AES.MODE_GCM, nonce=nonce)
            ct, tag = c.encrypt_and_digest(plaintext)
            return kdf_prefix + (tag + ct if omit_iv else nonce + tag + ct)

        if mode_name == "CCM":
            nonce = opts.get("iv") or os.urandom(11)
            c = AES.new(dk, AES.MODE_CCM, nonce=nonce[:11], mac_len=16)
            ct, tag = c.encrypt_and_digest(plaintext)
            return kdf_prefix + (tag + ct if omit_iv else nonce[:11] + tag + ct)

        if mode_name == "EAX":
            nonce = opts.get("iv") or os.urandom(16)
            c = AES.new(dk, AES.MODE_EAX, nonce=nonce)
            ct, tag = c.encrypt_and_digest(plaintext)
            return kdf_prefix + (tag + ct if omit_iv else nonce + tag + ct)

        if mode_name == "SIV":
            nonce = opts.get("iv") or os.urandom(16)
            c = AES.new(dk, AES.MODE_SIV, nonce=nonce)
            ct, tag = c.encrypt_and_digest(plaintext)
            return kdf_prefix + (tag + ct if omit_iv else nonce + tag + ct)

        if mode_name == "OCB":
            nonce = opts.get("iv") or os.urandom(15)
            c = AES.new(dk, AES.MODE_OCB, nonce=nonce[:15])
            ct, tag = c.encrypt_and_digest(plaintext)
            return kdf_prefix + (tag + ct if omit_iv else nonce[:15] + tag + ct)

        raise ValueError(f"Unsupported AES mode: {mode_name}")

    def dec(ciphertext: bytes, key: bytes, **opts) -> bytes:
        actual_key_len = key_len * 2 if mode_name == "SIV" else key_len
        dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, actual_key_len, opts)
        omit_iv = opts.get("omit_iv", False)

        if mode_name == "ECB":
            return unpad(AES.new(dk, AES.MODE_ECB).decrypt(payload), 16)

        if mode_name in ("CBC", "CFB", "OFB"):
            if omit_iv:
                iv, ct = opts["iv"], payload
            else:
                iv, ct = payload[:16], payload[16:]
            m = {"CBC": AES.MODE_CBC, "CFB": AES.MODE_CFB, "OFB": AES.MODE_OFB}[mode_name]
            pt = AES.new(dk, m, iv=iv).decrypt(ct)
            return unpad(pt, 16) if mode_name == "CBC" else pt

        if mode_name == "CTR":
            if omit_iv:
                nonce, ct = opts["iv"][:8], payload
            else:
                nonce, ct = payload[:8], payload[8:]
            return AES.new(dk, AES.MODE_CTR, nonce=nonce).decrypt(ct)

        iv_sizes = {"GCM": 12, "CCM": 11, "EAX": 16, "SIV": 16, "OCB": 15}
        modes_map = {
            "GCM": AES.MODE_GCM,
            "CCM": AES.MODE_CCM,
            "EAX": AES.MODE_EAX,
            "SIV": AES.MODE_SIV,
            "OCB": AES.MODE_OCB,
        }
        iv_len = iv_sizes[mode_name]
        if omit_iv:
            nonce = opts["iv"][:iv_len]
            tag, ct = payload[:16], payload[16:]
        else:
            nonce = payload[:iv_len]
            tag, ct = payload[iv_len : iv_len + 16], payload[iv_len + 16 :]
        kwargs = {"mac_len": 16} if mode_name == "CCM" else {}
        return AES.new(dk, modes_map[mode_name], nonce=nonce, **kwargs).decrypt_and_verify(ct, tag)

    iv_sizes_map = {
        "ECB": 0, "CBC": 16, "CFB": 16, "OFB": 16, "CTR": 8,
        "GCM": 12, "CCM": 11, "EAX": 16, "SIV": 16, "OCB": 15,
    }
    return enc, dec, (key_len * 2 if mode_name == "SIV" else key_len), iv_sizes_map[mode_name]


# ---------------------------------------------------------------------------
# ChaCha20-Poly1305 & XChaCha20-Poly1305
# ---------------------------------------------------------------------------
def _make_chacha_poly(nonce_len: int):
    def enc(plaintext: bytes, key: bytes, **opts) -> bytes:
        dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, 32, opts)
        nonce = opts.get("iv") or os.urandom(nonce_len)
        c = ChaCha20_Poly1305.new(key=dk, nonce=nonce[:nonce_len])
        ct, tag = c.encrypt_and_digest(plaintext)
        body = (tag + ct) if opts.get("omit_iv", False) else (nonce[:nonce_len] + tag + ct)
        return kdf_prefix + body

    def dec(ciphertext: bytes, key: bytes, **opts) -> bytes:
        dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, 32, opts)
        if opts.get("omit_iv", False):
            nonce = opts["iv"][:nonce_len]
            tag, ct = payload[:16], payload[16:]
        else:
            nonce = payload[:nonce_len]
            tag, ct = payload[nonce_len : nonce_len + 16], payload[nonce_len + 16 :]
        return ChaCha20_Poly1305.new(key=dk, nonce=nonce).decrypt_and_verify(ct, tag)

    return enc, dec


# ---------------------------------------------------------------------------
# PyCryptodome Block Ciphers (Blowfish, CAST-128, 3DES, DES, RC2)
# ---------------------------------------------------------------------------
def _make_pyc_cipher(cipher_mod, mode_name: str, key_len: int, bs: int, key_fixer=None):
    def enc(plaintext: bytes, key: bytes, **opts) -> bytes:
        dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, key_len, opts)
        if key_fixer:
            dk = key_fixer(dk)
        omit_iv = opts.get("omit_iv", False)
        if mode_name == "ECB":
            ct = cipher_mod.new(dk, cipher_mod.MODE_ECB).encrypt(pad(plaintext, bs))
            return kdf_prefix + ct
        iv = opts.get("iv") or os.urandom(bs)
        m = {
            "CBC": cipher_mod.MODE_CBC,
            "CFB": cipher_mod.MODE_CFB,
            "OFB": cipher_mod.MODE_OFB,
        }[mode_name]
        data_in = pad(plaintext, bs) if mode_name == "CBC" else plaintext
        ct = cipher_mod.new(dk, m, iv=iv[:bs]).encrypt(data_in)
        return kdf_prefix + (ct if omit_iv else iv[:bs] + ct)

    def dec(ciphertext: bytes, key: bytes, **opts) -> bytes:
        dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, key_len, opts)
        if key_fixer:
            dk = key_fixer(dk)
        omit_iv = opts.get("omit_iv", False)
        if mode_name == "ECB":
            return unpad(cipher_mod.new(dk, cipher_mod.MODE_ECB).decrypt(payload), bs)
        if omit_iv:
            iv, ct = opts["iv"][:bs], payload
        else:
            iv, ct = payload[:bs], payload[bs:]
        m = {
            "CBC": cipher_mod.MODE_CBC,
            "CFB": cipher_mod.MODE_CFB,
            "OFB": cipher_mod.MODE_OFB,
        }[mode_name]
        pt = cipher_mod.new(dk, m, iv=iv).decrypt(ct)
        return unpad(pt, bs) if mode_name == "CBC" else pt

    return enc, dec


# ---------------------------------------------------------------------------
# Cryptography library block ciphers (Camellia, IDEA, SEED, SM4)
# ---------------------------------------------------------------------------
def _make_cryptography_cbc(alg_cls, key_len: int, bs: int):
    def enc(plaintext: bytes, key: bytes, **opts) -> bytes:
        dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, key_len, opts)
        iv = opts.get("iv") or os.urandom(bs)
        c = Cipher(alg_cls(dk), modes.CBC(iv[:bs])).encryptor()
        ct = c.update(pad(plaintext, bs)) + c.finalize()
        return kdf_prefix + (ct if opts.get("omit_iv", False) else iv[:bs] + ct)

    def dec(ciphertext: bytes, key: bytes, **opts) -> bytes:
        dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, key_len, opts)
        if opts.get("omit_iv", False):
            iv, ct = opts["iv"][:bs], payload
        else:
            iv, ct = payload[:bs], payload[bs:]
        d = Cipher(alg_cls(dk), modes.CBC(iv)).decryptor()
        pt = d.update(ct) + d.finalize()
        return unpad(pt, bs)

    return enc, dec


# ---------------------------------------------------------------------------
# Pure-Python Block Cipher Wrapper (CBC / ECB)
# ---------------------------------------------------------------------------
def _make_pure_block(cls, mode_name: str, key_len: int, bs: int, **cls_kwargs):
    def enc(plaintext: bytes, key: bytes, **opts) -> bytes:
        dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, key_len, opts)
        c_obj = cls(dk, **cls_kwargs)
        if mode_name == "ECB":
            return kdf_prefix + ecb_encrypt(c_obj, plaintext)
        iv = opts.get("iv") or os.urandom(bs)
        ct = cbc_encrypt(c_obj, plaintext, iv[:bs])
        return kdf_prefix + (ct if opts.get("omit_iv", False) else iv[:bs] + ct)

    def dec(ciphertext: bytes, key: bytes, **opts) -> bytes:
        dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, key_len, opts)
        c_obj = cls(dk, **cls_kwargs)
        if mode_name == "ECB":
            return ecb_decrypt(c_obj, payload)
        if opts.get("omit_iv", False):
            iv, ct = opts["iv"][:bs], payload
        else:
            iv, ct = payload[:bs], payload[bs:]
        return cbc_decrypt(c_obj, ct, iv)

    return enc, dec


# ---------------------------------------------------------------------------
# XOR Variants
# ---------------------------------------------------------------------------
def xor_single_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    k_byte = (key[0] if key else 0xAA) & 0xFF
    return bytes(b ^ k_byte for b in plaintext)


def xor_single_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    return xor_single_encrypt(ciphertext, key, **opts)


def xor_rolling_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    if not key:
        raise ValueError("XOR rolling key cannot be empty")
    klen = len(key)
    return bytes(plaintext[i] ^ key[i % klen] for i in range(len(plaintext)))


def xor_rolling_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    return xor_rolling_encrypt(ciphertext, key, **opts)


def _prng_xor_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(key + nonce + ctr.to_bytes(8, "little")).digest())
        ctr += 1
    return bytes(out[:length])


def xor_prng_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, 32, opts)
    nonce = opts.get("iv") or os.urandom(16)
    ks = _prng_xor_stream(dk, nonce[:16], len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    return kdf_prefix + (ct if opts.get("omit_iv", False) else nonce[:16] + ct)


def xor_prng_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, 32, opts)
    if opts.get("omit_iv", False):
        nonce, ct = opts["iv"][:16], payload
    else:
        nonce, ct = payload[:16], payload[16:]
    ks = _prng_xor_stream(dk, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks))


def vernam_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    if not key:
        raise ValueError("Vernam OTP key cannot be empty")
    if len(key) < len(plaintext):
        # Deterministically expand OTP if short via SHAKE-256 unless strict OTP requested
        if opts.get("strict_otp", False):
            raise ValueError("Strict Vernam OTP requires key length >= plaintext length")
        pad_key = hashlib.shake_256(key).digest(len(plaintext))
    else:
        pad_key = key[: len(plaintext)]
    return bytes(a ^ b for a, b in zip(plaintext, pad_key))


def vernam_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    return vernam_encrypt(ciphertext, key, **opts)


# ---------------------------------------------------------------------------
# Custom / Novelty Ciphers (Documented)
# ---------------------------------------------------------------------------
def _chaos_sbox_and_stream(key: bytes, iv: bytes, nbytes: int) -> tuple[list[int], list[int], bytes]:
    seed_digest = hashlib.sha512(b"NULLCRYPT-CHAOS-V1|" + key + iv).digest()
    x_int = int.from_bytes(seed_digest[:8], "big")
    r_int = int.from_bytes(seed_digest[8:16], "big")
    # Logistic map parameters: x in (0.1, 0.9), r in [3.9991, 3.999999]
    x = 0.1 + 0.8 * (x_int / (1 << 64))
    r = 3.9991 + 0.000899 * (r_int / (1 << 64))

    # Build key-dependent 256-byte bijective S-box via Fisher-Yates seeded by SHA-256 CTR
    sbox = list(range(256))
    prng = hashlib.shake_256(seed_digest[16:]).digest(512)
    for i in range(255, 0, -1):
        j = int.from_bytes(prng[2 * (255 - i) : 2 * (255 - i) + 2], "big") % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i

    # Discard 128 warmup chaos iterations
    for _ in range(128):
        x = r * x * (1.0 - x)

    # Generate chaotic keystream mixed with SHA-256 counter bytes
    stream = bytearray(nbytes)
    ctr_block = b""
    ctr_idx = 0
    for i in range(nbytes):
        if i % 32 == 0:
            ctr_block = hashlib.sha256(seed_digest[32:] + ctr_idx.to_bytes(8, "little")).digest()
            ctr_idx += 1
        x = r * x * (1.0 - x)
        chaos_byte = int((x * 1e12) % 256)
        stream[i] = chaos_byte ^ ctr_block[i % 32]
    return sbox, inv_sbox, bytes(stream)


def _chaos_perm(seed: bytes, block_len: int) -> list[int]:
    perm = list(range(block_len))
    rnd = hashlib.shake_256(b"PERM|" + seed).digest(block_len * 2)
    for i in range(block_len - 1, 0, -1):
        j = int.from_bytes(rnd[2 * (block_len - 1 - i) : 2 * (block_len - 1 - i) + 2], "big") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm


def nullcrypt_chaos_encrypt(plaintext: bytes, key: bytes, **opts) -> bytes:
    """NULLCRYPT-CHAOS: Logistic map chaotic keystream + S-box substitution + Fisher-Yates block shuffle."""
    dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, 32, opts)
    iv = opts.get("iv") or os.urandom(16)
    n = len(plaintext)
    sbox, _, stream = _chaos_sbox_and_stream(dk, iv[:16], n)
    out = bytearray()
    chunk_sz = 256
    prev = iv[0]
    for off in range(0, n, chunk_sz):
        blk = plaintext[off : off + chunk_sz]
        blen = len(blk)
        perm = _chaos_perm(dk + iv[:16] + off.to_bytes(4, "little"), blen)
        # Substitute + stream XOR + feedback chaining, then Fisher-Yates permute
        sub = bytearray(blen)
        for i in range(blen):
            val = sbox[blk[i]] ^ stream[off + i] ^ prev
            sub[i] = val
            prev = val
        shuffled = bytes(sub[perm[i]] for i in range(blen))
        out.extend(shuffled)
    ct = bytes(out)
    return kdf_prefix + (ct if opts.get("omit_iv", False) else iv[:16] + ct)


def nullcrypt_chaos_decrypt(ciphertext: bytes, key: bytes, **opts) -> bytes:
    dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, 32, opts)
    if opts.get("omit_iv", False):
        iv, ct = opts["iv"][:16], payload
    else:
        iv, ct = payload[:16], payload[16:]
    n = len(ct)
    _, inv_sbox, stream = _chaos_sbox_and_stream(dk, iv, n)
    out = bytearray()
    chunk_sz = 256
    prev = iv[0]
    for off in range(0, n, chunk_sz):
        blk = ct[off : off + chunk_sz]
        blen = len(blk)
        perm = _chaos_perm(dk + iv + off.to_bytes(4, "little"), blen)
        unshuffled = bytearray(blen)
        for i in range(blen):
            unshuffled[perm[i]] = blk[i]
        for i in range(blen):
            val = unshuffled[i]
            out.append(inv_sbox[val ^ stream[off + i] ^ prev])
            prev = val
    return bytes(out)


class _NullCryptVortexBlock:
    """NULLCRYPT-VORTEX: 8-round 128-bit SPN with dynamic key-derived S-box & bit diffusion."""

    block_size = 16

    def __init__(self, key: bytes) -> None:
        seed = hashlib.sha512(b"NULLCRYPT-VORTEX-V1|" + key).digest()
        sbox = list(range(256))
        prng = hashlib.shake_256(seed).digest(1024)
        for i in range(255, 0, -1):
            j = int.from_bytes(prng[2 * (255 - i) : 2 * (255 - i) + 2], "big") % (i + 1)
            sbox[i], sbox[j] = sbox[j], sbox[i]
        inv_sbox = [0] * 256
        for i, v in enumerate(sbox):
            inv_sbox[v] = i
        self.sbox = sbox
        self.inv_sbox = inv_sbox
        rk_raw = hashlib.shake_256(b"VORTEX-RK|" + seed).digest(9 * 16)
        self.rks = [rk_raw[i * 16 : (i + 1) * 16] for i in range(9)]

    @staticmethod
    def _mix_rows_fwd(b: list[int]) -> list[int]:
        out = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = b[i], b[i + 1], b[i + 2], b[i + 3]
            tot = a0 ^ a1 ^ a2 ^ a3
            out[i] = (a0 ^ tot ^ ((a0 << 1) & 0xFF) ^ (0x1B if a0 & 0x80 else 0)) ^ (c * 17) & 0xFF
            # Wait: make strictly invertible over GF(2) / MDS or simple involutional Feistel-like mix!
            # Involutional orthogonal XOR mix: each column element XORed with sum of OTHER 3 rotated!
        # Let's use pure invertible ARX + byte permutation across 4x32-bit words!
        w0, w1, w2, w3 = struct.unpack("<4I", bytes(b))
        M32 = 0xFFFFFFFF
        w0 = (w0 + w1) & M32
        w2 = (w2 + w3) & M32
        w1 = ((w1 << 7) | (w1 >> 25)) & M32 ^ w0
        w3 = ((w3 << 11) | (w3 >> 21)) & M32 ^ w2
        w0, w2 = w2, w0
        w1 = (w1 + w2) & M32
        w3 = (w3 + w0) & M32
        return list(struct.pack("<4I", w0, w1, w2, w3))

    @staticmethod
    def _mix_rows_inv(b: list[int]) -> list[int]:
        w0, w1, w2, w3 = struct.unpack("<4I", bytes(b))
        M32 = 0xFFFFFFFF
        w3 = (w3 - w0) & M32
        w1 = (w1 - w2) & M32
        w0, w2 = w2, w0
        t3 = w3 ^ w2
        w3 = ((t3 >> 11) | (t3 << 21)) & M32
        t1 = w1 ^ w0
        w1 = ((t1 >> 7) | (t1 << 25)) & M32
        w2 = (w2 - w3) & M32
        w0 = (w0 - w1) & M32
        return list(struct.pack("<4I", w0, w1, w2, w3))

    def encrypt_block(self, block: bytes) -> bytes:
        s = list(block)
        sbox = self.sbox
        for r in range(8):
            rk = self.rks[r]
            s = [sbox[s[i] ^ rk[i]] for i in range(16)]
            # Shift-byte permutation
            s = [s[(i * 5 + 3) % 16] for i in range(16)]
            s = self._mix_rows_fwd(s)
        rk_f = self.rks[8]
        return bytes(s[i] ^ rk_f[i] for i in range(16))

    def decrypt_block(self, block: bytes) -> bytes:
        rk_f = self.rks[8]
        s = [block[i] ^ rk_f[i] for i in range(16)]
        inv_sbox = self.inv_sbox
        inv_perm = [0] * 16
        for i in range(16):
            inv_perm[(i * 5 + 3) % 16] = i
        for r in range(7, -1, -1):
            s = self._mix_rows_inv(s)
            s = [s[inv_perm[i]] for i in range(16)]
            rk = self.rks[r]
            s = [inv_sbox[s[i]] ^ rk[i] for i in range(16)]
        return bytes(s)


def _wrap_stream_with_kdf(enc_fn, dec_fn, key_len: int):
    def e(plaintext: bytes, key: bytes, **opts) -> bytes:
        dk, kdf_prefix = _resolve_raw_or_kdf_encrypt(key, key_len, opts)
        return kdf_prefix + enc_fn(plaintext, dk, **opts)

    def d(ciphertext: bytes, key: bytes, **opts) -> bytes:
        dk, payload = _resolve_raw_or_kdf_decrypt(ciphertext, key, key_len, opts)
        return dec_fn(payload, dk, **opts)

    return e, d


# ---------------------------------------------------------------------------
# Build Complete Master Registry
# ---------------------------------------------------------------------------
ALGORITHM_REGISTRY: dict[str, AlgorithmSpec] = {}
ID_TO_ALGORITHM: dict[int, AlgorithmSpec] = {}


def _reg(
    algo_id: int,
    name: str,
    category: str,
    key_size: int,
    iv_size: int,
    block_size: int,
    description: str,
    enc_fn: Callable[..., bytes],
    dec_fn: Callable[..., bytes],
) -> None:
    spec = AlgorithmSpec(
        algo_id=algo_id,
        name=name,
        category=category,
        key_size=key_size,
        iv_size=iv_size,
        block_size=block_size,
        description=description,
        encrypt_fn=enc_fn,
        decrypt_fn=dec_fn,
    )
    ALGORITHM_REGISTRY[name] = spec
    ID_TO_ALGORITHM[algo_id] = spec


_next_id = 1
for _bits in (128, 192, 256):
    for _mode in ("ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "EAX", "SIV", "OCB"):
        _e, _d, _ks, _ivs = _make_aes(_bits, _mode)
        _reg(
            _next_id,
            f"AES-{_bits}-{_mode}",
            "Symmetric",
            _ks,
            _ivs,
            16,
            f"AES {_bits}-bit in {_mode} mode",
            _e,
            _d,
        )
        _next_id += 1

# ChaCha20-Poly1305, XChaCha20-Poly1305, Salsa20
_ce, _cd = _make_chacha_poly(12)
_reg(_next_id, "ChaCha20-Poly1305", "Symmetric", 32, 12, 1, "AEAD ChaCha20-Poly1305 (256-bit key)", _ce, _cd)
_next_id += 1

_xce, _xcd = _make_chacha_poly(24)
_reg(_next_id, "XChaCha20-Poly1305", "Symmetric", 32, 24, 1, "Extended-nonce AEAD XChaCha20-Poly1305", _xce, _xcd)
_next_id += 1

_se, _sd = _wrap_stream_with_kdf(STREAM_CIPHERS["Salsa20"]["enc"], STREAM_CIPHERS["Salsa20"]["dec"], 32)
_reg(_next_id, "Salsa20", "Symmetric", 32, 8, 1, "Salsa20 256-bit cipher", _se, _sd)
_next_id += 1

# Blowfish
for _mode in ("CBC", "CFB", "OFB", "ECB"):
    _e, _d = _make_pyc_cipher(Blowfish, _mode, 32, 8)
    _reg(_next_id, f"Blowfish-{_mode}", "Symmetric", 32, 0 if _mode == "ECB" else 8, 8, f"Blowfish 256-bit {_mode}", _e, _d)
    _next_id += 1

# Twofish
for _mode in ("CBC", "ECB"):
    _e, _d = _make_pure_block(TwofishCipher, _mode, 32, 16)
    _reg(_next_id, f"Twofish-{_mode}", "Symmetric", 32, 0 if _mode == "ECB" else 16, 16, f"Twofish 256-bit {_mode}", _e, _d)
    _next_id += 1

# Serpent
for _mode in ("CBC", "ECB"):
    _e, _d = _make_pure_block(SerpentCipher, _mode, 32, 16)
    _reg(_next_id, f"Serpent-{_mode}", "Symmetric", 32, 0 if _mode == "ECB" else 16, 16, f"Serpent 256-bit 32-round {_mode}", _e, _d)
    _next_id += 1

# Camellia
for _bits in (128, 192, 256):
    _e, _d = _make_cryptography_cbc(dec_alg.Camellia, _bits // 8, 16)
    _reg(_next_id, f"Camellia-{_bits}-CBC", "Symmetric", _bits // 8, 16, 16, f"Camellia {_bits}-bit CBC", _e, _d)
    _next_id += 1

# CAST-128 & CAST-256
_e, _d = _make_pyc_cipher(CAST, "CBC", 16, 8)
_reg(_next_id, "CAST-128", "Symmetric", 16, 8, 8, "CAST-128 (CAST5) CBC", _e, _d)
_next_id += 1

_e, _d = _make_pure_block(CAST256Cipher, "CBC", 32, 16)
_reg(_next_id, "CAST-256", "Symmetric", 32, 16, 16, "CAST-256 (RFC 2612) CBC", _e, _d)
_next_id += 1

# IDEA
_e, _d = _make_cryptography_cbc(dec_alg.IDEA, 16, 8)
_reg(_next_id, "IDEA", "Symmetric", 16, 8, 8, "IDEA 128-bit CBC", _e, _d)
_next_id += 1

# 3DES
for _mode in ("CBC", "ECB"):
    _e, _d = _make_pyc_cipher(DES3, _mode, 24, 8, key_fixer=_fit_3des_key)
    _reg(_next_id, f"3DES-EDE-{_mode}", "Symmetric", 24, 0 if _mode == "ECB" else 8, 8, f"Triple DES EDE {_mode}", _e, _d)
    _next_id += 1

# RC2
for _mode in ("CBC", "ECB"):
    _e, _d = _make_pyc_cipher(ARC2, _mode, 16, 8)
    _reg(_next_id, f"RC2-{_mode}", "Symmetric", 16, 0 if _mode == "ECB" else 8, 8, f"RC2 128-bit {_mode}", _e, _d)
    _next_id += 1

# RC5 & RC6
_e, _d = _make_pure_block(RC5Cipher, "CBC", 16, 8)
_reg(_next_id, "RC5", "Symmetric", 16, 8, 8, "RC5-32/12/16 (RFC 2040) CBC", _e, _d)
_next_id += 1

_e, _d = _make_pure_block(RC6Cipher, "CBC", 16, 16)
_reg(_next_id, "RC6", "Symmetric", 16, 16, 16, "RC6-32/20/16 CBC", _e, _d)
_next_id += 1

# SEED
_e, _d = _make_cryptography_cbc(dec_alg.SEED, 16, 16)
_reg(_next_id, "SEED", "Symmetric", 16, 16, 16, "Korean SEED 128-bit CBC", _e, _d)
_next_id += 1

# ARIA
for _bits in (128, 192, 256):
    _e, _d = _make_pure_block(ARIACipher, "CBC", _bits // 8, 16, key_bits=_bits)
    _reg(_next_id, f"ARIA-{_bits}", "Symmetric", _bits // 8, 16, 16, f"Korean ARIA {_bits}-bit CBC", _e, _d)
    _next_id += 1

# SM4
_e, _d = _make_cryptography_cbc(algorithms.SM4, 16, 16)
_reg(_next_id, "SM4", "Symmetric", 16, 16, 16, "Chinese SM4 128-bit CBC", _e, _d)
_next_id += 1

# PRESENT
for _bits, _kl in ((80, 10), (128, 16)):
    _e, _d = _make_pure_block(PRESENTCipher, "CBC", _kl, 8, key_bits=_bits)
    _reg(_next_id, f"PRESENT-{_bits}", "Symmetric", _kl, 8, 8, f"Lightweight PRESENT-{_bits} CBC", _e, _d)
    _next_id += 1

# SIMON & SPECK
for _bbits, _bs in ((64, 8), (128, 16)):
    _e, _d = _make_pure_block(SIMONCipher, "CBC", 16, _bs, block_bits=_bbits)
    _reg(_next_id, f"SIMON-{_bbits}", "Symmetric", 16, _bs, _bs, f"NSA SIMON-{_bbits}/128 CBC", _e, _d)
    _next_id += 1

for _bbits, _bs in ((64, 8), (128, 16)):
    _e, _d = _make_pure_block(SPECKCipher, "CBC", 16, _bs, block_bits=_bbits)
    _reg(_next_id, f"SPECK-{_bbits}", "Symmetric", 16, _bs, _bs, f"NSA SPECK-{_bbits}/128 CBC", _e, _d)
    _next_id += 1

# XTEA & TEA
_e, _d = _make_pure_block(XTEACipher, "CBC", 16, 8)
_reg(_next_id, "XTEA", "Symmetric", 16, 8, 8, "XTEA 64-bit block CBC", _e, _d)
_next_id += 1

_e, _d = _make_pure_block(TEACipher, "CBC", 16, 8)
_reg(_next_id, "TEA", "Symmetric", 16, 8, 8, "TEA 64-bit block CBC", _e, _d)
_next_id += 1

# Threefish 256 / 512 / 1024
for _bbits in (256, 512, 1024):
    _bs = _bbits // 8
    _e, _d = _make_pure_block(ThreefishCipher, "CBC", _bs, _bs, block_bits=_bbits)
    _reg(_next_id, f"Threefish-{_bbits}", "Symmetric", _bs, _bs, _bs, f"Skein Threefish-{_bbits} CBC", _e, _d)
    _next_id += 1

# DES, SKIPJACK, GOST 28147-89
_e, _d = _make_pyc_cipher(DES, "CBC", 8, 8)
_reg(_next_id, "DES-CBC", "Symmetric", 8, 8, 8, "Legacy DES 56-bit CBC", _e, _d)
_next_id += 1

_e, _d = _make_pure_block(SkipjackCipher, "CBC", 10, 8)
_reg(_next_id, "SKIPJACK", "Symmetric", 10, 8, 8, "NSA SKIPJACK 80-bit CBC", _e, _d)
_next_id += 1

_e, _d = _make_pure_block(GOST28147Cipher, "CBC", 32, 8)
_reg(_next_id, "GOST 28147-89", "Symmetric", 32, 8, 8, "GOST 28147-89 (Magma) 256-bit CBC", _e, _d)
_next_id += 1

# Stream Ciphers (except Salsa20 already registered above)
for _sname, _sinfo in STREAM_CIPHERS.items():
    if _sname in ALGORITHM_REGISTRY:
        continue
    _e, _d = _wrap_stream_with_kdf(_sinfo["enc"], _sinfo["dec"], _sinfo["key_size"])
    _reg(
        _next_id,
        _sname,
        "Stream",
        _sinfo["key_size"],
        _sinfo["iv_size"],
        1,
        _sinfo["info"],
        _e,
        _d,
    )
    _next_id += 1

# XOR Variants
_reg(_next_id, "XOR-SingleByte", "XOR", 1, 0, 1, "Single-byte XOR mask", xor_single_encrypt, xor_single_decrypt)
_next_id += 1
_reg(_next_id, "XOR-Rolling", "XOR", 16, 0, 1, "Multi-byte rolling XOR key", xor_rolling_encrypt, xor_rolling_decrypt)
_next_id += 1
_reg(_next_id, "XOR-PRNG", "XOR", 32, 16, 1, "SHA-256 CTR PRNG stream XOR", xor_prng_encrypt, xor_prng_decrypt)
_next_id += 1
_reg(_next_id, "Vernam-OTP", "XOR", 32, 0, 1, "Vernam One-Time Pad XOR mode", vernam_encrypt, vernam_decrypt)
_next_id += 1

# Custom / Novelty
_reg(
    _next_id,
    "NULLCRYPT-CHAOS",
    "Custom",
    32,
    16,
    1,
    "Logistic Map chaotic PRNG + dynamic S-box + Fisher-Yates block permutation",
    nullcrypt_chaos_encrypt,
    nullcrypt_chaos_decrypt,
)
_next_id += 1

_e, _d = _make_pure_block(_NullCryptVortexBlock, "CBC", 32, 16)
_reg(
    _next_id,
    "NULLCRYPT-VORTEX",
    "Custom",
    32,
    16,
    16,
    "8-round 128-bit SPN with dynamic key-derived S-box & ARX diffusion",
    _e,
    _d,
)
_next_id += 1


def encrypt(algorithm: str, plaintext: bytes, key: bytes | str, **opts) -> bytes:
    """Unified symmetric/stream/XOR/custom encrypt entrypoint."""
    spec = ALGORITHM_REGISTRY.get(algorithm)
    if spec is None:
        raise KeyError(f"Unknown algorithm: {algorithm}")
    k_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    return spec.encrypt_fn(plaintext, k_bytes, **opts)


def decrypt(algorithm: str, ciphertext: bytes, key: bytes | str, **opts) -> bytes:
    """Unified symmetric/stream/XOR/custom decrypt entrypoint."""
    spec = ALGORITHM_REGISTRY.get(algorithm)
    if spec is None:
        raise KeyError(f"Unknown algorithm: {algorithm}")
    k_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    return spec.decrypt_fn(ciphertext, k_bytes, **opts)


def list_algorithms(category: str | None = None) -> list[str]:
    if category is None:
        return list(ALGORITHM_REGISTRY.keys())
    return [k for k, v in ALGORITHM_REGISTRY.items() if v.category == category]
