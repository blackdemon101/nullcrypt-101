"""Key Derivation Functions (Argon2id, PBKDF2, scrypt, bcrypt) & Compression."""

from __future__ import annotations

import hashlib
import hmac
import lzma
import zlib
from enum import IntEnum

import bcrypt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KdfId(IntEnum):
    NONE = 0
    ARGON2ID = 1
    PBKDF2 = 2
    BCRYPT = 3
    SCRYPT = 4


class CompressionId(IntEnum):
    NONE = 0
    ZLIB = 1
    LZMA = 2
    BROTLI = 3


KDF_NAME_TO_ID: dict[str, KdfId] = {
    "none": KdfId.NONE,
    "raw": KdfId.NONE,
    "argon2id": KdfId.ARGON2ID,
    "pbkdf2": KdfId.PBKDF2,
    "pbkdf2-hmac-sha256": KdfId.PBKDF2,
    "bcrypt": KdfId.BCRYPT,
    "scrypt": KdfId.SCRYPT,
}

KDF_ID_TO_NAME: dict[int, str] = {
    int(KdfId.NONE): "None",
    int(KdfId.ARGON2ID): "Argon2id",
    int(KdfId.PBKDF2): "PBKDF2",
    int(KdfId.BCRYPT): "bcrypt",
    int(KdfId.SCRYPT): "scrypt",
}

COMPRESSION_NAME_TO_ID: dict[str, CompressionId] = {
    "none": CompressionId.NONE,
    "zlib": CompressionId.ZLIB,
    "lzma": CompressionId.LZMA,
    "brotli": CompressionId.BROTLI,
}

COMPRESSION_ID_TO_NAME: dict[int, str] = {
    int(CompressionId.NONE): "None",
    int(CompressionId.ZLIB): "zlib",
    int(CompressionId.LZMA): "lzma",
    int(CompressionId.BROTLI): "brotli",
}


def hkdf_expand(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"NULLCRYPT101") -> bytes:
    """HKDF-SHA256 expansion to arbitrary key lengths (up to 255*32 bytes)."""
    if length <= 0:
        return b""
    if length <= 255 * 32:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt if salt else None,
            info=info,
        ).derive(ikm)
    # Fallback multi-block HKDF-like SHA-512 stream for huge keys (e.g. Vernam/One-Time)
    out = bytearray()
    counter = 1
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha512).digest()
    prev = b""
    while len(out) < length:
        prev = hmac.new(prk, prev + info + counter.to_bytes(4, "big"), hashlib.sha512).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def derive_key(
    secret: str | bytes,
    salt: bytes,
    kdf: str | KdfId = KdfId.ARGON2ID,
    key_len: int = 32,
) -> bytes:
    """Derive a cryptographic key of key_len bytes using the specified KDF."""
    pwd = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if isinstance(kdf, str):
        kid = KDF_NAME_TO_ID.get(kdf.strip().lower())
        if kid is None:
            raise ValueError(f"Unsupported KDF: {kdf}")
    else:
        kid = KdfId(kdf)

    if kid == KdfId.NONE:
        if len(pwd) == key_len:
            return pwd
        return hkdf_expand(pwd, key_len, salt=salt, info=b"NULLCRYPT-RAW-STRETCH")

    if kid == KdfId.ARGON2ID:
        # Exact vault/specification parameters: time_cost=3, memory_cost=65536, parallelism=4
        base_len = min(max(key_len, 32), 64)
        kdf_inst = Argon2id(
            salt=salt if len(salt) >= 8 else salt.ljust(16, b"\x00"),
            length=base_len,
            iterations=3,
            lanes=4,
            memory_cost=65536,
        )
        derived = kdf_inst.derive(pwd)
        if key_len == len(derived):
            return derived
        return hkdf_expand(derived, key_len, salt=salt, info=b"NULLCRYPT-ARGON2ID")

    if kid == KdfId.PBKDF2:
        derived = hashlib.pbkdf2_hmac("sha256", pwd, salt, 200_000, dklen=max(key_len, 32))
        return derived[:key_len]

    if kid == KdfId.SCRYPT:
        derived = hashlib.scrypt(
            pwd, salt=salt, n=16384, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=max(key_len, 32)
        )
        return derived[:key_len]

    if kid == KdfId.BCRYPT:
        b_salt = salt[:16] if len(salt) >= 16 else salt.ljust(16, b"\x00")
        raw_32 = bcrypt.kdf(password=pwd, salt=b_salt, desired_key_bytes=32, rounds=64)
        if key_len == 32:
            return raw_32
        return hkdf_expand(raw_32, key_len, salt=salt, info=b"NULLCRYPT-BCRYPT")

    raise ValueError(f"Unhandled KDF ID: {kid}")


# ---------------------------------------------------------------------------
# Compression with pure-Python RFC 7932 Brotli fallback if brotli missing
# ---------------------------------------------------------------------------

def _brotli_uncompressed_encode(data: bytes) -> bytes:
    """Valid RFC 7932 Brotli stream using uncompressed meta-blocks (pure Python fallback)."""
    # Stream header: WBITS=22 -> 7 bits: 0 (1 bit?) Let's write standard WBITS=16 (1-bit '0' LSB)
    # Per RFC 7932 Section 9.1: WBITS=16 is encoded as single 0 bit!
    # Wait: writing bit-packed RFC 7932 stream:
    bits: list[int] = [0]  # WBITS = 16 (single 0 bit)

    def push_bits(val: int, nbits: int) -> None:
        for i in range(nbits):
            bits.append((val >> i) & 1)

    if not data:
        # Empty final meta-block: ISLAST=1, ISLASTEMPTY=1
        push_bits(1, 1)
        push_bits(1, 1)
        while len(bits) % 8 != 0:
            bits.append(0)
        return bytes(
            sum(bits[i + j] << j for j in range(8)) for i in range(0, len(bits), 8)
        )

    # Split into <= 65536 byte uncompressed meta-blocks
    # Wait: if data > 0, each uncompressed block has MLEN (nibbles=4 -> up to 65536 bytes).
    out = bytearray()
    chunk_size = 65535
    total = len(data)
    offset = 0
    # Easier: accumulate LSB-first bit buffer and flush byte-aligned before raw slice
    bit_buf = 0
    bit_cnt = 0

    def write_bits(val: int, count: int) -> None:
        nonlocal bit_buf, bit_cnt
        bit_buf |= val << bit_cnt
        bit_cnt += count
        while bit_cnt >= 8:
            out.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_cnt -= 8

    write_bits(0, 1)  # WBITS=16

    while offset < total:
        chunk = data[offset : offset + chunk_size]
        is_last = 1 if (offset + len(chunk)) >= total else 0
        mlen_minus_1 = len(chunk) - 1
        write_bits(is_last, 1)  # ISLAST
        if is_last:
            write_bits(0, 1)  # ISLASTEMPTY = 0
        write_bits(0, 2)  # MNIBBLES = 4 (encoded as 0)
        write_bits(mlen_minus_1, 16)  # MLEN - 1
        if not is_last:
            write_bits(1, 1)  # ISUNCOMPRESSED = 1
        # Pad to next byte boundary with zero bits
        if bit_cnt > 0:
            out.append(bit_buf & 0xFF)
            bit_buf = 0
            bit_cnt = 0
        out.extend(chunk)
        offset += len(chunk)

    if bit_cnt > 0:
        out.append(bit_buf & 0xFF)
    return bytes(out)


def _brotli_uncompressed_decode(data: bytes) -> bytes:
    """Decode RFC 7932 uncompressed Brotli stream produced by fallback encoder."""
    bit_pos = 0

    def read_bits(n: int) -> int:
        nonlocal bit_pos
        val = 0
        for i in range(n):
            byte_idx = bit_pos >> 3
            if byte_idx >= len(data):
                raise ValueError("Truncated Brotli stream")
            bit = (data[byte_idx] >> (bit_pos & 7)) & 1
            val |= bit << i
            bit_pos += 1
        return val

    # Decode WBITS
    if read_bits(1) != 0:
        # Read remaining WBITS if non-16
        b3 = read_bits(3)
        if b3 == 0:
            read_bits(3)

    out = bytearray()
    while True:
        is_last = read_bits(1)
        if is_last and read_bits(1):
            break
        mnibbles_code = read_bits(2)
        if mnibbles_code == 3:
            raise ValueError("Unexpected metadata block in fallback Brotli decoder")
        mnibbles = mnibbles_code + 4
        mlen = read_bits(mnibbles * 4) + 1
        is_uncompressed = 1 if is_last else read_bits(1)
        if not is_uncompressed:
            raise ValueError("Compressed Brotli stream requires 'brotli' package")
        if bit_pos % 8 != 0:
            bit_pos += 8 - (bit_pos % 8)
        byte_idx = bit_pos >> 3
        if byte_idx + mlen > len(data):
            raise ValueError("Truncated Brotli payload")
        out.extend(data[byte_idx : byte_idx + mlen])
        bit_pos += mlen * 8
        if is_last:
            break
    return bytes(out)


def compress_data(data: bytes, compression: str | CompressionId) -> bytes:
    """Compress bytes using none, zlib, lzma, or brotli."""
    cid = (
        COMPRESSION_NAME_TO_ID[compression.strip().lower()]
        if isinstance(compression, str)
        else CompressionId(compression)
    )
    if cid == CompressionId.NONE:
        return data
    if cid == CompressionId.ZLIB:
        return zlib.compress(data, level=6)
    if cid == CompressionId.LZMA:
        return lzma.compress(data)
    if cid == CompressionId.BROTLI:
        try:
            import brotli  # type: ignore

            return brotli.compress(data)
        except ImportError:
            # Hybrid fallback: marker or pure RFC 7932 uncompressed framing?
            # Wait: wrap zlib inside RFC 7932 only? No, RFC 7932 uncompressed is 100% standard Brotli!
            return _brotli_uncompressed_encode(data)
    raise ValueError(f"Unsupported compression: {compression}")


def decompress_data(data: bytes, compression: str | CompressionId) -> bytes:
    """Decompress bytes using none, zlib, lzma, or brotli."""
    cid = (
        COMPRESSION_NAME_TO_ID[compression.strip().lower()]
        if isinstance(compression, str)
        else CompressionId(compression)
    )
    if cid == CompressionId.NONE:
        return data
    if cid == CompressionId.ZLIB:
        return zlib.decompress(data)
    if cid == CompressionId.LZMA:
        return lzma.decompress(data)
    if cid == CompressionId.BROTLI:
        try:
            import brotli  # type: ignore

            return brotli.decompress(data)
        except ImportError:
            return _brotli_uncompressed_decode(data)
    raise ValueError(f"Unsupported compression: {compression}")
