"""Full Hashing, MAC, KDF, Batch Hash CSV & Integrity Checker Suite."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import os
from pathlib import Path
from typing import Callable

from Crypto.Hash import MD2, MD4, MD5, Poly1305, RIPEMD160, SHA1, SHA224, SHA256, SHA384, SHA512
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from core.hash_pure import (
    argon2_pure_hash,
    blake3_digest,
    crc8,
    crc16_ccitt,
    crc64_ecma,
    fnv_hash,
    haval_digest,
    md6_digest,
    murmurhash2,
    murmurhash3_32,
    ripemd128_digest,
    ripemd256_digest,
    ripemd320_digest,
    snefru_digest,
    tiger_digest,
    whirlpool_digest,
    xxhash3_64_digest,
    xxhash32_digest,
    xxhash64_digest,
)
from core.kdf import derive_key

CHUNK_SIZE = 8 * 1024 * 1024  # 8MB chunked I/O


class _CustomHashAdapter:
    """Adapter exposing hashlib-like .update()/.digest() for non-streaming/custom hashes."""

    def __init__(self, fn: Callable[[bytes], bytes], name: str, block_size: int = 64) -> None:
        self._fn = fn
        self.name = name
        self.block_size = block_size
        self._buf = bytearray()
        self.digest_size = len(fn(b""))

    def update(self, data: bytes) -> None:
        self._buf.extend(data)

    def digest(self) -> bytes:
        return self._fn(bytes(self._buf))

    def hexdigest(self) -> str:
        return self.digest().hex()

    def copy(self) -> "_CustomHashAdapter":
        c = _CustomHashAdapter(self._fn, self.name, self.block_size)
        c._buf = bytearray(self._buf)
        return c


def _hashlib_factory(alg: str, xof_len: int | None = None):
    def make():
        return hashlib.new(alg)

    if xof_len is not None:
        def make_xof():
            h = hashlib.new(alg)

            class _XofWrap:
                def __init__(self):
                    self._h = hashlib.new(alg)
                    self.digest_size = xof_len
                    self.block_size = 136 if "256" in alg else 168

                def update(self, d: bytes) -> None:
                    self._h.update(d)

                def digest(self) -> bytes:
                    return self._h.digest(xof_len)

                def hexdigest(self) -> str:
                    return self.digest().hex()

                def copy(self):
                    w = _XofWrap()
                    w._h = self._h.copy()
                    return w

            return _XofWrap()

        return make_xof
    return make


def _pyc_factory(mod):
    def make():
        return mod.new()

    return make


HASH_REGISTRY: dict[str, Callable[[], object]] = {
    "MD2": _pyc_factory(MD2),
    "MD4": _pyc_factory(MD4),
    "MD5": _pyc_factory(MD5),
    "MD6-256": lambda: _CustomHashAdapter(lambda d: md6_digest(d, 256), "MD6-256"),
    "MD6-512": lambda: _CustomHashAdapter(lambda d: md6_digest(d, 512), "MD6-512"),
    "SHA-1": _hashlib_factory("sha1"),
    "SHA-224": _hashlib_factory("sha224"),
    "SHA-256": _hashlib_factory("sha256"),
    "SHA-384": _hashlib_factory("sha384"),
    "SHA-512": _hashlib_factory("sha512"),
    "SHA-512/224": _hashlib_factory("sha512_224"),
    "SHA-512/256": _hashlib_factory("sha512_256"),
    "SHA3-224": _hashlib_factory("sha3_224"),
    "SHA3-256": _hashlib_factory("sha3_256"),
    "SHA3-384": _hashlib_factory("sha3_384"),
    "SHA3-512": _hashlib_factory("sha3_512"),
    "SHAKE-128": _hashlib_factory("shake_128", 32),
    "SHAKE-256": _hashlib_factory("shake_256", 64),
    "BLAKE2b": lambda: hashlib.blake2b(digest_size=64),
    "BLAKE2s": lambda: hashlib.blake2s(digest_size=32),
    "BLAKE3": lambda: _CustomHashAdapter(lambda d: blake3_digest(d, 32), "BLAKE3"),
    "RIPEMD-128": lambda: _CustomHashAdapter(ripemd128_digest, "RIPEMD-128"),
    "RIPEMD-160": _pyc_factory(RIPEMD160),
    "RIPEMD-256": lambda: _CustomHashAdapter(ripemd256_digest, "RIPEMD-256"),
    "RIPEMD-320": lambda: _CustomHashAdapter(ripemd320_digest, "RIPEMD-320"),
    "Whirlpool": lambda: _CustomHashAdapter(whirlpool_digest, "Whirlpool"),
    "Tiger": lambda: _CustomHashAdapter(tiger_digest, "Tiger"),
    "Snefru": lambda: _CustomHashAdapter(snefru_digest, "Snefru"),
    "HAVAL-128": lambda: _CustomHashAdapter(lambda d: haval_digest(d, 128), "HAVAL-128", 128),
    "HAVAL-160": lambda: _CustomHashAdapter(lambda d: haval_digest(d, 160), "HAVAL-160", 128),
    "HAVAL-192": lambda: _CustomHashAdapter(lambda d: haval_digest(d, 192), "HAVAL-192", 128),
    "HAVAL-224": lambda: _CustomHashAdapter(lambda d: haval_digest(d, 224), "HAVAL-224", 128),
    "HAVAL-256": lambda: _CustomHashAdapter(lambda d: haval_digest(d, 256), "HAVAL-256", 128),
    "CRC8": lambda: _CustomHashAdapter(lambda d: bytes([crc8(d)]), "CRC8"),
    "CRC16": lambda: _CustomHashAdapter(lambda d: crc16_ccitt(d).to_bytes(2, "big"), "CRC16"),
    "CRC32": lambda: _CustomHashAdapter(lambda d: (__import__("zlib").crc32(d) & 0xFFFFFFFF).to_bytes(4, "big"), "CRC32"),
    "CRC64": lambda: _CustomHashAdapter(lambda d: crc64_ecma(d).to_bytes(8, "big"), "CRC64"),
    "Adler-32": lambda: _CustomHashAdapter(lambda d: (__import__("zlib").adler32(d) & 0xFFFFFFFF).to_bytes(4, "big"), "Adler-32"),
    "FNV-1 (32)": lambda: _CustomHashAdapter(lambda d: fnv_hash(d, 32, "1").to_bytes(4, "big"), "FNV-1-32"),
    "FNV-1 (64)": lambda: _CustomHashAdapter(lambda d: fnv_hash(d, 64, "1").to_bytes(8, "big"), "FNV-1-64"),
    "FNV-1 (128)": lambda: _CustomHashAdapter(lambda d: fnv_hash(d, 128, "1").to_bytes(16, "big"), "FNV-1-128"),
    "FNV-1a (32)": lambda: _CustomHashAdapter(lambda d: fnv_hash(d, 32, "1a").to_bytes(4, "big"), "FNV-1a-32"),
    "FNV-1a (64)": lambda: _CustomHashAdapter(lambda d: fnv_hash(d, 64, "1a").to_bytes(8, "big"), "FNV-1a-64"),
    "FNV-1a (128)": lambda: _CustomHashAdapter(lambda d: fnv_hash(d, 128, "1a").to_bytes(16, "big"), "FNV-1a-128"),
    "MurmurHash2": lambda: _CustomHashAdapter(lambda d: murmurhash2(d).to_bytes(4, "big"), "MurmurHash2"),
    "MurmurHash3": lambda: _CustomHashAdapter(lambda d: murmurhash3_32(d).to_bytes(4, "big"), "MurmurHash3"),
    "xxHash32": lambda: _CustomHashAdapter(xxhash32_digest, "xxHash32"),
    "xxHash64": lambda: _CustomHashAdapter(xxhash64_digest, "xxHash64"),
    "xxHash3": lambda: _CustomHashAdapter(xxhash3_64_digest, "xxHash3"),
}

SPECIAL_MAC_KDF_ALGOS = [
    "Poly1305",
    "PBKDF2-HMAC-SHA256",
    "PBKDF2-HMAC-SHA512",
    "Argon2i",
    "Argon2d",
    "Argon2id",
    "bcrypt",
    "scrypt",
]


def list_hash_algorithms() -> list[str]:
    return list(HASH_REGISTRY.keys()) + SPECIAL_MAC_KDF_ALGOS


def compute_hash_bytes(
    data: bytes,
    algorithm: str,
    *,
    key: bytes | None = None,
    hmac_mode: bool = False,
    salt: bytes | None = None,
) -> bytes:
    """Compute digest, HMAC-<any>, Poly1305 MAC, or KDF digest."""
    if hmac_mode and algorithm in HASH_REGISTRY:
        k = key or b""
        # RFC 2104 HMAC compatible with ANY hash factory
        factory = HASH_REGISTRY[algorithm]
        probe = factory()
        bs = getattr(probe, "block_size", 64) or 64
        if len(k) > bs:
            h_k = factory()
            h_k.update(k)
            k = h_k.digest()
        k = k.ljust(bs, b"\x00")
        ipad = bytes(b ^ 0x36 for b in k)
        opad = bytes(b ^ 0x5C for b in k)
        inner = factory()
        inner.update(ipad)
        inner.update(data)
        outer = factory()
        outer.update(opad)
        outer.update(inner.digest())
        return outer.digest()

    if algorithm in HASH_REGISTRY:
        h = HASH_REGISTRY[algorithm]()
        h.update(data)
        return h.digest()

    if algorithm == "Poly1305":
        from Crypto.Cipher import AES as _PolyAES

        k = hashlib.sha256(key or b"").digest()  # Poly1305 requires 32-byte key
        p_nonce = (salt or b"\x00" * 16)[:16].ljust(16, b"\x00")
        mac = Poly1305.new(key=k, cipher=_PolyAES, nonce=p_nonce)
        mac.update(data)
        return mac.digest()

    s = salt or b"NULLCRYPT101SALT"
    if algorithm == "PBKDF2-HMAC-SHA256":
        return hashlib.pbkdf2_hmac("sha256", data, s, 200_000, dklen=32)
    if algorithm == "PBKDF2-HMAC-SHA512":
        return hashlib.pbkdf2_hmac("sha512", data, s, 200_000, dklen=64)
    if algorithm == "Argon2id":
        return Argon2id(salt=s.ljust(16, b"\x00")[:16], length=32, iterations=3, lanes=4, memory_cost=65536).derive(data)
    if algorithm in ("Argon2i", "Argon2d"):
        return argon2_pure_hash(data, s.ljust(16, b"\x00")[:16], variant=algorithm)
    if algorithm == "bcrypt":
        return derive_key(data, s, "bcrypt", 32)
    if algorithm == "scrypt":
        return derive_key(data, s, "scrypt", 32)

    raise KeyError(f"Unknown hash/MAC/KDF algorithm: {algorithm}")


def format_digest(digest: bytes, fmt: str = "hex") -> str:
    f = fmt.strip().lower()
    if f == "hex":
        return digest.hex()
    if f == "base64":
        return base64.b64encode(digest).decode("ascii")
    if f == "raw":
        return "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in digest)
    raise ValueError(f"Unsupported digest format: {fmt}")


def hash_file(
    path: Path | str,
    algorithm: str,
    *,
    key: bytes | None = None,
    hmac_mode: bool = False,
    progress_cb: Callable[[int, int], None] | None = None,
) -> bytes:
    """Hash any file using 8MB chunked streaming where supported."""
    fp = Path(path)
    total = fp.stat().st_size
    done = 0

    if not hmac_mode and algorithm in HASH_REGISTRY:
        h = HASH_REGISTRY[algorithm]()
        with fp.open("rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
                done += len(chunk)
                if progress_cb:
                    progress_cb(done, total)
        return h.digest()

    if hmac_mode and algorithm in HASH_REGISTRY:
        factory = HASH_REGISTRY[algorithm]
        k = key or b""
        bs = getattr(factory(), "block_size", 64) or 64
        if len(k) > bs:
            hk = factory()
            hk.update(k)
            k = hk.digest()
        k = k.ljust(bs, b"\x00")
        inner = factory()
        inner.update(bytes(b ^ 0x36 for b in k))
        with fp.open("rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                inner.update(chunk)
                done += len(chunk)
                if progress_cb:
                    progress_cb(done, total)
        outer = factory()
        outer.update(bytes(b ^ 0x5C for b in k))
        outer.update(inner.digest())
        return outer.digest()

    # Fallback chunked read for KDF/Poly1305
    data = fp.read_bytes()
    if progress_cb:
        progress_cb(total, total)
    return compute_hash_bytes(data, algorithm, key=key, hmac_mode=hmac_mode)


def compare_hashes(h1: str, h2: str) -> bool:
    return hmac.compare_digest(h1.strip().lower(), h2.strip().lower())


def batch_hash_folder(
    folder: Path | str,
    output_csv: Path | str,
    algorithm: str = "SHA-256",
    recursive: bool = True,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> list[tuple[str, str, int]]:
    """Hash all files in folder and write CSV report (relative_path, hex_digest, size_bytes)."""
    root = Path(folder)
    files = sorted(p for p in (root.rglob("*") if recursive else root.glob("*")) if p.is_file())
    rows: list[tuple[str, str, int]] = []
    total = len(files)
    for idx, fp in enumerate(files, 1):
        rel = fp.relative_to(root).as_posix()
        dig = hash_file(fp, algorithm).hex()
        sz = fp.stat().st_size
        rows.append((rel, dig, sz))
        if progress_cb:
            progress_cb(idx, total, rel)
    out = Path(output_csv)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["relative_path", "algorithm", "digest", "size_bytes"])
        for rel, dig, sz in rows:
            w.writerow([rel, algorithm, dig, sz])
    return rows


def verify_folder_integrity(
    folder: Path | str,
    reference_csv: Path | str,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Compare folder files against reference CSV and flag mismatches/missing/extra files."""
    root = Path(folder)
    ref_rows: list[dict[str, str]] = []
    with Path(reference_csv).open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ref_rows.append(row)

    results: dict[str, list[dict[str, str]]] = {
        "matched": [],
        "mismatched": [],
        "missing": [],
        "extra": [],
    }
    expected_paths: set[str] = set()
    total = len(ref_rows)
    for idx, row in enumerate(ref_rows, 1):
        rel = row["relative_path"]
        alg = row.get("algorithm", "SHA-256")
        exp = row["digest"].strip().lower()
        expected_paths.add(rel)
        target = root / rel
        if not target.is_file():
            results["missing"].append({"path": rel, "expected": exp, "actual": "MISSING"})
        else:
            actual = hash_file(target, alg).hex().lower()
            if hmac.compare_digest(exp, actual):
                results["matched"].append({"path": rel, "expected": exp, "actual": actual})
            else:
                results["mismatched"].append({"path": rel, "expected": exp, "actual": actual})
        if progress_cb:
            progress_cb(idx, total, rel)

    for fp in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = fp.relative_to(root).as_posix()
        if rel not in expected_paths:
            results["extra"].append({"path": rel, "expected": "", "actual": "UNTRACKED"})
    return results
