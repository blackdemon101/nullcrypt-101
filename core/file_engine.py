"""Self-describing .nullcrypt v2 File Encryption Engine.
Supports 8MB chunked I/O, compression (zlib/lzma/brotli), KDFs, encrypted metadata
(filename + mtime + size), HMAC-SHA256 ciphertext integrity, folder batch,
split/merge chunks, resumable interrupted encryption, and post-encrypt shredding.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import lzma
import os
import struct
import zlib
from pathlib import Path
from typing import Callable

from Crypto.Cipher import AES, ARC2, ARC4, Blowfish, CAST, ChaCha20, DES, DES3, Salsa20
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.decrepit.ciphers import algorithms as dec_alg
from cryptography.hazmat.primitives.ciphers import Cipher, modes, algorithms

from core.kdf import (
    COMPRESSION_NAME_TO_ID,
    KDF_NAME_TO_ID,
    CompressionId,
    KdfId,
    compress_data,
    decompress_data,
    derive_key,
    hkdf_expand,
)
from core.shredder import shred_file
from core.symmetric import ALGORITHM_REGISTRY, ID_TO_ALGORITHM, decrypt as sym_decrypt, encrypt as sym_encrypt
from core.utils import secure_zero

NULLCRYPT_MAGIC = 0x4E554C4C  # "NULL"
NULLCRYPT_VERSION = 0x00000002
CHUNK_SIZE = 8 * 1024 * 1024  # 8MB

FLAG_FILENAME_ENCRYPTED = 0x01
FLAG_INTEGRITY = 0x02

# Fixed header prefix before variable filename:
# <I(magic) I(ver) B(algo_id) B(kdf_id) B(comp_id) B(flags) 16s(salt) 32s(hmac) H(fn_len)
_PREFIX_STRUCT = struct.Struct("<IIBBBB16s32sH")
_HMAC_OFFSET = 12 + 16  # 4+4+1+1+1+1 + 16 = 28


def _derive_file_subkeys(master_key: bytes, salt: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive (cipher_key_64B, filename_key_16B, hmac_key_32B) from master key."""
    expanded = hkdf_expand(master_key, 64 + 16 + 32, salt=salt, info=b"NULLCRYPT-FILE-V2")
    return expanded[:64], expanded[64:80], expanded[80:112]


def _make_streaming_pair(algo_name: str, key: bytes, iv: bytes):
    """Return (encrypt_chunk_fn, finalize_enc_fn, decrypt_chunk_fn, finalize_dec_fn)
    or None if algorithm uses chunk-framed fallback.
    """
    spec = ALGORITHM_REGISTRY[algo_name]
    k = key[: spec.key_size]

    if algo_name.startswith("AES-"):
        mode_str = algo_name.split("-")[2]
        if mode_str == "CTR":
            c = AES.new(k, AES.MODE_CTR, nonce=iv[:8])
            return c.encrypt, lambda: b"", c.decrypt, lambda: b""
        if mode_str in ("CFB", "OFB"):
            m = AES.MODE_CFB if mode_str == "CFB" else AES.MODE_OFB
            c = AES.new(k, m, iv=iv[:16])
            return c.encrypt, lambda: b"", c.decrypt, lambda: b""
        if mode_str == "CBC":
            c = AES.new(k, AES.MODE_CBC, iv=iv[:16])
            tail = bytearray()

            def enc_cbc(chunk: bytes) -> bytes:
                tail.extend(chunk)
                full = (len(tail) // 16) * 16
                if full == 0:
                    return b""
                out = c.encrypt(bytes(tail[:full]))
                del tail[:full]
                return out

            def fin_cbc() -> bytes:
                return c.encrypt(pad(bytes(tail), 16))

            d_tail = bytearray()

            def dec_cbc(chunk: bytes) -> bytes:
                d_tail.extend(chunk)
                # Keep at least 16 bytes buffered until finalize so we can unpad safely
                if len(d_tail) <= 16:
                    return b""
                full = ((len(d_tail) - 1) // 16) * 16
                out = c.decrypt(bytes(d_tail[:full]))
                del d_tail[:full]
                return out

            def fin_dec_cbc() -> bytes:
                return unpad(c.decrypt(bytes(d_tail)), 16)

            return enc_cbc, fin_cbc, dec_cbc, fin_dec_cbc

    if algo_name in ("ChaCha20",):
        c = ChaCha20.new(key=k, nonce=iv[:12])
        return c.encrypt, lambda: b"", c.decrypt, lambda: b""
    if algo_name in ("Salsa20",):
        c = Salsa20.new(key=k, nonce=iv[:8])
        return c.encrypt, lambda: b"", c.decrypt, lambda: b""

    return None


def _stream_compress_init(comp_id: CompressionId):
    if comp_id == CompressionId.NONE:
        return (lambda b: b), (lambda: b""), (lambda b: b), (lambda: b"")
    if comp_id == CompressionId.ZLIB:
        co = zlib.compressobj(level=6)
        do = zlib.decompressobj()
        return co.compress, co.flush, do.decompress, do.flush
    if comp_id == CompressionId.LZMA:
        co = lzma.LZMACompressor()
        do = lzma.LZMADecompressor()
        return co.compress, co.flush, do.decompress, (lambda: b"")
    # Brotli streaming if native package present, else chunked RFC7932 fallback
    try:
        import brotli  # type: ignore

        co = brotli.Compressor()
        do = brotli.Decompressor()
        return co.process, co.finish, do.process, (lambda: b"")
    except ImportError:
        return None


def encrypt_file(
    source_path: Path | str,
    dest_path: Path | str | None,
    secret: str | bytes,
    *,
    algorithm: str = "AES-256-GCM",
    kdf: str = "Argon2id",
    compression: str = "zlib",
    encrypt_filename: bool = True,
    integrity: bool = True,
    shred_original: bool = False,
    split_mb: int = 0,
    resumable: bool = False,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, object]:
    """Encrypt any file to .nullcrypt v2 format using 8MB chunked streaming."""
    src = Path(source_path)
    if not src.is_file():
        raise FileNotFoundError(f"Source file not found: {src}")
    if algorithm not in ALGORITHM_REGISTRY:
        raise KeyError(f"Unknown algorithm: {algorithm}")

    spec = ALGORITHM_REGISTRY[algorithm]
    kdf_id = KDF_NAME_TO_ID[kdf.strip().lower()]
    comp_id = COMPRESSION_NAME_TO_ID[compression.strip().lower()]
    out_path = Path(dest_path) if dest_path else Path(str(src) + ".nullcrypt")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    st = src.stat()
    orig_size = st.st_size
    meta_json = json.dumps({"name": src.name, "mtime": st.st_mtime, "size": orig_size}).encode("utf-8")

    # Resumable state handling (for chunk-framed mode)
    state_path = Path(str(out_path) + ".nc_state.json")
    part_path = Path(str(out_path) + ".nc_part")

    if resumable and state_path.exists() and part_path.exists():
        st_data = json.loads(state_path.read_text(encoding="utf-8"))
        if (
            st_data.get("source_size") == orig_size
            and st_data.get("algo_id") == spec.algo_id
            and st_data.get("kdf_id") == int(kdf_id)
        ):
            salt = bytes.fromhex(st_data["salt"])
            iv = bytes.fromhex(st_data["iv"])
            resume_offset = int(st_data["bytes_processed"])
        else:
            salt = os.urandom(16)
            iv = os.urandom(max(16, spec.iv_size))[: spec.iv_size] if spec.iv_size > 0 else b""
            resume_offset = 0
    else:
        salt = os.urandom(16)
        iv = os.urandom(max(16, spec.iv_size))[: spec.iv_size] if spec.iv_size > 0 else b""
        resume_offset = 0

    master_key = bytearray(derive_key(secret, salt, kdf_id, 32))
    try:
        cipher_key_full, fn_key, hmac_key = _derive_file_subkeys(bytes(master_key), salt)

        flags = (FLAG_FILENAME_ENCRYPTED if encrypt_filename else 0) | (FLAG_INTEGRITY if integrity else 0)
        if encrypt_filename:
            fn_enc = AES.new(fn_key, AES.MODE_CTR, nonce=salt[:8]).encrypt(meta_json)
        else:
            fn_enc = src.name.encode("utf-8")

        prefix = _PREFIX_STRUCT.pack(
            NULLCRYPT_MAGIC,
            NULLCRYPT_VERSION,
            spec.algo_id,
            int(kdf_id),
            int(comp_id),
            flags,
            salt,
            b"\x00" * 32,
            len(fn_enc),
        )
        header = prefix + fn_enc + struct.pack("<Q", orig_size) + iv

        # Use chunked framed payload when resumable=True OR when algorithm/compression needs block framing
        streaming_cipher = None if resumable else _make_streaming_pair(algorithm, cipher_key_full, iv)
        streaming_comp = _stream_compress_init(comp_id)

        use_continuous = (streaming_cipher is not None) and (streaming_comp is not None) and (not resumable)

        write_target = part_path if resumable else out_path
        mac_ctx = hmac.new(hmac_key, digestmod=hashlib.sha256)

        if use_continuous:
            enc_chunk, fin_enc, _, _ = streaming_cipher
            comp_chunk, fin_comp, _, _ = streaming_comp
            with src.open("rb") as fin, write_target.open("wb") as fout:
                fout.write(header)
                done = 0
                while True:
                    raw = fin.read(CHUNK_SIZE)
                    if not raw:
                        break
                    c_data = comp_chunk(raw)
                    if c_data:
                        ct = enc_chunk(c_data)
                        if ct:
                            fout.write(ct)
                            mac_ctx.update(ct)
                    done += len(raw)
                    if progress_cb:
                        progress_cb(done, orig_size, f"Encrypting {src.name}")
                tail_c = fin_comp()
                tail_ct = enc_chunk(tail_c) if tail_c else b""
                end_ct = fin_enc()
                for rem in (tail_ct, end_ct):
                    if rem:
                        fout.write(rem)
                        mac_ctx.update(rem)
                if integrity:
                    fout.seek(_HMAC_OFFSET)
                    fout.write(mac_ctx.digest())
        else:
            # Framed chunk mode: supports ALL 88 algorithms + Brotli fallback + resumable checkpoints!
            # Frame marker: bit7 of flags or chunked framing tag inside payload ("NCCF" + [4B len + ct_chunk] + 0)
            # Wait: to keep format clean and self-describing for BOTH continuous and framed modes,
            # store a 4-byte marker b"NCCF" at start of payload ONLY for chunk-framed algorithms, or use bit2 flag!
            mode = "r+b" if (resumable and resume_offset > 0 and write_target.exists()) else "wb"
            with src.open("rb") as fin, write_target.open(mode) as fout:
                if resume_offset == 0:
                    # Mark bit 2 (0x04) in flags to denote chunk-framed payload cleanly
                    flags_framed = flags | 0x04
                    prefix = _PREFIX_STRUCT.pack(
                        NULLCRYPT_MAGIC,
                        NULLCRYPT_VERSION,
                        spec.algo_id,
                        int(kdf_id),
                        int(comp_id),
                        flags_framed,
                        salt,
                        b"\x00" * 32,
                        len(fn_enc),
                    )
                    header = prefix + fn_enc + struct.pack("<Q", orig_size) + iv
                    fout.write(header)
                    if resumable:
                        state_path.write_text(
                            json.dumps(
                                {
                                    "source_size": orig_size,
                                    "algo_id": spec.algo_id,
                                    "kdf_id": int(kdf_id),
                                    "salt": salt.hex(),
                                    "iv": iv.hex(),
                                    "bytes_processed": 0,
                                }
                            ),
                            encoding="utf-8",
                        )
                else:
                    fout.seek(0, os.SEEK_END)
                    fin.seek(resume_offset)

                done = resume_offset
                chunk_idx = resume_offset // CHUNK_SIZE
                while True:
                    raw = fin.read(CHUNK_SIZE)
                    if not raw:
                        break
                    c_data = compress_data(raw, comp_id)
                    chunk_iv = hashlib.sha256(iv + chunk_idx.to_bytes(8, "little")).digest()[: spec.iv_size] if spec.iv_size else b""
                    ct = sym_encrypt(
                        algorithm,
                        c_data,
                        cipher_key_full[: spec.key_size],
                        iv=chunk_iv,
                        omit_iv=True,
                    )
                    frame = struct.pack("<I", len(ct)) + ct
                    fout.write(frame)
                    done += len(raw)
                    chunk_idx += 1
                    if resumable:
                        fout.flush()
                        state_path.write_text(
                            json.dumps(
                                {
                                    "source_size": orig_size,
                                    "algo_id": spec.algo_id,
                                    "kdf_id": int(kdf_id),
                                    "salt": salt.hex(),
                                    "iv": iv.hex(),
                                    "bytes_processed": done,
                                }
                            ),
                            encoding="utf-8",
                        )
                    if progress_cb:
                        progress_cb(done, orig_size, f"Encrypting {src.name}")
                fout.write(struct.pack("<I", 0))  # EOF frame sentinel

            if write_target != out_path:
                os.replace(write_target, out_path)
            if state_path.exists():
                state_path.unlink()

            # Compute HMAC over payload cleanly via 8MB streaming read
            if integrity:
                with out_path.open("r+b") as f_mac:
                    f_mac.seek(len(header))
                    while True:
                        blk = f_mac.read(CHUNK_SIZE)
                        if not blk:
                            break
                        mac_ctx.update(blk)
                    f_mac.seek(_HMAC_OFFSET)
                    f_mac.write(mac_ctx.digest())

        output_files = [str(out_path)]
        if split_mb and split_mb > 0:
            part_size = split_mb * 1024 * 1024
            if out_path.stat().st_size > part_size:
                output_files = split_file(out_path, part_size)
                out_path.unlink()

        if shred_original:
            shred_file(src, method="DoD 5220.22-M")

        return {
            "output_files": output_files,
            "primary_output": output_files[0],
            "original_size": orig_size,
            "algorithm": algorithm,
            "kdf": kdf,
            "compression": compression,
        }
    finally:
        secure_zero(master_key)


def inspect_nullcrypt_header(file_path: Path | str) -> dict[str, object]:
    """Read self-describing .nullcrypt v2 header metadata without decrypting payload."""
    fp = Path(file_path)
    with fp.open("rb") as f:
        prefix = f.read(_PREFIX_STRUCT.size)
        if len(prefix) < _PREFIX_STRUCT.size:
            raise ValueError("File too small to be a .nullcrypt container")
        magic, ver, algo_id, kdf_id, comp_id, flags, salt, mac_tag, fn_len = _PREFIX_STRUCT.unpack(prefix)
        if magic != NULLCRYPT_MAGIC:
            raise ValueError("Invalid .nullcrypt magic header")
        if ver != NULLCRYPT_VERSION:
            raise ValueError(f"Unsupported .nullcrypt version: {ver}")
        fn_raw = f.read(fn_len)
        (orig_size,) = struct.unpack("<Q", f.read(8))
        spec = ID_TO_ALGORITHM.get(algo_id)
        if spec is None:
            raise ValueError(f"Unknown algorithm ID in header: {algo_id}")
        iv = f.read(spec.iv_size)
        payload_offset = f.tell()
    return {
        "version": ver,
        "algo_id": algo_id,
        "algorithm": spec.name,
        "kdf_id": kdf_id,
        "comp_id": comp_id,
        "flags": flags,
        "salt": salt,
        "hmac": mac_tag,
        "fn_raw": fn_raw,
        "orig_size": orig_size,
        "iv": iv,
        "payload_offset": payload_offset,
    }


def decrypt_file(
    enc_path: Path | str,
    dest_dir_or_file: Path | str | None,
    secret: str | bytes,
    *,
    verify_integrity: bool = True,
    as_dir: bool = False,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> dict[str, object]:
    """Decrypt a .nullcrypt v2 container (or first .part001 split chunk) back to original."""
    fp = Path(enc_path)
    merged_temp: Path | None = None
    if fp.name.endswith(".part001"):
        merged_temp = fp.with_name(fp.name[: -len(".part001")] + ".merged_tmp")
        merge_files(fp, merged_temp)
        fp = merged_temp

    try:
        hdr = inspect_nullcrypt_header(fp)
        spec = ALGORITHM_REGISTRY[str(hdr["algorithm"])]
        salt: bytes = hdr["salt"]  # type: ignore
        flags: int = int(hdr["flags"])
        kdf_id = KdfId(int(hdr["kdf_id"]))
        comp_id = CompressionId(int(hdr["comp_id"]))
        iv: bytes = hdr["iv"]  # type: ignore
        payload_offset: int = int(hdr["payload_offset"])
        total_size = fp.stat().st_size
        payload_size = total_size - payload_offset

        master_key = bytearray(derive_key(secret, salt, kdf_id, 32))
        try:
            cipher_key_full, fn_key, hmac_key = _derive_file_subkeys(bytes(master_key), salt)

            # Verify HMAC-SHA256 on ciphertext in 8MB chunks BEFORE decrypting
            if verify_integrity and (flags & FLAG_INTEGRITY):
                mac_ctx = hmac.new(hmac_key, digestmod=hashlib.sha256)
                with fp.open("rb") as f:
                    f.seek(payload_offset)
                    while True:
                        blk = f.read(CHUNK_SIZE)
                        if not blk:
                            break
                        mac_ctx.update(blk)
                if not hmac.compare_digest(mac_ctx.digest(), hdr["hmac"]):  # type: ignore
                    raise ValueError("Integrity check failed: wrong key/password or tampered file")

            # Decrypt metadata / filename
            orig_mtime = None
            fn_raw: bytes = hdr["fn_raw"]  # type: ignore
            if flags & FLAG_FILENAME_ENCRYPTED:
                dec_meta = AES.new(fn_key, AES.MODE_CTR, nonce=salt[:8]).decrypt(fn_raw)
                try:
                    meta_obj = json.loads(dec_meta.decode("utf-8"))
                    orig_name = Path(meta_obj["name"]).name
                    orig_mtime = meta_obj.get("mtime")
                except Exception:
                    orig_name = Path(dec_meta.decode("utf-8")).name
            else:
                orig_name = Path(fn_raw.decode("utf-8")).name

            if dest_dir_or_file is None:
                out_file = fp.parent / orig_name
            else:
                dest_p = Path(dest_dir_or_file)
                if as_dir or dest_p.is_dir() or (not dest_p.exists() and not dest_p.suffix):
                    dest_p.mkdir(parents=True, exist_ok=True)
                    out_file = dest_p / orig_name
                else:
                    out_file = dest_p
            out_file.parent.mkdir(parents=True, exist_ok=True)

            is_framed = bool(flags & 0x04)
            if not is_framed:
                pair = _make_streaming_pair(spec.name, cipher_key_full, iv)
                comp_pair = _stream_compress_init(comp_id)
                assert pair is not None and comp_pair is not None
                _, _, dec_chunk, fin_dec = pair
                _, _, decomp_chunk, fin_decomp = comp_pair
                with fp.open("rb") as fin, out_file.open("wb") as fout:
                    fin.seek(payload_offset)
                    done = 0
                    while True:
                        ct = fin.read(CHUNK_SIZE)
                        if not ct:
                            break
                        pt_c = dec_chunk(ct)
                        if pt_c:
                            raw_pt = decomp_chunk(pt_c)
                            if raw_pt:
                                fout.write(raw_pt)
                        done += len(ct)
                        if progress_cb:
                            progress_cb(done, payload_size, f"Decrypting {orig_name}")
                    end_c = fin_dec()
                    if end_c:
                        raw_end = decomp_chunk(end_c)
                        if raw_end:
                            fout.write(raw_end)
                    tail = fin_decomp()
                    if tail:
                        fout.write(tail)
            else:
                with fp.open("rb") as fin, out_file.open("wb") as fout:
                    fin.seek(payload_offset)
                    chunk_idx = 0
                    done = 0
                    while True:
                        len_bytes = fin.read(4)
                        if len(len_bytes) < 4:
                            break
                        (ct_len,) = struct.unpack("<I", len_bytes)
                        if ct_len == 0:
                            break
                        ct = fin.read(ct_len)
                        if len(ct) != ct_len:
                            raise ValueError("Truncated framed ciphertext chunk")
                        chunk_iv = hashlib.sha256(iv + chunk_idx.to_bytes(8, "little")).digest()[: spec.iv_size] if spec.iv_size else b""
                        c_data = sym_decrypt(
                            spec.name,
                            ct,
                            cipher_key_full[: spec.key_size],
                            iv=chunk_iv,
                            omit_iv=True,
                        )
                        raw_pt = decompress_data(c_data, comp_id)
                        fout.write(raw_pt)
                        chunk_idx += 1
                        done += 4 + ct_len
                        if progress_cb:
                            progress_cb(done, payload_size, f"Decrypting {orig_name}")

            if orig_mtime is not None:
                try:
                    os.utime(out_file, (float(orig_mtime), float(orig_mtime)))
                except OSError:
                    pass

            return {
                "output_file": str(out_file),
                "original_name": orig_name,
                "original_size": hdr["orig_size"],
                "algorithm": spec.name,
            }
        finally:
            secure_zero(master_key)
    finally:
        if merged_temp and merged_temp.exists():
            try:
                merged_temp.unlink()
            except OSError:
                pass


def split_file(file_path: Path | str, part_bytes: int) -> list[str]:
    """Split file into .part001, .part002... using 8MB buffered I/O."""
    src = Path(file_path)
    parts: list[str] = []
    idx = 1
    with src.open("rb") as fin:
        while True:
            rem = part_bytes
            part_path = src.with_name(f"{src.name}.part{idx:03d}")
            wrote_any = False
            with part_path.open("wb") as fout:
                while rem > 0:
                    buf = fin.read(min(CHUNK_SIZE, rem))
                    if not buf:
                        break
                    fout.write(buf)
                    rem -= len(buf)
                    wrote_any = True
            if not wrote_any:
                part_path.unlink(missing_ok=True)
                break
            parts.append(str(part_path))
            idx += 1
    return parts


def merge_files(first_part_path: Path | str, dest_path: Path | str) -> Path:
    """Merge .part001, .part002... sequence back into dest_path."""
    first = Path(first_part_path)
    if not first.name.endswith(".part001"):
        raise ValueError("Expected .part001 file")
    base = first.name[: -len(".part001")]
    out = Path(dest_path)
    idx = 1
    with out.open("wb") as fout:
        while True:
            part = first.with_name(f"{base}.part{idx:03d}")
            if not part.exists():
                break
            with part.open("rb") as fin:
                while True:
                    buf = fin.read(CHUNK_SIZE)
                    if not buf:
                        break
                    fout.write(buf)
            idx += 1
    return out


def encrypt_folder(
    folder_path: Path | str,
    dest_dir: Path | str | None,
    secret: str | bytes,
    *,
    recursive: bool = True,
    algorithm: str = "AES-256-GCM",
    kdf: str = "Argon2id",
    compression: str = "zlib",
    shred_original: bool = False,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> list[dict[str, object]]:
    """Encrypt all files in a folder (skipping already-.nullcrypt files)."""
    root = Path(folder_path)
    files = sorted(
        p for p in (root.rglob("*") if recursive else root.glob("*"))
        if p.is_file() and not p.name.endswith(".nullcrypt")
    )
    out_root = Path(dest_dir) if dest_dir else root
    results = []
    for idx, fp in enumerate(files, 1):
        rel = fp.relative_to(root)
        target = out_root / (str(rel) + ".nullcrypt")
        res = encrypt_file(
            fp,
            target,
            secret,
            algorithm=algorithm,
            kdf=kdf,
            compression=compression,
            shred_original=shred_original,
        )
        results.append(res)
        if progress_cb:
            progress_cb(idx, len(files), str(rel))
    return results


def decrypt_folder(
    folder_path: Path | str,
    dest_dir: Path | str | None,
    secret: str | bytes,
    *,
    recursive: bool = True,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> list[dict[str, object]]:
    """Decrypt all .nullcrypt files in a folder."""
    root = Path(folder_path)
    files = sorted(
        p for p in (root.rglob("*.nullcrypt") if recursive else root.glob("*.nullcrypt"))
        if p.is_file()
    )
    out_root = Path(dest_dir) if dest_dir else root
    results = []
    for idx, fp in enumerate(files, 1):
        rel_dir = fp.relative_to(root).parent
        target_dir = out_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        res = decrypt_file(fp, target_dir, secret, as_dir=True)
        results.append(res)
        if progress_cb:
            progress_cb(idx, len(files), fp.name)
    return results
