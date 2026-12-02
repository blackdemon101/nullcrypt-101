"""Comprehensive Automated Verification Suite for NULLCRYPT 101."""

from __future__ import annotations

import os
import tempfile
import unittest
import wave
from pathlib import Path

from PIL import Image

from core import asymmetric as asym
from core.batch_engine import run_batch
from core.classical_algos import (
    CLASSICAL_CIPHERS,
    brute_force_classical,
    classical_decrypt,
    classical_encrypt,
    index_of_coincidence,
    kasiski_examination,
)
from core.encoding import chain_decode, chain_encode, decode_data, detect_encoding, encode_data, list_encodings
from core.file_engine import decrypt_file, decrypt_folder, encrypt_file, encrypt_folder, inspect_nullcrypt_header, split_file
from core.hashing import batch_hash_folder, compare_hashes, compute_hash_bytes, hash_file, list_hash_algorithms, verify_folder_integrity
from core.keygen_engine import batch_generate_passwords, generate_crypto_key, generate_password, make_qr_code
from core.layer_engine import decrypt_stack, encrypt_stack, generate_random_stack, load_nullstack, save_nullstack
from core.obfuscation import ProtectionOptions, protect_python_source, verify_runtime_equivalence
from core.shredder import shred_file, shred_folder
from core.steganography import analyze_image_steganalysis, audio_extract, audio_hide, image_extract, image_hide, text_extract, text_hide
from core.symmetric import ALGORITHM_REGISTRY, decrypt, encrypt
from core.utils import bytes_to_format, calculate_entropy, format_to_bytes, secure_zero
from core.vault_engine import VaultEngine


class TestNullCryptSuite(unittest.TestCase):
    def test_all_symmetric_stream_xor_custom(self) -> None:
        msg = b"NULLCRYPT 101 payload \x00\xff\xfe Arabic: \xd8\xaa\xd8\xb4\xd9\x81\xd9\x8a\xd8\xb1!"
        key = b"UnitTestMasterKey_101HUB!"
        self.assertGreaterEqual(len(ALGORITHM_REGISTRY), 88)
        for name in ALGORITHM_REGISTRY:
            ct = encrypt(name, msg, key)
            pt = decrypt(name, ct, key)
            self.assertEqual(pt, msg, f"Round-trip failed for {name}")

    def test_text_kdf_and_formats(self) -> None:
        msg = b"Argon2id + scrypt + pbkdf2 + bcrypt test!"
        for kdf in ("Argon2id", "PBKDF2", "scrypt", "bcrypt"):
            ct = encrypt("AES-256-GCM", msg, "SecretPwd!", kdf=kdf)
            self.assertEqual(decrypt("AES-256-GCM", ct, "SecretPwd!", kdf=kdf), msg)
        for fmt in ("hex", "base64", "raw", "binary"):
            s = bytes_to_format(msg, fmt)
            self.assertEqual(format_to_bytes(s, fmt), msg)
        self.assertGreater(calculate_entropy(os.urandom(1024)), 7.5)
        buf = bytearray(b"secret_key_material")
        secure_zero(buf)
        self.assertEqual(bytes(buf), b"\x00" * len(buf))

    def test_asymmetric_suite(self) -> None:
        msg = b"Asymmetric payload " * 12
        r_priv, r_pub = asym.rsa_generate_keypair(2048)
        for sch in ("OAEP", "PKCS1v15"):
            self.assertEqual(asym.rsa_decrypt(asym.rsa_encrypt(msg, r_pub, sch), r_priv, sch), msg)
        for sch in ("PSS", "PKCS1v15"):
            sig = asym.rsa_sign(msg, r_priv, sch)
            self.assertTrue(asym.rsa_verify(msg, sig, r_pub, sch))

        e_priv, e_pub = asym.elgamal_generate_keypair(2048)
        self.assertEqual(asym.elgamal_decrypt(asym.elgamal_encrypt(msg, e_pub), e_priv), msg)

        for curve in ("P-256", "P-384", "P-521", "Brainpool P-256", "Curve25519"):
            kp, kpub = asym.ecc_generate_keypair(curve)
            self.assertEqual(asym.ecies_decrypt(asym.ecies_encrypt(msg, kpub), kp), msg)

        sp, spub = asym.ecc_generate_keypair("P-256")
        self.assertTrue(asym.ecdsa_verify(msg, asym.ecdsa_sign(msg, sp), spub))

        for ed in ("Ed25519", "Ed448"):
            ep, epub = asym.ecc_generate_keypair(ed)
            self.assertTrue(asym.ed_verify(msg, asym.ed_sign(msg, ep), epub))

        dh1_p, dh1_pub = asym.dh_generate_keypair(2048)
        dh2_p, dh2_pub = asym.dh_generate_keypair(2048)
        self.assertEqual(asym.dh_exchange(dh1_p, dh2_pub), asym.dh_exchange(dh2_p, dh1_pub))

    def test_hashing_and_integrity_csv(self) -> None:
        data = b"Hash integrity test data 101"
        for alg in list_hash_algorithms():
            dig = compute_hash_bytes(data, alg, key=b"secret")
            self.assertGreater(len(dig), 0)
        self.assertEqual(
            compute_hash_bytes(b"", "BLAKE3").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertTrue(compare_hashes("AABB", "aabb"))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "files"
            root.mkdir()
            (root / "one.txt").write_text("hello", encoding="utf-8")
            (root / "two.bin").write_bytes(b"\x01\x02\x03")
            csv_p = Path(td) / "hashes.csv"
            rows = batch_hash_folder(root, csv_p, "BLAKE3")
            self.assertEqual(len(rows), 2)
            rep = verify_folder_integrity(root, csv_p)
            self.assertEqual(len(rep["matched"]), 2)
            self.assertEqual(len(rep["mismatched"]), 0)
            (root / "one.txt").write_text("tampered", encoding="utf-8")
            rep2 = verify_folder_integrity(root, csv_p)
            self.assertEqual(len(rep2["mismatched"]), 1)

    def test_encodings_and_classical(self) -> None:
        sample = b"HELLO WORLD 123"
        for enc in list_encodings():
            if enc in ("Bitwise AND", "Bitwise OR", "Pig Latin"):
                continue
            src = b"example.com" if enc == "Punycode (IDN)" else sample
            out = encode_data(enc, src)
            back = decode_data(enc, out)
            if enc in ("Morse Code", "NATO Phonetic", "Braille (Grade 1)"):
                self.assertEqual(back.lower(), src.lower(), enc)
            else:
                self.assertEqual(back, src, enc)
        chained = chain_encode([("Base64", {}), ("Base16 (Hex)", {})], sample)
        self.assertEqual(chain_decode([("Base64", {}), ("Base16 (Hex)", {})], chained), sample)
        self.assertTrue(any(name == "Base64" for name, _, _ in detect_encoding("SGVsbG8gd29ybGQ=")))

        pt = "ATTACKATDAWN"
        for c in CLASSICAL_CIPHERS:
            if c == "Book Cipher":
                bk = "ALPHA BETA CHARLIE DELTA ECHO FOXTROT GOLF HOTEL INDIA JULIET KILO LIMA MIKE NOVEMBER OSCAR PAPA QUEBEC ROMEO SIERRA TANGO UNIFORM VICTOR WHISKEY XRAY YANKEE ZULU"
                ct = classical_encrypt(c, "ATTACK", bk)
                self.assertEqual(classical_decrypt(c, ct, bk), "ATTACK")
            elif c == "Tap Code":
                self.assertEqual(classical_decrypt(c, classical_encrypt(c, pt, "K"), "K"), "ATTACCATDAWN")
            elif c == "Hill":
                self.assertEqual(classical_decrypt(c, classical_encrypt(c, pt, "3 3 2 5"), "3 3 2 5"), pt)
            elif c == "Route":
                self.assertEqual(classical_decrypt(c, classical_encrypt(c, pt, "4"), "4"), pt)
            else:
                k1 = "5" if c in ("Caesar", "Rail Fence") else ("5 8" if c == "Affine" else "SECRET")
                ct = classical_encrypt(c, pt, k1, "DRAGON")
                dec = classical_decrypt(c, ct, k1, "DRAGON")
                if c == "Playfair":
                    self.assertIn("AT", dec)
                else:
                    self.assertEqual(dec, pt, c)
        self.assertGreater(index_of_coincidence("THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"), 0.0)
        kas = kasiski_examination(classical_encrypt("Vigenere", "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG" * 3, "KEY"))
        self.assertIn("likely_key_lengths", kas)
        bf = brute_force_classical(classical_encrypt("Caesar", "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG", "11"), "Caesar")
        self.assertEqual(bf[0]["plaintext"], "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG")

    def test_file_vault_layers_stego_shred_ast_batch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            # File + folder encrypt/decrypt + split
            fdir = tdp / "src_dir"
            fdir.mkdir()
            (fdir / "a.bin").write_bytes(os.urandom(50_000))
            (fdir / "b.txt").write_text("NullCrypt Folder Test", encoding="utf-8")
            enc_dir = tdp / "enc_dir"
            dec_dir = tdp / "dec_dir"
            encrypt_folder(fdir, enc_dir, "FolderPass!", algorithm="ChaCha20-Poly1305", compression="lzma")
            decrypt_folder(enc_dir, dec_dir, "FolderPass!")
            self.assertEqual((dec_dir / "b.txt").read_text(encoding="utf-8"), "NullCrypt Folder Test")
            self.assertEqual((dec_dir / "a.bin").read_bytes(), (fdir / "a.bin").read_bytes())

            # Vault
            v = VaultEngine(tdp / "vault.nullcrypt")
            v.create("VaultMaster123!")
            v.add_entry(label="API Key", category="API Keys", username="bd", password="weak")
            v.lock()
            v.unlock("VaultMaster123!")
            self.assertEqual(len(v.list_entries()), 1)
            self.assertEqual(len(v.audit_passwords()["weak"]), 1)

            # 60-layer stack
            stk = generate_random_stack(60, "DeepKey")
            save_nullstack(tdp / "s.nullstack", stk)
            loaded = load_nullstack(tdp / "s.nullstack")
            pt = b"60-Layer Mixed Stack Payload!"
            self.assertEqual(decrypt_stack(encrypt_stack(pt, loaded), loaded), pt)

            # Keygen + QR
            self.assertEqual(len(generate_crypto_key("AES-256")["hex"]), 64)
            self.assertGreater(len(batch_generate_passwords(25, length=16)), 20)
            self.assertGreater(make_qr_code("101HUB").size[0], 50)

            # Stego
            png = tdp / "c.png"
            st = tdp / "s.png"
            Image.new("RGB", (128, 128), (10, 20, 30)).save(png)
            image_hide(png, st, b"Hidden!", filename="x.txt", password="pw")
            self.assertEqual(image_extract(st, password="pw")["data"], b"Hidden!")
            self.assertTrue(analyze_image_steganalysis(st)["nullcrypt_signature"])

            # AST protector
            src = "def f(x):\n    y = 'hi'\n    return x + 10\nprint(f(5))\n"
            res = protect_python_source(src, ProtectionOptions(strength=6))
            ver = verify_runtime_equivalence(src, res["code"])
            self.assertTrue(ver["stdout_match"])

            # Shred folder
            sdir = tdp / "shred_me"
            sdir.mkdir()
            (sdir / "x.txt").write_bytes(b"erase" * 500)
            self.assertTrue(shred_folder(sdir, method="PRNG")["verified_removed"])

            # Batch
            bout = tdp / "bout"
            bres = run_batch([fdir / "b.txt"], "encrypt", output_dir=bout, base_root=fdir, secret="BKey", threads=2)
            self.assertEqual(len(bres["succeeded"]), 1)

    def test_ui_all_pages_smoke(self) -> None:
        from ui.app import PAGE_MAP, NullCryptApp

        app = NullCryptApp()
        app.withdraw()
        try:
            for key in PAGE_MAP:
                app.navigate(key)
                app.update_idletasks()
            self.assertEqual(len(app._pages), len(PAGE_MAP))
        finally:
            app.destroy()


if __name__ == "__main__":
    unittest.main()
