<div align="center">
  <img src="assets/icon.png" width="120" alt="NULLCRYPT 101 Logo">
  <h1>NULLCRYPT 101</h1>
  <p>Comprehensive offline cryptography, vault, encoding, steganography &amp; security suite in Python</p>
  <img src="https://img.shields.io/badge/python-3.11+-white?style=flat-square&logo=python&logoColor=black&labelColor=black">
  <img src="https://img.shields.io/badge/ciphers-88%2B-white?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/layers-up_to_500-white?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/developer-Black_Demon-white?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/team-101_HUB-white?style=flat-square&labelColor=black">
</div>

## Overview
**NULLCRYPT 101** is an offline-first cryptography, password management, steganography, hashing, encoding, classical cryptanalysis, and secure file-handling utility built with Python and CustomTkinter in a strict monochrome black/white/grey interface. Every cryptographic primitive runs locally with zero network calls and zero telemetry.

## Features
| Module | Capabilities |
| :--- | :--- |
| **Text Encryption Engine** | 88 Symmetric, Stream, XOR & Custom ciphers, KDFs (`Argon2id`, `PBKDF2`, `scrypt`, `bcrypt`), raw hex/b64 keys, chained pipelines, Shannon entropy meter, Hex/Base64/Raw/Binary formats |
| **File Encryption Engine** | Self-describing `.nullcrypt` v2 container, 8MB chunked streaming, hidden encrypted filename & metadata, `zlib`/`lzma`/`brotli` compression, `HMAC-SHA256`, split/merge chunks, resumable checkpoints, folder recursion, optional DoD 7-pass wipe |
| **Asymmetric & Signatures Lab** | `RSA` (1024–8192 OAEP/PKCS1v15/PSS), `ECIES` (P-256/384/521/Brainpool/Curve25519), `ECDSA`, `Ed25519`, `Ed448`, `X25519`, `X448`, `ElGamal`, Classic `DH` (2048/4096) |
| **Multi-Layer Engine** | Stack up to **500 layers** mixing Symmetric, Stream, Custom, Classical & Encoding; `.nullstack` profiles; 50-layer randomizer; size & time estimation |
| **Key & Password Generator** | `AES`, `ChaCha20`, `RSA`, `ECC`, `HMAC`, raw keys; configurable passwords (8–4096), pronounceable, offline wordlist passphrases, PIN/Hex/B64; entropy & GPU/CPU crack time; batch up to 10,000; offline QR code |
| **Encrypted Vault** | `data/vault.nullcrypt` (`AES-256-GCM` + `Argon2id`), atomic verified writes, failed-attempt exponential lockout, auto-lock, 30s clipboard auto-clear, weak/reuse audit, CSV/JSON/KeePass XML import & encrypted export |
| **Hash & Integrity Tools** | 57 hashes/MACs/KDFs (`MD2`–`MD6`, `SHA-1/2/3/SHAKE`, `BLAKE2/3`, `RIPEMD-128..320`, `Whirlpool`, `Tiger`, `Snefru`, `HAVAL`, `CRC8/16/32/64`, `Adler-32`, `FNV-1/1a`, `Murmur2/3`, `xxHash`, `Poly1305`, `HMAC-*`), folder CSV report & verifier |
| **Encoding Workbench** | 40 encodings (`Base16`–`Base100`, Binary/Octal/Decimal, URL/HTML/XML/JSON/Punycode, Morse, Braille, NATO, Pig Latin, ROT5/13/18/47, UUencode, QP, MIME, Bitwise), chaining & heuristic auto-detection |
| **Classical Ciphers** | 35 historical ciphers (`Caesar` to `Enigma` 3-rotor + `Lorenz` + `VIC`) + Brute Force ranker, Known-Plaintext helper, Frequency Chart, Index of Coincidence & Kasiski examination |
| **Steganography & Steganalysis** | Image LSB (`PNG`/`BMP`/`TIFF`) for text or files, statistical LSB steganalysis, Audio (`WAV`/`MP3`), Text zero-width Unicode, optional `AES-256-GCM` payload encryption |
| **Python AST Protector** | Safe AST symbol renaming, docstring stripping, string XOR encoding, arithmetic constant expansion, side-by-side preview & equivalence runner |
| **Batch & Secure Shredder** | Multi-threaded batch queue + `DoD 5220.22-M` (7 passes), `Gutmann` (35 passes), PRNG, Zero-fill, free-space wipe & unlink verification |
| **Settings & I18N** | Pure Black / Dark Grey themes, **English & Arabic (RTL)** layout, configurable timers, font sizes, and opacity |

## Installation
```bash
git clone https://github.com/blackdemon101/nullcrypt-101
cd nullcrypt-101
pip install -r requirements.txt
python main.py
```

## Run Tests
```bash
python -m unittest discover -s tests -v
```

## Build Standalone Executables
- **Windows:** `build.bat` → `dist\NullCrypt101.exe`
- **Linux / macOS:** `./build.sh` → `dist/NullCrypt101` (or `dist/NullCrypt101.app` on macOS)

Prebuilt binaries for **Windows x64**, **Linux x64**, **macOS**, and the **Portable Source Archive** are published on the [Releases page](https://github.com/blackdemon101/nullcrypt-101/releases).

## Developer
**Black Demon** | **101 HUB**

## License
MIT
