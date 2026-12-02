# Changelog

## v1.0.0 (2026-12-02)
- Initial public release of **NULLCRYPT 101** by **Black Demon | 101 HUB**.
- Implemented 88 symmetric, stream, XOR, and custom ciphers (`AES-128/192/256` x 10 modes, `ChaCha20-Poly1305`, `XChaCha20-Poly1305`, `Salsa20`, `Twofish`, `Serpent`, `Camellia`, `CAST-128/256`, `IDEA`, `3DES`, `RC2/RC4/RC5/RC6`, `SEED`, `ARIA`, `SM4`, `PRESENT`, `SIMON`, `SPECK`, `TEA/XTEA`, `Threefish-256/512/1024`, `DES`, `SKIPJACK`, `GOST 28147-89`, `HC-128/256`, `Rabbit`, `VMPC`, `GRAIN-128a`, `TRIVIUM`, `MICKEY-128`, `Sosemanuk`, `NULLCRYPT-CHAOS`, `NULLCRYPT-VORTEX`).
- Implemented Asymmetric & Signatures Lab (`RSA-1024..8192` OAEP/PKCS1v15/PSS, `ElGamal`, `ECIES` across 5 curves, `ECDSA`, `Ed25519`, `Ed448`, `X25519`, `X448`, Classic `Diffie-Hellman` 2048/4096).
- Implemented `.nullcrypt` v2 self-describing file container with 8MB chunked streaming, Argon2id/PBKDF2/scrypt/bcrypt KDFs, zlib/lzma/brotli compression, encrypted metadata, HMAC-SHA256 integrity, split/merge chunks, resumable encryption, folder recursion, and post-encrypt DoD 5220.22-M shredding.
- Implemented Multi-Layer Engine supporting up to 500 stacked layers with `.nullstack` profiles and 50-layer randomizer.
- Implemented AES-256-GCM + Argon2id Password/Key Vault with atomic verification writes, auto-lock, lockout backoff, audit, and KeePass XML/CSV/JSON import/export.
- Implemented 57 Hash/MAC/KDF tools, 40 Encodings + Heuristic Auto-Detect, 35 Classical Ciphers + Cryptanalysis, Multi-Modal Steganography + Steganalysis, Safe AST Python Source Protector, Parallel Batch Processor, and Secure Shredder.
- Implemented CustomTkinter pure monochrome black/white/grey UI with English and Arabic (RTL) support.
