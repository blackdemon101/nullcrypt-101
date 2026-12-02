"""Full Asymmetric Cryptography Engine: RSA, ElGamal, ECIES, ECDSA, Ed25519, Ed448,
X25519, X448, and Classic Diffie-Hellman (2048/4096-bit RFC 3526 groups).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    ec,
    ed448,
    ed25519,
    padding as asym_padding,
    rsa,
    x448,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# RFC 3526 Group 14 (2048-bit MODP) & Group 16 (4096-bit MODP) primes
_MODP_2048_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
_MODP_4096_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA"
    "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED"
    "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199"
    "FFFFFFFFFFFFFFFF"
)
_MODP_2048 = int(_MODP_2048_HEX, 16)
_MODP_4096 = int(_MODP_4096_HEX, 16)

EC_CURVES = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
    "Brainpool P-256": ec.BrainpoolP256R1,
}


def _load_pem_key(pem_data: bytes | str):
    raw = pem_data.encode("utf-8") if isinstance(pem_data, str) else bytes(pem_data)
    if b"PRIVATE KEY" in raw:
        return serialization.load_pem_private_key(raw, password=None)
    return serialization.load_pem_public_key(raw)


# ===========================================================================
# RSA (1024 / 2048 / 4096 / 8192 — OAEP, PKCS1v15, PSS)
# ===========================================================================
def rsa_generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    if bits not in (1024, 2048, 4096, 8192):
        raise ValueError("RSA bits must be 1024, 2048, 4096, or 8192")
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def rsa_encrypt(plaintext: bytes, public_pem: bytes | str, scheme: str = "OAEP") -> bytes:
    """Encrypt arbitrary-length plaintext using RSA-OAEP/PKCS1v15 (auto hybrid for large payloads)."""
    pub = _load_pem_key(public_pem)
    if isinstance(pub, rsa.RSAPrivateKey):
        pub = pub.public_key()
    key_bytes = pub.key_size // 8
    if scheme.upper() == "OAEP":
        pad_obj = asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
        max_raw = key_bytes - 2 * 32 - 2
    elif scheme.upper() in ("PKCS1V15", "PKCS1"):
        pad_obj = asym_padding.PKCS1v15()
        max_raw = key_bytes - 11
    else:
        raise ValueError(f"Unsupported RSA scheme: {scheme}")

    if len(plaintext) <= max_raw:
        return b"RSAR" + pub.encrypt(plaintext, pad_obj)

    # Hybrid RSA + AES-256-GCM envelope for arbitrary message lengths
    dek = os.urandom(32)
    nonce = os.urandom(12)
    enc_dek = pub.encrypt(dek, pad_obj)
    ct = AESGCM(dek).encrypt(nonce, plaintext, None)
    return b"RSAH" + struct.pack(">H", len(enc_dek)) + enc_dek + nonce + ct


def rsa_decrypt(ciphertext: bytes, private_pem: bytes | str, scheme: str = "OAEP") -> bytes:
    priv = _load_pem_key(private_pem)
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise ValueError("RSA decryption requires a private key")
    if scheme.upper() == "OAEP":
        pad_obj = asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
    elif scheme.upper() in ("PKCS1V15", "PKCS1"):
        pad_obj = asym_padding.PKCS1v15()
    else:
        raise ValueError(f"Unsupported RSA scheme: {scheme}")

    magic = ciphertext[:4]
    if magic == b"RSAR":
        return priv.decrypt(ciphertext[4:], pad_obj)
    if magic == b"RSAH":
        (ek_len,) = struct.unpack(">H", ciphertext[4:6])
        enc_dek = ciphertext[6 : 6 + ek_len]
        nonce = ciphertext[6 + ek_len : 6 + ek_len + 12]
        body = ciphertext[6 + ek_len + 12 :]
        dek = priv.decrypt(enc_dek, pad_obj)
        return AESGCM(dek).decrypt(nonce, body, None)
    # Fallback direct RSA block
    return priv.decrypt(ciphertext, pad_obj)


def rsa_sign(message: bytes, private_pem: bytes | str, scheme: str = "PSS") -> bytes:
    priv = _load_pem_key(private_pem)
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise ValueError("RSA signing requires a private key")
    if scheme.upper() == "PSS":
        pad_obj = asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        )
    elif scheme.upper() in ("PKCS1V15", "PKCS1"):
        pad_obj = asym_padding.PKCS1v15()
    else:
        raise ValueError(f"Unsupported RSA signature scheme: {scheme}")
    return priv.sign(message, pad_obj, hashes.SHA256())


def rsa_verify(message: bytes, signature: bytes, public_pem: bytes | str, scheme: str = "PSS") -> bool:
    pub = _load_pem_key(public_pem)
    if isinstance(pub, rsa.RSAPrivateKey):
        pub = pub.public_key()
    if scheme.upper() == "PSS":
        pad_obj = asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        )
    elif scheme.upper() in ("PKCS1V15", "PKCS1"):
        pad_obj = asym_padding.PKCS1v15()
    else:
        raise ValueError(f"Unsupported RSA signature scheme: {scheme}")
    try:
        pub.verify(signature, message, pad_obj, hashes.SHA256())
        return True
    except Exception:
        return False


# ===========================================================================
# ElGamal (Custom implementation over RFC 3526 2048-bit safe prime group)
# ===========================================================================
def elgamal_generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    p = _MODP_2048 if bits <= 2048 else _MODP_4096
    g = 2
    x = secrets.randbelow(p - 3) + 2
    y = pow(g, x, p)
    priv_obj = {"type": "ELGAMAL-PRIV", "p": hex(p), "g": g, "x": hex(x), "y": hex(y)}
    pub_obj = {"type": "ELGAMAL-PUB", "p": hex(p), "g": g, "y": hex(y)}
    return json.dumps(priv_obj).encode("utf-8"), json.dumps(pub_obj).encode("utf-8")


def elgamal_encrypt(plaintext: bytes, public_key: bytes | str) -> bytes:
    raw = public_key.decode("utf-8") if isinstance(public_key, bytes) else public_key
    obj = json.loads(raw)
    p = int(obj["p"], 16)
    g = int(obj["g"])
    y = int(obj["y"], 16)
    # Use ephemeral shared secret s = y^k mod p -> HKDF -> AES-256-GCM (ElGamal KEM/DEM)
    # AND for small messages <= 200 bytes allow direct multiplicative ElGamal option?
    # KEM/DEM guarantees IND-CCA2 + arbitrary plaintext length cleanly!
    k = secrets.randbelow(p - 3) + 2
    c1 = pow(g, k, p)
    shared = pow(y, k, p)
    shared_bytes = shared.to_bytes((p.bit_length() + 7) // 8, "big")
    key = HKDF(hashes.SHA256(), 32, None, b"NULLCRYPT-ELGAMAL").derive(shared_bytes)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    c1_b = c1.to_bytes((p.bit_length() + 7) // 8, "big")
    return b"ELG1" + struct.pack(">H", len(c1_b)) + c1_b + nonce + ct


def elgamal_decrypt(ciphertext: bytes, private_key: bytes | str) -> bytes:
    raw = private_key.decode("utf-8") if isinstance(private_key, bytes) else private_key
    obj = json.loads(raw)
    p = int(obj["p"], 16)
    x = int(obj["x"], 16)
    if ciphertext[:4] != b"ELG1":
        raise ValueError("Invalid ElGamal ciphertext header")
    (c1_len,) = struct.unpack(">H", ciphertext[4:6])
    c1 = int.from_bytes(ciphertext[6 : 6 + c1_len], "big")
    nonce = ciphertext[6 + c1_len : 6 + c1_len + 12]
    ct = ciphertext[6 + c1_len + 12 :]
    shared = pow(c1, x, p)
    shared_bytes = shared.to_bytes((p.bit_length() + 7) // 8, "big")
    key = HKDF(hashes.SHA256(), 32, None, b"NULLCRYPT-ELGAMAL").derive(shared_bytes)
    return AESGCM(key).decrypt(nonce, ct, None)


# ===========================================================================
# ECIES & ECDSA (P-256, P-384, P-521, Brainpool P-256, Curve25519)
# ===========================================================================
def ecc_generate_keypair(curve_name: str = "P-256") -> tuple[bytes, bytes]:
    if curve_name == "Curve25519":
        priv = x25519.X25519PrivateKey.generate()
    elif curve_name == "Ed25519":
        priv = ed25519.Ed25519PrivateKey.generate()
    elif curve_name == "Ed448":
        priv = ed448.Ed448PrivateKey.generate()
    elif curve_name == "X448":
        priv = x448.X448PrivateKey.generate()
    else:
        curve_cls = EC_CURVES.get(curve_name)
        if curve_cls is None:
            raise ValueError(f"Unsupported curve: {curve_name}")
        priv = ec.generate_private_key(curve_cls())

    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def ecies_encrypt(plaintext: bytes, public_pem: bytes | str) -> bytes:
    """ECIES supporting P-256, P-384, P-521, Brainpool P-256, and Curve25519 (X25519)."""
    pub = _load_pem_key(public_pem)
    if isinstance(pub, (ec.EllipticCurvePrivateKey, x25519.X25519PrivateKey)):
        pub = pub.public_key()

    if isinstance(pub, x25519.X25519PublicKey):
        eph = x25519.X25519PrivateKey.generate()
        shared = eph.exchange(pub)
        eph_pub_bytes = eph.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        mode_tag = b"ECX1"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        eph = ec.generate_private_key(pub.curve)
        shared = eph.exchange(ec.ECDH(), pub)
        eph_pub_bytes = eph.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        mode_tag = b"ECW1"
    else:
        raise ValueError("ECIES requires an EC or X25519 public key")

    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"NULLCRYPT-ECIES|" + eph_pub_bytes,
    ).derive(shared)
    nonce = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(nonce, plaintext, eph_pub_bytes)
    return mode_tag + struct.pack(">H", len(eph_pub_bytes)) + eph_pub_bytes + nonce + ct


def ecies_decrypt(ciphertext: bytes, private_pem: bytes | str) -> bytes:
    priv = _load_pem_key(private_pem)
    tag = ciphertext[:4]
    (ep_len,) = struct.unpack(">H", ciphertext[4:6])
    eph_pub_bytes = ciphertext[6 : 6 + ep_len]
    nonce = ciphertext[6 + ep_len : 6 + ep_len + 12]
    ct = ciphertext[6 + ep_len + 12 :]

    if tag == b"ECX1":
        if not isinstance(priv, x25519.X25519PrivateKey):
            raise ValueError("Expected X25519 private key")
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_bytes)
        shared = priv.exchange(eph_pub)
    elif tag == b"ECW1":
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise ValueError("Expected EllipticCurve private key")
        eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(priv.curve, eph_pub_bytes)
        shared = priv.exchange(ec.ECDH(), eph_pub)
    else:
        raise ValueError("Invalid ECIES ciphertext header")

    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"NULLCRYPT-ECIES|" + eph_pub_bytes,
    ).derive(shared)
    return AESGCM(aes_key).decrypt(nonce, ct, eph_pub_bytes)


def ecdsa_sign(message: bytes, private_pem: bytes | str) -> bytes:
    priv = _load_pem_key(private_pem)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise ValueError("ECDSA signing requires an EC private key")
    return priv.sign(message, ec.ECDSA(hashes.SHA256()))


def ecdsa_verify(message: bytes, signature: bytes, public_pem: bytes | str) -> bool:
    pub = _load_pem_key(public_pem)
    if isinstance(pub, ec.EllipticCurvePrivateKey):
        pub = pub.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError("ECDSA verification requires an EC public key")
    try:
        pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


# ===========================================================================
# Ed25519 & Ed448 Sign / Verify
# ===========================================================================
def ed_sign(message: bytes, private_pem: bytes | str) -> bytes:
    priv = _load_pem_key(private_pem)
    if isinstance(priv, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return priv.sign(message)
    raise ValueError("Expected Ed25519 or Ed448 private key")


def ed_verify(message: bytes, signature: bytes, public_pem: bytes | str) -> bool:
    pub = _load_pem_key(public_pem)
    if isinstance(pub, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        pub = pub.public_key()
    if not isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        raise ValueError("Expected Ed25519 or Ed448 public key")
    try:
        pub.verify(signature, message)
        return True
    except Exception:
        return False


# ===========================================================================
# X25519, X448 & Classic Diffie-Hellman Key Exchange (2048/4096-bit)
# ===========================================================================
def ecdh_exchange(private_pem: bytes | str, peer_public_pem: bytes | str) -> bytes:
    priv = _load_pem_key(private_pem)
    peer_pub = _load_pem_key(peer_public_pem)
    if isinstance(priv, x25519.X25519PrivateKey):
        return priv.exchange(peer_pub)
    if isinstance(priv, x448.X448PrivateKey):
        return priv.exchange(peer_pub)
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        return priv.exchange(ec.ECDH(), peer_pub)
    raise ValueError("Unsupported key exchange key type")


def dh_generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    p = _MODP_2048 if bits <= 2048 else _MODP_4096
    pn = dh.DHParameterNumbers(p, 2)
    params = pn.parameters()
    priv = params.generate_private_key()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def dh_exchange(private_pem: bytes | str, peer_public_pem: bytes | str) -> bytes:
    priv = _load_pem_key(private_pem)
    peer_pub = _load_pem_key(peer_public_pem)
    if not isinstance(priv, dh.DHPrivateKey) or not isinstance(peer_pub, dh.DHPublicKey):
        raise ValueError("Classic DH requires DHPrivateKey and DHPublicKey")
    return priv.exchange(peer_pub)
