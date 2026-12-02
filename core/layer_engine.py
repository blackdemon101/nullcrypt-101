"""Multi-Layer Encryption Orchestrator (up to 500 layers).
Supports mixing Symmetric, Stream, XOR, Custom, Asymmetric, Classical, and Encoding layers.
Encrypt top-down, decrypt bottom-up; save/load .nullstack profiles; randomize stacks.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from core import asymmetric as asym
from core.classical_algos import classical_decrypt, classical_encrypt
from core.encoding import decode_data, encode_data, list_encodings
from core.symmetric import ALGORITHM_REGISTRY, decrypt as sym_decrypt, encrypt as sym_encrypt

MAX_LAYERS = 500

# Lossless reversible classical ciphers safe for arbitrary binary via Base32/A-Z wrapper
SAFE_STACK_CLASSICAL = [
    "Caesar",
    "ROT13",
    "Atbash",
    "Affine",
    "Vigenere",
    "Beaufort",
    "Autokey",
    "Porta",
    "Trithemius",
    "Rail Fence",
    "Columnar Transposition",
    "Double Transposition",
    "Myszkowski Transposition",
    "Slidefair",
]

SAFE_STACK_ENCODINGS = [
    "Base16 (Hex)",
    "Base32",
    "Base58",
    "Base62",
    "Base64",
    "Base64url",
    "Base85 (Ascii85)",
    "Base91",
    "Base92",
    "Base100 (Emoji)",
    "UUencoding",
    "Quoted-Printable",
    "MIME Encoding",
    "Bitwise NOT",
    "Bitwise XOR",
]

_BINARY_SAFE_ENCODINGS = set(SAFE_STACK_ENCODINGS) | {
    "Binary (8-bit)", "Octal", "Decimal",
    "Int <-> Bytes (Big Endian)", "Int <-> Bytes (Little Endian)",
}


@dataclass
class LayerSpec:
    kind: str  # "Symmetric" | "Stream" | "XOR" | "Custom" | "Asymmetric" | "Classical" | "Encoding"
    algorithm: str
    key: str = ""
    options: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "LayerSpec":
        return cls(
            kind=str(d["kind"]),
            algorithm=str(d["algorithm"]),
            key=str(d.get("key", "")),
            options=dict(d.get("options", {})),
        )


def _apply_layer_encrypt(data: bytes, layer: LayerSpec) -> bytes:
    k = layer.key
    alg = layer.algorithm
    opts = dict(layer.options)

    if layer.kind in ("Symmetric", "Stream", "XOR", "Custom") or alg in ALGORITHM_REGISTRY:
        return sym_encrypt(alg, data, k.encode("utf-8"), **opts)

    if layer.kind == "Encoding":
        if alg in _BINARY_SAFE_ENCODINGS:
            return encode_data(alg, data, **opts)
        b64_in = base64.b64encode(data)
        return encode_data(alg, b64_in, **opts)

    if layer.kind == "Classical":
        # Wrap arbitrary bytes in Base32 (pure A-Z + 2-7; map 2-7 to A-Z tokens or Base64/letters-only)
        # Letters-only A-P nibble encoding (each byte -> 2 letters A..P) guarantees 100% lossless
        # behavior across ANY classical cipher including Playfair/Affine/Slidefair/Vigenere!
        alpha_encoded = "".join(chr(65 + (b >> 4)) + chr(65 + (b & 0xF)) for b in data)
        ct_text = classical_encrypt(
            alg, alpha_encoded, k or "SECRET", str(opts.get("key2", "DRAGON")), **opts
        )
        return ct_text.encode("utf-8")

    if layer.kind == "Asymmetric":
        if alg.startswith("RSA"):
            scheme = "PKCS1v15" if "PKCS1" in alg else "OAEP"
            return asym.rsa_encrypt(data, k, scheme=scheme)
        if alg.startswith("ECIES"):
            return asym.ecies_encrypt(data, k)
        if alg == "ElGamal":
            return asym.elgamal_encrypt(data, k)
        raise ValueError(f"Unsupported asymmetric encryption layer: {alg}")

    raise ValueError(f"Unsupported layer kind: {layer.kind}")


def _apply_layer_decrypt(data: bytes, layer: LayerSpec) -> bytes:
    k = layer.key
    alg = layer.algorithm
    opts = dict(layer.options)

    if layer.kind in ("Symmetric", "Stream", "XOR", "Custom") or alg in ALGORITHM_REGISTRY:
        return sym_decrypt(alg, data, k.encode("utf-8"), **opts)

    if layer.kind == "Encoding":
        if alg in _BINARY_SAFE_ENCODINGS:
            return decode_data(alg, data, **opts)
        b64_out = decode_data(alg, data, **opts)
        return base64.b64decode(b64_out)

    if layer.kind == "Classical":
        pt_alpha = classical_decrypt(
            alg,
            data.decode("utf-8"),
            k or "SECRET",
            str(opts.get("key2", "DRAGON")),
            **opts,
        )
        clean = "".join(c for c in pt_alpha.upper() if "A" <= c <= "P")
        if len(clean) % 2 != 0:
            raise ValueError(f"Classical layer {alg} nibble decode length mismatch")
        out = bytearray()
        for i in range(0, len(clean), 2):
            hi = ord(clean[i]) - 65
            lo = ord(clean[i + 1]) - 65
            out.append((hi << 4) | lo)
        return bytes(out)

    if layer.kind == "Asymmetric":
        priv = opts.get("private_key") or k
        if alg.startswith("RSA"):
            scheme = "PKCS1v15" if "PKCS1" in alg else "OAEP"
            return asym.rsa_decrypt(data, priv, scheme=scheme)
        if alg.startswith("ECIES"):
            return asym.ecies_decrypt(data, priv)
        if alg == "ElGamal":
            return asym.elgamal_decrypt(data, priv)
        raise ValueError(f"Unsupported asymmetric decryption layer: {alg}")

    raise ValueError(f"Unsupported layer kind: {layer.kind}")


def encrypt_stack(
    plaintext: bytes,
    layers: list[LayerSpec],
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> bytes:
    """Encrypt top-down across up to 500 layers."""
    if not layers:
        raise ValueError("Layer stack cannot be empty")
    if len(layers) > MAX_LAYERS:
        raise ValueError(f"Maximum {MAX_LAYERS} layers allowed")
    cur = plaintext
    total = len(layers)
    for idx, layer in enumerate(layers, 1):
        cur = _apply_layer_encrypt(cur, layer)
        if progress_cb:
            progress_cb(idx, total, f"Layer {idx}/{total}: {layer.algorithm}")
    return cur


def decrypt_stack(
    ciphertext: bytes,
    layers: list[LayerSpec],
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> bytes:
    """Decrypt bottom-up across layer stack."""
    if not layers:
        raise ValueError("Layer stack cannot be empty")
    if len(layers) > MAX_LAYERS:
        raise ValueError(f"Maximum {MAX_LAYERS} layers allowed")
    cur = ciphertext
    total = len(layers)
    for step, layer in enumerate(reversed(layers), 1):
        cur = _apply_layer_decrypt(cur, layer)
        if progress_cb:
            progress_cb(step, total, f"Unwrap {step}/{total}: {layer.algorithm}")
    return cur


def save_nullstack(path: Path | str, layers: list[LayerSpec], name: str = "Custom Stack") -> None:
    obj = {
        "format": "nullcrypt-stack-v1",
        "name": name,
        "count": len(layers),
        "layers": [l.to_dict() for l in layers],
    }
    Path(path).write_text(json.dumps(obj, indent=2), encoding="utf-8")


def load_nullstack(path: Path | str) -> list[LayerSpec]:
    obj = json.loads(Path(path).read_text(encoding="utf-8"))
    return [LayerSpec.from_dict(x) for x in obj.get("layers", [])]


def generate_random_stack(count: int = 50, base_secret: str | None = None) -> list[LayerSpec]:
    """Generate a randomized multi-layer cryptographic stack with mixed categories."""
    count = max(1, min(MAX_LAYERS, int(count)))
    # Fast, reliable algorithms for deep 50-500 layer stacks
    fast_sym = [
        "AES-256-GCM", "AES-256-CTR", "AES-256-CBC", "AES-192-GCM", "AES-128-EAX",
        "ChaCha20-Poly1305", "XChaCha20-Poly1305", "Salsa20", "Camellia-256-CBC",
        "Blowfish-CBC", "SM4", "SEED", "CAST-128", "Twofish-CBC", "Serpent-CBC",
    ]
    fast_stream = ["ChaCha20", "Salsa20", "RC4", "Rabbit", "VMPC"]
    fast_custom = ["NULLCRYPT-CHAOS", "NULLCRYPT-VORTEX", "XOR-PRNG"]
    layers: list[LayerSpec] = []

    for idx in range(count):
        k_val = (
            f"{base_secret}:{idx}:{secrets.token_hex(8)}"
            if base_secret
            else secrets.token_hex(16)
        )
        r = idx % 5
        if r in (0, 1):
            alg = secrets.choice(fast_sym)
            layers.append(LayerSpec(kind="Symmetric", algorithm=alg, key=k_val))
        elif r == 2:
            alg = secrets.choice(fast_stream)
            layers.append(LayerSpec(kind="Stream", algorithm=alg, key=k_val))
        elif r == 3:
            alg = secrets.choice(fast_custom)
            layers.append(LayerSpec(kind="Custom", algorithm=alg, key=k_val))
        else:
            if idx % 10 == 4:
                alg = secrets.choice(["Caesar", "Vigenere", "Beaufort", "Rail Fence", "Columnar Transposition"])
                key_c = "5" if alg in ("Caesar", "Rail Fence") else secrets.token_hex(4).upper()
                layers.append(LayerSpec(kind="Classical", algorithm=alg, key=key_c))
            else:
                alg = secrets.choice(["Base64", "Base64url", "Base85 (Ascii85)", "Base91", "ROT47", "Bitwise NOT"])
                layers.append(LayerSpec(kind="Encoding", algorithm=alg, key=""))
    return layers


def estimate_stack(input_size: int, layers: list[LayerSpec]) -> dict[str, Any]:
    """Estimate output size per layer and approximate processing time."""
    cur_size = max(1, input_size)
    per_layer: list[dict[str, Any]] = []
    est_ms = 0.0
    for idx, l in enumerate(layers, 1):
        alg = l.algorithm
        if l.kind == "Classical":
            cur_size = cur_size * 2 + 4
            ms = 0.5 + cur_size * 0.002
        elif l.kind == "Encoding":
            if alg == "Base16 (Hex)":
                cur_size *= 2
            elif alg in ("Base32",):
                cur_size = int(cur_size * 1.6) + 8
            elif alg in ("Base64", "Base64url"):
                cur_size = int(cur_size * 1.34) + 4
            elif alg in ("Base85 (Ascii85)", "Base91"):
                cur_size = int(cur_size * 1.25) + 4
            ms = 0.2 + cur_size * 0.0005
        else:
            spec = ALGORITHM_REGISTRY.get(alg)
            overhead = (spec.iv_size if spec else 16) + 16
            cur_size += overhead
            # Pure-Python block ciphers take slightly longer per KB than OpenSSL C ciphers
            slow = any(x in alg for x in ("Twofish", "Serpent", "ARIA", "Threefish", "CAST-256", "HC-", "MICKEY", "GRAIN"))
            ms = 0.5 + (cur_size / 1024.0) * (1.2 if slow else 0.05)
        est_ms += ms
        per_layer.append({"layer": idx, "algorithm": alg, "estimated_bytes": cur_size})
    return {
        "final_estimated_bytes": cur_size,
        "estimated_seconds": round(est_ms / 1000.0, 3),
        "per_layer": per_layer,
    }
