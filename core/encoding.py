"""Complete Encoding / Decoding, Bitwise & Heuristic Auto-Detection Engine."""

from __future__ import annotations

import base64
import html
import json
import quopri
import re
import urllib.parse
import xml.sax.saxutils as xml_utils
from typing import Callable

# ---------------------------------------------------------------------------
# Base58 / Base62 / Base91 / Base92 / Base100
# ---------------------------------------------------------------------------
_B58_ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHA)}

_B62_ALPHA = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_B62_MAP = {c: i for i, c in enumerate(_B62_ALPHA)}

_B91_ALPHA = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!#$%&()*+,./:;<=>?@[]^_`{|}~\""
)
_B91_MAP = {c: i for i, c in enumerate(_B91_ALPHA)}

# Base92 printable ASCII (91 chars: ASCII 33..125 excluding " and ', plus ~ empty sentinel)
_B92_ALPHA = "".join(chr(_c) for _c in range(33, 126) if chr(_c) not in ('"', "'"))
_B92_MAP = {c: i for i, c in enumerate(_B92_ALPHA)}


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    res = []
    while n > 0:
        n, rem = divmod(n, 58)
        res.append(_B58_ALPHA[rem])
    leading = 0
    for b in data:
        if b == 0:
            leading += 1
        else:
            break
    return ("1" * leading) + "".join(reversed(res))


def b58_decode(text: str) -> bytes:
    s = text.strip()
    if not s:
        return b""
    n = 0
    for ch in s:
        if ch not in _B58_MAP:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        n = n * 58 + _B58_MAP[ch]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    leading = len(s) - len(s.lstrip("1"))
    return (b"\x00" * leading) + raw


def b62_encode(data: bytes) -> str:
    if not data:
        return ""
    n = int.from_bytes(data, "big")
    res = []
    while n > 0:
        n, rem = divmod(n, 62)
        res.append(_B62_ALPHA[rem])
    leading = 0
    for b in data:
        if b == 0:
            leading += 1
        else:
            break
    return ("0" * leading) + "".join(reversed(res))


def b62_decode(text: str) -> bytes:
    s = text.strip()
    if not s:
        return b""
    n = 0
    for ch in s:
        if ch not in _B62_MAP:
            raise ValueError(f"Invalid Base62 character: {ch!r}")
        n = n * 62 + _B62_MAP[ch]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    leading = len(s) - len(s.lstrip("0"))
    return (b"\x00" * leading) + raw


def b91_encode(data: bytes) -> str:
    b = 0
    n = 0
    out = []
    for byte in data:
        b |= byte << n
        n += 8
        if n > 13:
            v = b & 8191
            if v > 88:
                b >>= 13
                n -= 13
            else:
                v = b & 16383
                b >>= 14
                n -= 14
            out.append(_B91_ALPHA[v % 91])
            out.append(_B91_ALPHA[v // 91])
    if n:
        out.append(_B91_ALPHA[b % 91])
        if n > 7 or b > 90:
            out.append(_B91_ALPHA[b // 91])
    return "".join(out)


def b91_decode(text: str) -> bytes:
    v = -1
    b = 0
    n = 0
    out = bytearray()
    for ch in text.strip():
        if ch not in _B91_MAP:
            continue
        c = _B91_MAP[ch]
        if v < 0:
            v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n > 7:
                out.append(b & 255)
                b >>= 8
                n -= 8
            v = -1
    if v != -1:
        out.append((b | (v << n)) & 255)
    return bytes(out)


def b92_encode(data: bytes) -> str:
    if not data:
        return "~"
    bits = "".join(f"{b:08b}" for b in data)
    out = []
    for i in range(0, len(bits), 13):
        chunk = bits[i : i + 13]
        if len(chunk) < 13:
            chunk = chunk.ljust(13, "0")
        val = int(chunk, 2)
        out.append(_B92_ALPHA[val // 91])
        out.append(_B92_ALPHA[val % 91])
    # Encode exact bit-length mod 8 marker cleanly with length prefix using 2 chars
    rem_bits = len(bits) % 13
    marker = _B92_ALPHA[rem_bits]
    return marker + "".join(out)


def b92_decode(text: str) -> bytes:
    s = text.strip()
    if s == "~" or not s:
        return b""
    rem_bits = _B92_MAP[s[0]]
    body = s[1:]
    if len(body) % 2 != 0:
        raise ValueError("Invalid Base92 string length")
    bits = []
    total_pairs = len(body) // 2
    for idx in range(total_pairs):
        a = _B92_MAP[body[2 * idx]]
        b = _B92_MAP[body[2 * idx + 1]]
        val = a * 91 + b
        bits.append(f"{val:013b}")
    bitstr = "".join(bits)
    if rem_bits != 0 and total_pairs > 0:
        trim = 13 - rem_bits
        bitstr = bitstr[:-trim]
    # Trim trailing incomplete byte bits if padded
    byte_count = len(bitstr) // 8
    return bytes(int(bitstr[i * 8 : (i + 1) * 8], 2) for i in range(byte_count))


def b100_encode(data: bytes) -> str:
    """Base100 emoji encoding: maps each byte (0..255) into Unicode SMP emoji block U+1F3F7.."""
    out = []
    for b in data:
        # Standard pybase100 mapping formula: byte -> 4-byte UTF-8 F0 9F xx yy
        first = (b + 55) // 64 + 143
        second = (b + 55) % 64 + 128
        out.append(bytes([0xF0, 0x9F, first, second]).decode("utf-8"))
    return "".join(out)


def b100_decode(text: str) -> bytes:
    raw = text.strip().encode("utf-8")
    if len(raw) % 4 != 0:
        raise ValueError("Invalid Base100 emoji byte alignment")
    out = bytearray()
    for i in range(0, len(raw), 4):
        if raw[i] != 0xF0 or raw[i + 1] != 0x9F:
            raise ValueError("Invalid Base100 emoji codepoint")
        b = (raw[i + 2] - 143) * 64 + (raw[i + 3] - 128) - 55
        if not (0 <= b <= 255):
            raise ValueError("Out-of-range Base100 emoji codepoint")
        out.append(b)
    return bytes(out)


# ---------------------------------------------------------------------------
# Morse / Braille / NATO / Pig Latin / ROT
# ---------------------------------------------------------------------------
MORSE_MAP = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    "\"": ".-..-.", "$": "...-..-", "@": ".--.-.",
}
MORSE_REV = {v: k for k, v in MORSE_MAP.items()}

BRAILLE_MAP = {
    "a": "⠁", "b": "⠃", "c": "⠉", "d": "⠙", "e": "⠑", "f": "⠋", "g": "⠛",
    "h": "⠓", "i": "⠊", "j": "⠚", "k": "⠅", "l": "⠇", "m": "⠍", "n": "⠝",
    "o": "⠕", "p": "⠏", "q": "⠟", "r": "⠗", "s": "⠎", "t": "⠞", "u": "⠥",
    "v": "⠧", "w": "⠺", "x": "⠭", "y": "⠽", "z": "⠵",
    "1": "⠼⠁", "2": "⠼⠃", "3": "⠼⠉", "4": "⠼⠙", "5": "⠼⠑",
    "6": "⠼⠋", "7": "⠼⠛", "8": "⠼⠓", "9": "⠼⠊", "0": "⠼⠚",
    " ": "⠀", ",": "⠂", ";": "⠆", ":": "⠒", ".": "⠲", "!": "⠖",
    "?": "⠦", "'": "⠄", "-": "⠤", "/": "⠌",
}
BRAILLE_REV = {v: k for k, v in BRAILLE_MAP.items() if len(v) == 1}
BRAILLE_NUM_REV = {"⠁": "1", "⠃": "2", "⠉": "3", "⠙": "4", "⠑": "5", "⠋": "6", "⠛": "7", "⠓": "8", "⠊": "9", "⠚": "0"}

NATO_MAP = {
    "A": "Alfa", "B": "Bravo", "C": "Charlie", "D": "Delta", "E": "Echo",
    "F": "Foxtrot", "G": "Golf", "H": "Hotel", "I": "India", "J": "Juliett",
    "K": "Kilo", "L": "Lima", "M": "Mike", "N": "November", "O": "Oscar",
    "P": "Papa", "Q": "Quebec", "R": "Romeo", "S": "Sierra", "T": "Tango",
    "U": "Uniform", "V": "Victor", "W": "Whiskey", "X": "X-ray", "Y": "Yankee",
    "Z": "Zulu",
    "0": "Zero", "1": "One", "2": "Two", "3": "Three", "4": "Four",
    "5": "Five", "6": "Six", "7": "Seven", "8": "Eight", "9": "Nine",
}
NATO_REV = {v.upper(): k for k, v in NATO_MAP.items()}


def morse_encode(text: str) -> str:
    words = text.upper().split(" ")
    out = []
    for w in words:
        chars = [MORSE_MAP.get(ch, ch) for ch in w]
        out.append(" ".join(chars))
    return " / ".join(out)


def morse_decode(text: str) -> str:
    words = text.strip().split("/")
    out = []
    for w in words:
        tokens = w.strip().split()
        out.append("".join(MORSE_REV.get(tok, tok) for tok in tokens))
    return " ".join(out)


def braille_encode(text: str) -> str:
    return "".join(BRAILLE_MAP.get(ch.lower(), ch) for ch in text)


def braille_decode(text: str) -> str:
    out = []
    i = 0
    while i < len(text):
        if text[i] == "⠼" and i + 1 < len(text) and text[i + 1] in BRAILLE_NUM_REV:
            out.append(BRAILLE_NUM_REV[text[i + 1]])
            i += 2
            continue
        out.append(BRAILLE_REV.get(text[i], text[i]))
        i += 1
    return "".join(out)


def nato_encode(text: str) -> str:
    out = []
    for ch in text.upper():
        if ch == " ":
            out.append("/")
        elif ch in NATO_MAP:
            out.append(NATO_MAP[ch])
        else:
            out.append(ch)
    return " ".join(out)


def nato_decode(text: str) -> str:
    out = []
    for tok in text.strip().split():
        if tok == "/":
            out.append(" ")
        else:
            out.append(NATO_REV.get(tok.upper(), tok))
    return "".join(out)


def pig_latin_encode(text: str) -> str:
    vowels = set("aeiouAEIOU")

    def conv(m: re.Match) -> str:
        w = m.group(0)
        if w[0] in vowels:
            return w + "way"
        idx = 0
        while idx < len(w) and w[idx] not in vowels:
            idx += 1
        return w[idx:] + w[:idx] + "ay"

    return re.sub(r"[A-Za-z]+", conv, text)


def pig_latin_decode(text: str) -> str:
    def conv(m: re.Match) -> str:
        w = m.group(0)
        lw = w.lower()
        if lw.endswith("way") and len(w) > 3:
            return w[:-3]
        if lw.endswith("ay") and len(w) > 2:
            core = w[:-2]
            return core[-1] + core[:-1] if len(core) > 1 else core
        return w

    return re.sub(r"[A-Za-z]+", conv, text)


def rot_n(text: str, alpha_shift: int = 0, digit_shift: int = 0) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + alpha_shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + alpha_shift) % 26 + 65))
        elif "0" <= ch <= "9":
            out.append(chr((ord(ch) - 48 + digit_shift) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def rot47(text: str) -> str:
    return "".join(
        chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c
        for c in text
    )


def uu_encode(data: bytes, filename: str = "data.bin") -> str:
    lines = [f"begin 644 {filename}"]
    for i in range(0, len(data), 45):
        chunk = data[i : i + 45]
        n = len(chunk)
        padded = chunk + b"\x00" * ((3 - len(chunk) % 3) % 3)
        enc_chars = [chr(32 + n) if n else "`"]
        for j in range(0, len(padded), 3):
            v = (padded[j] << 16) | (padded[j + 1] << 8) | padded[j + 2]
            for s in (18, 12, 6, 0):
                b6 = (v >> s) & 0x3F
                enc_chars.append("`" if b6 == 0 else chr(b6 + 32))
        lines.append("".join(enc_chars))
    lines.append("`")
    lines.append("end")
    return "\n".join(lines)


def uu_decode(text: str) -> bytes:
    out = bytearray()
    for line in text.splitlines():
        line = line.rstrip("\r\n")
        if not line or line.startswith("begin ") or line == "end" or line == "`":
            continue
        n = 0 if line[0] == "`" else (ord(line[0]) - 32) & 0x3F
        if n == 0:
            continue
        body = line[1:]
        decoded = bytearray()
        for i in range(0, len(body), 4):
            grp = body[i : i + 4].ljust(4, "`")
            vals = [0 if c == "`" else (ord(c) - 32) & 0x3F for c in grp]
            v = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3]
            decoded.extend([(v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF])
        out.extend(decoded[:n])
    return bytes(out)


def _bitwise_op(data: bytes, op: str, mask_bytes: bytes) -> bytes:
    if op == "NOT":
        return bytes((~b) & 0xFF for b in data)
    if not mask_bytes:
        mask_bytes = b"\xff"
    mlen = len(mask_bytes)
    if op == "AND":
        return bytes(data[i] & mask_bytes[i % mlen] for i in range(len(data)))
    if op == "OR":
        return bytes(data[i] | mask_bytes[i % mlen] for i in range(len(data)))
    if op == "XOR":
        return bytes(data[i] ^ mask_bytes[i % mlen] for i in range(len(data)))
    raise ValueError(f"Unknown bitwise op: {op}")


# ---------------------------------------------------------------------------
# Unified Registry
# ---------------------------------------------------------------------------
def _enc_text(fn: Callable[[str], str]):
    return (
        lambda data, **opts: fn(data.decode("utf-8", errors="replace")).encode("utf-8"),
        fn,
    )


ENCODING_REGISTRY: dict[str, tuple[Callable[..., bytes], Callable[..., bytes]]] = {
    "Base16 (Hex)": (
        lambda d, **o: d.hex().encode("ascii"),
        lambda d, **o: bytes.fromhex(re.sub(r"\s+", "", d.decode("ascii"))),
    ),
    "Base32": (
        lambda d, **o: base64.b32encode(d),
        lambda d, **o: base64.b32decode(d.strip()),
    ),
    "Base58": (
        lambda d, **o: b58_encode(d).encode("ascii"),
        lambda d, **o: b58_decode(d.decode("ascii")),
    ),
    "Base62": (
        lambda d, **o: b62_encode(d).encode("ascii"),
        lambda d, **o: b62_decode(d.decode("ascii")),
    ),
    "Base64": (
        lambda d, **o: base64.b64encode(d),
        lambda d, **o: base64.b64decode(d.strip()),
    ),
    "Base64url": (
        lambda d, **o: base64.urlsafe_b64encode(d),
        lambda d, **o: base64.urlsafe_b64decode(d.strip()),
    ),
    "Base85 (Ascii85)": (
        lambda d, **o: base64.a85encode(d),
        lambda d, **o: base64.a85decode(d.strip()),
    ),
    "Base91": (
        lambda d, **o: b91_encode(d).encode("ascii"),
        lambda d, **o: b91_decode(d.decode("ascii")),
    ),
    "Base92": (
        lambda d, **o: b92_encode(d).encode("ascii"),
        lambda d, **o: b92_decode(d.decode("ascii")),
    ),
    "Base100 (Emoji)": (
        lambda d, **o: b100_encode(d).encode("utf-8"),
        lambda d, **o: b100_decode(d.decode("utf-8")),
    ),
    "Binary (8-bit)": (
        lambda d, **o: " ".join(f"{b:08b}" for b in d).encode("ascii"),
        lambda d, **o: bytes(int(s[i : i + 8], 2) for s in [re.sub(r"\s+", "", d.decode("ascii"))] for i in range(0, len(s), 8)),
    ),
    "Octal": (
        lambda d, **o: " ".join(f"{b:03o}" for b in d).encode("ascii"),
        lambda d, **o: bytes(int(tok, 8) for tok in d.decode("ascii").split()),
    ),
    "Decimal": (
        lambda d, **o: " ".join(str(b) for b in d).encode("ascii"),
        lambda d, **o: bytes(int(tok, 10) for tok in d.decode("ascii").split()),
    ),
    "URL Encoding": (
        lambda d, **o: urllib.parse.quote(d.decode("utf-8", errors="replace")).encode("ascii"),
        lambda d, **o: urllib.parse.unquote(d.decode("ascii")).encode("utf-8"),
    ),
    "HTML Entities": (
        lambda d, **o: html.escape(d.decode("utf-8", errors="replace"), quote=True).encode("utf-8"),
        lambda d, **o: html.unescape(d.decode("utf-8")).encode("utf-8"),
    ),
    "Unicode Escape": (
        lambda d, **o: "".join(f"\\u{ord(c):04x}" if ord(c) < 0x10000 else f"\\U{ord(c):08x}" for c in d.decode("utf-8", errors="replace")).encode("ascii"),
        lambda d, **o: d.decode("ascii").encode("utf-8").decode("unicode_escape").encode("utf-8"),
    ),
    "UTF-8 Bytes": (
        lambda d, **o: " ".join(f"0x{b:02X}" for b in d.decode("utf-8", errors="replace").encode("utf-8")).encode("ascii"),
        lambda d, **o: bytes(int(x, 16) for x in d.decode("ascii").split()),
    ),
    "UTF-16 LE": (
        lambda d, **o: d.decode("utf-8", errors="replace").encode("utf-16-le").hex().encode("ascii"),
        lambda d, **o: bytes.fromhex(d.decode("ascii").strip()).decode("utf-16-le").encode("utf-8"),
    ),
    "UTF-16 BE": (
        lambda d, **o: d.decode("utf-8", errors="replace").encode("utf-16-be").hex().encode("ascii"),
        lambda d, **o: bytes.fromhex(d.decode("ascii").strip()).decode("utf-16-be").encode("utf-8"),
    ),
    "UTF-32": (
        lambda d, **o: d.decode("utf-8", errors="replace").encode("utf-32-be").hex().encode("ascii"),
        lambda d, **o: bytes.fromhex(d.decode("ascii").strip()).decode("utf-32-be").encode("utf-8"),
    ),
    "Morse Code": (
        lambda d, **o: morse_encode(d.decode("utf-8", errors="replace")).encode("utf-8"),
        lambda d, **o: morse_decode(d.decode("utf-8")).encode("utf-8"),
    ),
    "Braille (Grade 1)": (
        lambda d, **o: braille_encode(d.decode("utf-8", errors="replace")).encode("utf-8"),
        lambda d, **o: braille_decode(d.decode("utf-8")).encode("utf-8"),
    ),
    "NATO Phonetic": (
        lambda d, **o: nato_encode(d.decode("utf-8", errors="replace")).encode("utf-8"),
        lambda d, **o: nato_decode(d.decode("utf-8")).encode("utf-8"),
    ),
    "Pig Latin": (
        lambda d, **o: pig_latin_encode(d.decode("utf-8", errors="replace")).encode("utf-8"),
        lambda d, **o: pig_latin_decode(d.decode("utf-8")).encode("utf-8"),
    ),
    "ROT5": (
        lambda d, **o: rot_n(d.decode("utf-8", errors="replace"), 0, 5).encode("utf-8"),
        lambda d, **o: rot_n(d.decode("utf-8"), 0, 5).encode("utf-8"),
    ),
    "ROT13": (
        lambda d, **o: rot_n(d.decode("utf-8", errors="replace"), 13, 0).encode("utf-8"),
        lambda d, **o: rot_n(d.decode("utf-8"), 13, 0).encode("utf-8"),
    ),
    "ROT18": (
        lambda d, **o: rot_n(d.decode("utf-8", errors="replace"), 13, 5).encode("utf-8"),
        lambda d, **o: rot_n(d.decode("utf-8"), 13, 5).encode("utf-8"),
    ),
    "ROT47": (
        lambda d, **o: rot47(d.decode("utf-8", errors="replace")).encode("utf-8"),
        lambda d, **o: rot47(d.decode("utf-8")).encode("utf-8"),
    ),
    "UUencoding": (
        lambda d, **o: uu_encode(d).encode("ascii"),
        lambda d, **o: uu_decode(d.decode("ascii")),
    ),
    "Quoted-Printable": (
        lambda d, **o: quopri.encodestring(d),
        lambda d, **o: quopri.decodestring(d),
    ),
    "MIME Encoding": (
        lambda d, **o: f"=?utf-8?B?{base64.b64encode(d).decode('ascii')}?=".encode("ascii"),
        lambda d, **o: base64.b64decode(re.sub(r"^=\?[^?]+\?[bB]\?|\?=$", "", d.decode("ascii").strip())),
    ),
    "JSON String Escape": (
        lambda d, **o: json.dumps(d.decode("utf-8", errors="replace"), ensure_ascii=True).encode("ascii"),
        lambda d, **o: str(json.loads(d.decode("utf-8"))).encode("utf-8"),
    ),
    "XML Escape": (
        lambda d, **o: xml_utils.escape(d.decode("utf-8", errors="replace"), {'"': "&quot;", "'": "&apos;"}).encode("utf-8"),
        lambda d, **o: xml_utils.unescape(d.decode("utf-8"), {"&quot;": '"', "&apos;": "'"}).encode("utf-8"),
    ),
    "Punycode (IDN)": (
        lambda d, **o: d.decode("utf-8").encode("idna"),
        lambda d, **o: d.decode("idna").encode("utf-8"),
    ),
    "Int <-> Bytes (Big Endian)": (
        lambda d, **o: str(int.from_bytes(d, "big")).encode("ascii"),
        lambda d, **o: int(d.decode("ascii").strip()).to_bytes(max(1, (int(d.decode("ascii").strip()).bit_length() + 7) // 8), "big"),
    ),
    "Int <-> Bytes (Little Endian)": (
        lambda d, **o: str(int.from_bytes(d, "little")).encode("ascii"),
        lambda d, **o: int(d.decode("ascii").strip()).to_bytes(max(1, (int(d.decode("ascii").strip()).bit_length() + 7) // 8), "little"),
    ),
    "Bitwise NOT": (
        lambda d, **o: _bitwise_op(d, "NOT", b""),
        lambda d, **o: _bitwise_op(d, "NOT", b""),
    ),
    "Bitwise AND": (
        lambda d, **o: _bitwise_op(d, "AND", o.get("mask", b"\xff")),
        lambda d, **o: _bitwise_op(d, "AND", o.get("mask", b"\xff")),
    ),
    "Bitwise OR": (
        lambda d, **o: _bitwise_op(d, "OR", o.get("mask", b"\x00")),
        lambda d, **o: _bitwise_op(d, "OR", o.get("mask", b"\x00")),
    ),
    "Bitwise XOR": (
        lambda d, **o: _bitwise_op(d, "XOR", o.get("mask", b"\xaa")),
        lambda d, **o: _bitwise_op(d, "XOR", o.get("mask", b"\xaa")),
    ),
}


def list_encodings() -> list[str]:
    return list(ENCODING_REGISTRY.keys())


def encode_data(encoding_name: str, data: bytes, **opts) -> bytes:
    if encoding_name not in ENCODING_REGISTRY:
        raise KeyError(f"Unknown encoding: {encoding_name}")
    return ENCODING_REGISTRY[encoding_name][0](data, **opts)


def decode_data(encoding_name: str, data: bytes, **opts) -> bytes:
    if encoding_name not in ENCODING_REGISTRY:
        raise KeyError(f"Unknown encoding: {encoding_name}")
    return ENCODING_REGISTRY[encoding_name][1](data, **opts)


def chain_encode(encodings: list[tuple[str, dict]], data: bytes) -> bytes:
    cur = data
    for name, opts in encodings:
        cur = encode_data(name, cur, **opts)
    return cur


def chain_decode(encodings: list[tuple[str, dict]], data: bytes) -> bytes:
    cur = data
    for name, opts in reversed(encodings):
        cur = decode_data(name, cur, **opts)
    return cur


def detect_encoding(text: str) -> list[tuple[str, float, str]]:
    """Heuristic analysis returning ranked [(encoding_name, confidence, preview_decode)]."""
    s = text.strip()
    if not s:
        return []
    candidates: list[tuple[str, float, str]] = []

    if s.startswith("begin ") and "\nend" in s:
        try:
            dec = uu_decode(s).decode("utf-8", errors="replace")
            candidates.append(("UUencoding", 0.99, dec[:120]))
        except Exception:
            pass

    if s.startswith("=?") and s.endswith("?="):
        try:
            dec = decode_data("MIME Encoding", s.encode("ascii")).decode("utf-8", errors="replace")
            candidates.append(("MIME Encoding", 0.98, dec[:120]))
        except Exception:
            pass

    if re.fullmatch(r"[01\s]+", s) and len(re.sub(r"\s+", "", s)) % 8 == 0:
        try:
            dec = decode_data("Binary (8-bit)", s.encode("ascii")).decode("utf-8", errors="replace")
            candidates.append(("Binary (8-bit)", 0.96, dec[:120]))
        except Exception:
            pass

    if re.fullmatch(r"[.\-\s/]+", s) and ("." in s or "-" in s):
        dec = morse_decode(s)
        candidates.append(("Morse Code", 0.95, dec[:120]))

    if all(0x2800 <= ord(c) <= 0x28FF or c.isspace() for c in s):
        candidates.append(("Braille (Grade 1)", 0.95, braille_decode(s)[:120]))

    if "%" in s and re.search(r"%[0-9A-Fa-f]{2}", s):
        dec = urllib.parse.unquote(s)
        candidates.append(("URL Encoding", 0.90, dec[:120]))

    if re.search(r"&[a-zA-Z0-9#]+;", s):
        dec = html.unescape(s)
        if dec != s:
            candidates.append(("HTML Entities", 0.88, dec[:120]))

    if "\\u" in s:
        try:
            dec = s.encode("utf-8").decode("unicode_escape")
            candidates.append(("Unicode Escape", 0.88, dec[:120]))
        except Exception:
            pass

    if re.fullmatch(r"[0-9A-Fa-f\s]+", s) and len(re.sub(r"\s+", "", s)) % 2 == 0 and len(s) >= 4:
        try:
            raw = bytes.fromhex(re.sub(r"\s+", "", s))
            printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in raw) / max(1, len(raw))
            candidates.append(("Base16 (Hex)", 0.75 + 0.2 * printable, raw.decode("utf-8", errors="replace")[:120]))
        except Exception:
            pass

    if re.fullmatch(r"[A-Z2-7=\s]+", s) and len(re.sub(r"\s+", "", s)) % 8 == 0:
        try:
            raw = base64.b32decode(s)
            candidates.append(("Base32", 0.85, raw.decode("utf-8", errors="replace")[:120]))
        except Exception:
            pass

    if re.fullmatch(r"[A-Za-z0-9+/=\s]+", s) and len(re.sub(r"\s+", "", s)) % 4 == 0 and len(s) >= 4:
        try:
            raw = base64.b64decode(s, validate=True)
            printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in raw) / max(1, len(raw))
            candidates.append(("Base64", 0.65 + 0.3 * printable, raw.decode("utf-8", errors="replace")[:120]))
        except Exception:
            pass

    if re.fullmatch(r"[A-Za-z0-9\-_=\s]+", s) and ("-" in s or "_" in s):
        try:
            raw = base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
            candidates.append(("Base64url", 0.80, raw.decode("utf-8", errors="replace")[:120]))
        except Exception:
            pass

    try:
        raw_b100 = b100_decode(s)
        candidates.append(("Base100 (Emoji)", 0.97, raw_b100.decode("utf-8", errors="replace")[:120]))
    except Exception:
        pass

    if re.fullmatch(r"[\d\s]+", s) and len(s.split()) >= 2:
        nums = [int(t) for t in s.split()]
        if all(0 <= n <= 255 for n in nums):
            candidates.append(("Decimal", 0.72, bytes(nums).decode("utf-8", errors="replace")[:120]))

    if s.startswith("xn--"):
        try:
            candidates.append(("Punycode (IDN)", 0.94, s.encode("ascii").decode("idna")))
        except Exception:
            pass

    candidates.sort(key=lambda x: x[1], reverse=True)
    return candidates
