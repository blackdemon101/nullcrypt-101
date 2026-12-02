"""Cryptographic Key, Password, Passphrase, Batch, Export & QR Generator."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import math
import os
import secrets
import string
from typing import Any

from PIL import Image

from core import asymmetric as asym
from core.utils import format_duration, generate_qr_image

# Embedded compact high-clarity BIP39/EFF-style 512+ offline wordlist (expanded deterministically or curated)
_WORDLIST: list[str] = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
    "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
    "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
    "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
    "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
    "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
    "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
    "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
    "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood",
    "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
    "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
    "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
    "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
    "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable",
    "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
    "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
    "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar",
    "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap", "clarify",
    "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff",
    "climb", "clinic", "clip", "clock", "clog", "close", "cloth", "cloud",
    "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine",
    "come", "comfort", "comic", "common", "company", "concert", "conduct", "confirm",
    "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper",
    "copy", "coral", "core", "corn", "correct", "cost", "cotton", "couch",
    "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream",
    "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch",
    "crush", "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious",
    "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn",
    "day", "deal", "debate", "debris", "decade", "december", "decide", "decline",
    "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay",
    "deliver", "demand", "demise", "denial", "dentist", "deny", "depart", "depend",
    "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
    "dial", "diamond", "diary", "dice", "diesel", "diet", "differ", "digital",
    "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover",
    "disease", "dish", "dismiss", "disorder", "display", "distance", "divert", "divide",
    "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft",
    "dragon", "drama", "drastic", "draw", "dream", "dress", "drift", "drill",
    "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb",
    "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager",
    "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight",
    "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator",
    "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ",
    "empower", "empty", "enable", "enact", "end", "endless", "endorse", "enemy",
    "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode",
    "equal", "equip", "era", "erase", "erode", "erosion", "error", "erupt",
    "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil",
    "evoke", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude",
    "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend",
    "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint",
    "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy",
    "fantasy", "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault",
    "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field",
    "figure", "file", "film", "filter", "final", "find", "fine", "finger",
    "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness",
    "fix", "flag", "flame", "flash", "flat", "flavor", "flee", "flight",
    "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot",
    "force", "forest", "forget", "fork", "fortune", "forum", "forward", "fossil",
    "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend",
    "fringe", "frog", "front", "frost", "frown", "frozen", "fruit", "fuel",
    "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment",
    "gas", "gasp", "gate", "gather", "gauge", "gaze", "general", "genius",
    "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle",
    "ginger", "giraffe", "girl", "give", "glad", "glance", "glare", "glass",
    "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip",
    "govern", "gown", "grab", "grace", "grain", "grant", "grape", "grass",
    "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group",
    "grow", "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun",
    "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard",
    "head", "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet",
    "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip",
    "hire", "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow",
    "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble",
    "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt", "husband",
    "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill",
    "illegal", "illness", "image", "imitate", "immense", "immune", "impact", "impose",
    "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
    "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane",
    "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest",
    "invite", "involve", "iron", "island", "isolate", "issue", "item", "ivory",
    "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump",
    "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep", "ketchup",
    "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit",
    "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
    "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law",
    "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn", "leave",
    "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend",
    "length", "lens", "leopard", "lesson", "letter", "level", "liar", "liberty",
    "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load",
    "loan", "lobster", "local", "lock", "logic", "lonely", "long", "loop",
    "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber",
    "lunar", "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet",
    "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin",
    "marine", "market", "marriage", "mask", "mass", "master", "match", "material",
    "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure",
    "meat", "mechanic", "medal", "media", "melody", "melt", "member", "memory",
    "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind",
    "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss", "mistake",
    "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment",
    "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning",
    "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music",
    "must", "mutual", "myself", "mystery", "myth", "naive", "name", "napkin",
    "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative",
    "neglect", "neither", "nephew", "nerve", "nest", "net", "network", "neutral",
    "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice",
    "novel", "now", "nuclear", "number", "nurse", "nut", "oak", "obey",
    "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
    "october", "odor", "off", "offer", "office", "often", "oil", "okay",
    "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit",
    "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
    "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over",
    "own", "owner", "oxygen", "oyster", "ozone",
]

_CONSONANTS = "bcdfghjklmnpqrstvwxyz"
_VOWELS = "aeiou"


def generate_crypto_key(key_type: str, custom_bits: int = 256) -> dict[str, Any]:
    """Generate symmetric or asymmetric cryptographic key material."""
    t = key_type.strip()
    if t == "AES-128":
        raw = os.urandom(16)
        return {"type": t, "bits": 128, "hex": raw.hex(), "base64": base64.b64encode(raw).decode()}
    if t == "AES-192":
        raw = os.urandom(24)
        return {"type": t, "bits": 192, "hex": raw.hex(), "base64": base64.b64encode(raw).decode()}
    if t in ("AES-256", "ChaCha20-256"):
        raw = os.urandom(32)
        return {"type": t, "bits": 256, "hex": raw.hex(), "base64": base64.b64encode(raw).decode()}
    if t == "HMAC":
        nbytes = max(8, (int(custom_bits) + 7) // 8)
        raw = os.urandom(nbytes)
        return {"type": f"HMAC-{custom_bits}", "bits": nbytes * 8, "hex": raw.hex(), "base64": base64.b64encode(raw).decode()}
    if t == "Custom Raw":
        nbytes = max(1, (int(custom_bits) + 7) // 8)
        raw = os.urandom(nbytes)
        return {"type": f"RAW-{nbytes * 8}bit", "bits": nbytes * 8, "hex": raw.hex(), "base64": base64.b64encode(raw).decode()}
    if t.startswith("RSA-"):
        bits = int(t.split("-")[1])
        priv, pub = asym.rsa_generate_keypair(bits)
        return {"type": t, "bits": bits, "private_pem": priv.decode(), "public_pem": pub.decode()}
    if t in ("ECC P-256", "ECC P-384", "ECC P-521", "Curve25519", "Ed25519"):
        cname = t.replace("ECC ", "")
        priv, pub = asym.ecc_generate_keypair(cname)
        return {"type": t, "bits": 256 if "256" in t or "25519" in t else (384 if "384" in t else 521), "private_pem": priv.decode(), "public_pem": pub.decode()}
    raise ValueError(f"Unsupported key type: {key_type}")


def estimate_password_strength(password: str, mode_pool_size: int | None = None, passphrase_words: int | None = None) -> dict[str, Any]:
    if not password:
        return {"entropy_bits": 0.0, "label": "Empty", "score": 0.0, "crack_gpu": "Instant", "crack_cpu": "Instant"}
    if passphrase_words:
        entropy = passphrase_words * math.log2(len(_WORDLIST))
    else:
        pool = mode_pool_size
        if pool is None:
            pool = 0
            if any(c.islower() for c in password):
                pool += 26
            if any(c.isupper() for c in password):
                pool += 26
            if any(c.isdigit() for c in password):
                pool += 10
            if any(not c.isalnum() for c in password):
                pool += 32
            pool = max(pool, 16)
        entropy = len(password) * math.log2(pool)

    # Half keyspace expected guesses = 2^(entropy - 1)
    # GPU cluster ~ 10^11 guesses/s (100 GH/s); single CPU ~ 10^7 guesses/s (10 MH/s)
    log2_guesses = max(0.0, entropy - 1.0)
    if log2_guesses > 120:
        gpu_str = f"10^{int(log2_guesses * 0.30103 - 11)} years"
        cpu_str = f"10^{int(log2_guesses * 0.30103 - 7)} years"
    else:
        guesses = 2.0 ** log2_guesses
        gpu_str = format_duration(guesses / 1e11)
        cpu_str = format_duration(guesses / 1e7)

    if entropy < 36:
        label, score = "Very Weak", 0.15
    elif entropy < 55:
        label, score = "Weak", 0.35
    elif entropy < 75:
        label, score = "Moderate", 0.60
    elif entropy < 100:
        label, score = "Strong", 0.85
    else:
        label, score = "Very Strong", 1.0

    return {
        "entropy_bits": round(entropy, 2),
        "label": label,
        "score": score,
        "crack_gpu": gpu_str,
        "crack_cpu": cpu_str,
    }


def generate_password(
    mode: str = "Random",
    length: int = 24,
    *,
    upper: bool = True,
    lower: bool = True,
    digits: bool = True,
    symbols: bool = True,
    word_count: int = 6,
    separator: str = "-",
) -> dict[str, Any]:
    length = max(8, min(4096, int(length)))
    m = mode.strip().lower()

    if m == "pin":
        pw = "".join(secrets.choice(string.digits) for _ in range(length))
        strength = estimate_password_strength(pw, mode_pool_size=10)
        return {"password": pw, **strength}

    if m == "hex":
        nbytes = max(4, (length + 1) // 2)
        pw = os.urandom(nbytes).hex()[:length]
        strength = estimate_password_strength(pw, mode_pool_size=16)
        return {"password": pw, **strength}

    if m == "base64":
        nbytes = max(6, int(length * 0.75) + 2)
        pw = base64.b64encode(os.urandom(nbytes)).decode("ascii")[:length]
        strength = estimate_password_strength(pw, mode_pool_size=64)
        return {"password": pw, **strength}

    if m == "passphrase":
        wc = max(3, min(32, int(word_count)))
        words = [secrets.choice(_WORDLIST) for _ in range(wc)]
        pw = separator.join(words)
        strength = estimate_password_strength(pw, passphrase_words=wc)
        return {"password": pw, **strength}

    if m == "pronounceable":
        chars: list[str] = []
        while len(chars) < length:
            c1 = secrets.choice(_CONSONANTS)
            v = secrets.choice(_VOWELS)
            c2 = secrets.choice(_CONSONANTS)
            syl = (c1.upper() if upper and secrets.randbelow(4) == 0 else c1) + v + c2
            chars.extend(syl)
            if digits and len(chars) < length and secrets.randbelow(5) == 0:
                chars.append(secrets.choice(string.digits))
        pw = "".join(chars[:length])
        strength = estimate_password_strength(pw, mode_pool_size=26)
        return {"password": pw, **strength}

    # Standard configurable charset
    pool = ""
    required: list[str] = []
    if upper:
        pool += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if lower:
        pool += string.ascii_lowercase
        required.append(secrets.choice(string.ascii_lowercase))
    if digits:
        pool += string.digits
        required.append(secrets.choice(string.digits))
    if symbols:
        syms = "!@#$%^&*()-_=+[]{};:,.<>?/|"
        pool += syms
        required.append(secrets.choice(syms))
    if not pool:
        pool = string.ascii_letters + string.digits
    rest = [secrets.choice(pool) for _ in range(max(0, length - len(required)))]
    combined = required + rest
    secrets.SystemRandom().shuffle(combined)
    pw = "".join(combined[:length])
    strength = estimate_password_strength(pw, mode_pool_size=len(pool))
    return {"password": pw, **strength}


def batch_generate_passwords(count: int, **kwargs) -> list[str]:
    n = max(1, min(10_000, int(count)))
    return [generate_password(**kwargs)["password"] for _ in range(n)]


def export_keys_or_passwords(items: list[dict[str, Any]], fmt: str) -> str:
    f = fmt.strip().lower()
    if f == "json":
        return json.dumps(items, indent=2)
    if f == "csv":
        buf = io.StringIO()
        keys = sorted({k for item in items for k in item.keys()})
        w = csv.DictWriter(buf, fieldnames=keys)
        w.writeheader()
        for it in items:
            w.writerow(it)
        return buf.getvalue()
    if f == "pem":
        blocks = []
        for it in items:
            if "private_pem" in it:
                blocks.append(it["private_pem"])
            if "public_pem" in it:
                blocks.append(it["public_pem"])
            if "hex" in it:
                b64 = it.get("base64", "")
                blocks.append(f"-----BEGIN {it.get('type', 'KEY')}-----\n{b64}\n-----END {it.get('type', 'KEY')}-----")
        return "\n".join(blocks)
    # txt
    lines = []
    for it in items:
        if "password" in it:
            lines.append(str(it["password"]))
        else:
            lines.append(json.dumps(it))
    return "\n".join(lines)


def make_qr_code(secret_text: str) -> Image.Image:
    return generate_qr_image(secret_text, box_size=8, border=3)
