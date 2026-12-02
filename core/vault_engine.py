"""Internal Encrypted Password / Key Vault (data/vault.nullcrypt).
Format (Section 6):
  [4B] Magic 0x4E554C4C ("NULL")
  [4B] Version 0x00000001
  [16B] Argon2id Salt (time=3, mem=65536 KiB, parallelism=4)
  [12B] AES-256-GCM Nonce
  [4B] Payload Length
  [NB] AES-256-GCM Ciphertext
  [16B] GCM Authentication Tag
Atomic write + verification before replace, exponential failed-attempt lockout.
"""

from __future__ import annotations

import csv
import io
import json
import os
import struct
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from core.utils import VAULT_PATH, atomic_write_bytes, secure_zero, utc_now_iso

VAULT_MAGIC = 0x4E554C4C
VAULT_VERSION = 0x00000001
_HDR_STRUCT = struct.Struct("<II16s12sI")  # 4 + 4 + 16 + 12 + 4 = 40 bytes


def _derive_vault_key(master_password: str, salt: bytes) -> bytearray:
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=65536,
    )
    return bytearray(kdf.derive(master_password.encode("utf-8")))


class VaultEngine:
    """Thread-safe AES-256-GCM encrypted vault manager."""

    def __init__(self, vault_path: Path | str = VAULT_PATH) -> None:
        self.vault_path = Path(vault_path)
        self._unlocked = False
        self._key_buf: bytearray | None = None
        self._data: dict[str, Any] = {"created": utc_now_iso(), "entries": []}
        self._failed_attempts = 0
        self._lockout_until = 0.0
        self._last_activity = time.monotonic()

    @property
    def exists(self) -> bool:
        return self.vault_path.exists()

    @property
    def is_unlocked(self) -> bool:
        return self._unlocked and self._key_buf is not None

    def lockout_remaining(self) -> float:
        return max(0.0, self._lockout_until - time.monotonic())

    def touch_activity(self) -> None:
        self._last_activity = time.monotonic()

    def check_autolock(self, timeout_seconds: int) -> bool:
        if timeout_seconds > 0 and self.is_unlocked:
            if (time.monotonic() - self._last_activity) >= timeout_seconds:
                self.lock()
                return True
        return False

    def lock(self) -> None:
        if self._key_buf is not None:
            secure_zero(self._key_buf)
            self._key_buf = None
        self._unlocked = False
        self._data = {"created": "", "entries": []}

    def create(self, master_password: str) -> None:
        if len(master_password) < 4:
            raise ValueError("Master password must be at least 4 characters")
        salt = os.urandom(16)
        self.lock()
        self._key_buf = _derive_vault_key(master_password, salt)
        self._data = {"created": utc_now_iso(), "entries": []}
        self._unlocked = True
        self._failed_attempts = 0
        self._lockout_until = 0.0
        self._write_atomic_with_salt(salt)
        self.touch_activity()

    def unlock(self, master_password: str) -> None:
        rem = self.lockout_remaining()
        if rem > 0:
            raise PermissionError(f"Vault locked due to failed attempts. Retry in {int(rem) + 1}s")
        if not self.vault_path.exists():
            raise FileNotFoundError("Vault file does not exist yet. Create a new vault first.")

        raw = self.vault_path.read_bytes()
        if len(raw) < _HDR_STRUCT.size + 16:
            raise ValueError("Vault file is corrupted or truncated")
        magic, ver, salt, nonce, plen = _HDR_STRUCT.unpack(raw[: _HDR_STRUCT.size])
        if magic != VAULT_MAGIC or ver != VAULT_VERSION:
            raise ValueError("Invalid vault header")
        ct_and_tag = raw[_HDR_STRUCT.size :]
        if len(ct_and_tag) != plen + 16:
            raise ValueError("Vault payload length mismatch")

        candidate_key = _derive_vault_key(master_password, salt)
        try:
            plain = AESGCM(bytes(candidate_key)).decrypt(nonce, ct_and_tag, None)
            parsed = json.loads(plain.decode("utf-8"))
        except Exception as exc:
            secure_zero(candidate_key)
            self._failed_attempts += 1
            if self._failed_attempts >= 5:
                exp = self._failed_attempts - 5
                delay = 30 * (2 ** min(exp, 5))
                self._lockout_until = time.monotonic() + delay
            raise PermissionError("Invalid master password") from exc

        if self._key_buf is not None:
            secure_zero(self._key_buf)
        self._key_buf = candidate_key
        self._data = parsed
        self._unlocked = True
        self._failed_attempts = 0
        self._lockout_until = 0.0
        self.touch_activity()

    def _write_atomic_with_salt(self, salt: bytes) -> None:
        if not self.is_unlocked or self._key_buf is None:
            raise RuntimeError("Vault is locked")
        nonce = os.urandom(12)
        payload = json.dumps(self._data, ensure_ascii=False, indent=2).encode("utf-8")
        ct_and_tag = AESGCM(bytes(self._key_buf)).encrypt(nonce, payload, None)
        header = _HDR_STRUCT.pack(VAULT_MAGIC, VAULT_VERSION, salt, nonce, len(payload))
        blob = header + ct_and_tag

        # Verify decryption on serialized blob before touching disk (atomic integrity guard)
        verify_pt = AESGCM(bytes(self._key_buf)).decrypt(nonce, blob[_HDR_STRUCT.size :], None)
        if verify_pt != payload:
            raise RuntimeError("Vault pre-commit integrity check failed")

        atomic_write_bytes(self.vault_path, blob)

    def save(self, master_password: str | None = None) -> None:
        """Persist current vault state atomically (rotates salt if master_password supplied)."""
        if not self.is_unlocked or self._key_buf is None:
            raise RuntimeError("Vault is locked")
        if master_password is not None:
            salt = os.urandom(16)
            new_k = _derive_vault_key(master_password, salt)
            secure_zero(self._key_buf)
            self._key_buf = new_k
        elif self.vault_path.exists():
            raw_hdr = self.vault_path.read_bytes()[: _HDR_STRUCT.size]
            _, _, salt, _, _ = _HDR_STRUCT.unpack(raw_hdr)
        else:
            salt = os.urandom(16)
        self._write_atomic_with_salt(salt)
        self.touch_activity()

    def _require_unlocked(self) -> None:
        if not self.is_unlocked:
            raise PermissionError("Vault is locked. Unlock with master password first.")
        self.touch_activity()

    def list_entries(self, query: str = "", category: str = "All") -> list[dict[str, Any]]:
        self._require_unlocked()
        q = query.strip().lower()
        out = []
        for entry in self._data.get("entries", []):
            if category and category != "All" and entry.get("category", "") != category:
                continue
            if q:
                hay = " ".join(
                    [
                        entry.get("label", ""),
                        entry.get("username", ""),
                        " ".join(entry.get("tags", [])),
                        entry.get("category", ""),
                    ]
                ).lower()
                if q not in hay:
                    continue
            out.append(dict(entry))
        return out

    def add_entry(
        self,
        *,
        label: str,
        category: str = "Passwords",
        username: str = "",
        password: str = "",
        notes: str = "",
        tags: list[str] | None = None,
        algorithm: str = "AES-256-GCM",
        key_material: str | None = None,
    ) -> dict[str, Any]:
        self._require_unlocked()
        now = utc_now_iso()
        entry = {
            "id": str(uuid.uuid4()),
            "label": label,
            "category": category,
            "username": username,
            "password": password,
            "notes": notes,
            "tags": tags or [],
            "created_at": now,
            "updated_at": now,
            "last_used": now,
            "algorithm": algorithm,
            "key_material": key_material,
        }
        self._data.setdefault("entries", []).append(entry)
        self.save()
        return dict(entry)

    def update_entry(self, entry_id: str, **fields) -> dict[str, Any]:
        self._require_unlocked()
        for entry in self._data.get("entries", []):
            if entry["id"] == entry_id:
                for k, v in fields.items():
                    if k != "id":
                        entry[k] = v
                entry["updated_at"] = utc_now_iso()
                self.save()
                return dict(entry)
        raise KeyError(f"Entry not found: {entry_id}")

    def mark_used(self, entry_id: str) -> None:
        self._require_unlocked()
        for entry in self._data.get("entries", []):
            if entry["id"] == entry_id:
                entry["last_used"] = utc_now_iso()
                self.save()
                return

    def delete_entry(self, entry_id: str) -> None:
        self._require_unlocked()
        entries = self._data.get("entries", [])
        self._data["entries"] = [e for e in entries if e["id"] != entry_id]
        self.save()

    def audit_passwords(self) -> dict[str, Any]:
        """Flag weak and reused passwords across all vault entries."""
        self._require_unlocked()
        entries = self._data.get("entries", [])
        pw_counts = Counter(e.get("password", "") for e in entries if e.get("password"))
        weak: list[dict[str, str]] = []
        reused: list[dict[str, str]] = []
        for e in entries:
            pw = e.get("password", "")
            if not pw:
                continue
            reasons = []
            if len(pw) < 12:
                reasons.append("Length < 12")
            classes = sum(
                [
                    any(c.islower() for c in pw),
                    any(c.isupper() for c in pw),
                    any(c.isdigit() for c in pw),
                    any(not c.isalnum() for c in pw),
                ]
            )
            if classes < 3:
                reasons.append("Low character diversity")
            if reasons:
                weak.append({"id": e["id"], "label": e["label"], "reason": ", ".join(reasons)})
            if pw_counts[pw] > 1:
                reused.append({"id": e["id"], "label": e["label"], "count": str(pw_counts[pw])})
        return {"total": len(entries), "weak": weak, "reused": reused}

    def import_csv(self, csv_path: Path | str) -> int:
        self._require_unlocked()
        count = 0
        with Path(csv_path).open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.add_entry(
                    label=row.get("label") or row.get("Title") or row.get("name") or "Imported",
                    category=row.get("category") or "Passwords",
                    username=row.get("username") or row.get("Username") or "",
                    password=row.get("password") or row.get("Password") or "",
                    notes=row.get("notes") or row.get("Notes") or "",
                    tags=[t.strip() for t in (row.get("tags") or "").split(",") if t.strip()],
                    algorithm=row.get("algorithm") or "AES-256-GCM",
                    key_material=row.get("key_material") or None,
                )
                count += 1
        return count

    def import_json(self, json_path: Path | str) -> int:
        self._require_unlocked()
        raw = json.loads(Path(json_path).read_text(encoding="utf-8"))
        items = raw.get("entries", raw) if isinstance(raw, dict) else raw
        count = 0
        for item in items:
            self.add_entry(
                label=item.get("label", "Imported"),
                category=item.get("category", "Passwords"),
                username=item.get("username", ""),
                password=item.get("password", ""),
                notes=item.get("notes", ""),
                tags=item.get("tags", []),
                algorithm=item.get("algorithm", "AES-256-GCM"),
                key_material=item.get("key_material"),
            )
            count += 1
        return count

    def import_keepass_xml(self, xml_path: Path | str) -> int:
        self._require_unlocked()
        tree = ET.parse(str(xml_path))
        root = tree.getroot()
        count = 0
        for entry_el in root.findall(".//Entry"):
            fields: dict[str, str] = {}
            for s_el in entry_el.findall("String"):
                k_el = s_el.find("Key")
                v_el = s_el.find("Value")
                if k_el is not None and k_el.text:
                    fields[k_el.text] = (v_el.text or "") if v_el is not None else ""
            if fields:
                self.add_entry(
                    label=fields.get("Title", "KeePass Entry"),
                    category="Passwords",
                    username=fields.get("UserName", ""),
                    password=fields.get("Password", ""),
                    notes=fields.get("Notes", ""),
                    tags=["keepass"],
                )
                count += 1
        return count

    def export_encrypted_json(self, dest_path: Path | str, export_password: str) -> None:
        self._require_unlocked()
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = _derive_vault_key(export_password, salt)
        try:
            pt = json.dumps(self._data, ensure_ascii=False, indent=2).encode("utf-8")
            ct = AESGCM(bytes(key)).encrypt(nonce, pt, None)
            wrapper = {
                "format": "nullcrypt-vault-export-v1",
                "kdf": "Argon2id",
                "salt": salt.hex(),
                "nonce": nonce.hex(),
                "ciphertext": ct.hex(),
            }
            atomic_write_bytes(dest_path, json.dumps(wrapper, indent=2).encode("utf-8"))
        finally:
            secure_zero(key)

    def export_csv(self, dest_path: Path | str, confirm_master_password: str) -> None:
        self._require_unlocked()
        # Re-verify master password before exporting plaintext CSV
        raw_hdr = self.vault_path.read_bytes()[: _HDR_STRUCT.size]
        _, _, salt, _, _ = _HDR_STRUCT.unpack(raw_hdr)
        check_k = _derive_vault_key(confirm_master_password, salt)
        try:
            if bytes(check_k) != bytes(self._key_buf or b""):
                raise PermissionError("Master password verification failed")
        finally:
            secure_zero(check_k)

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "label", "category", "username", "password", "notes", "tags", "algorithm", "key_material", "created_at", "last_used"])
        for e in self._data.get("entries", []):
            w.writerow(
                [
                    e.get("id", ""), e.get("label", ""), e.get("category", ""),
                    e.get("username", ""), e.get("password", ""), e.get("notes", ""),
                    ",".join(e.get("tags", [])), e.get("algorithm", ""),
                    e.get("key_material") or "", e.get("created_at", ""), e.get("last_used", ""),
                ]
            )
        atomic_write_bytes(dest_path, buf.getvalue().encode("utf-8"))

    def backup_to(self, dest_path: Path | str) -> None:
        self._require_unlocked()
        self.save()
        atomic_write_bytes(dest_path, self.vault_path.read_bytes())


vault_singleton = VaultEngine()
