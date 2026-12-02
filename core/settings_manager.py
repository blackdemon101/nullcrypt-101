"""Offline Persistent App Settings & English / Arabic (RTL) Localization."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.utils import APP_ROOT, SETTINGS_PATH, atomic_write_bytes

DEFAULT_SETTINGS: dict[str, Any] = {
    "theme": "Pure Black",          # "Pure Black" | "Dark Grey"
    "language": "English",          # "English" | "Arabic"
    "default_algorithm": "AES-256-GCM",
    "default_kdf": "Argon2id",
    "vault_autolock_sec": 300,      # 5 min
    "clipboard_clear_sec": 30,      # 30 sec
    "batch_threads": 4,
    "default_output_dir": str(APP_ROOT / "output"),
    "font_size": "Medium",          # "Small" | "Medium" | "Large"
    "window_opacity": 100,          # 90 .. 100
}

TRANSLATIONS: dict[str, dict[str, str]] = {
    "English": {
        "app_subtitle": "by Black Demon | 101 HUB",
        "nav_home": "Home",
        "nav_text": "Text",
        "nav_file": "File",
        "nav_python": "Python",
        "nav_asym": "Asymmetric",
        "nav_layers": "Layers",
        "nav_keys": "Keys",
        "nav_vault": "Vault",
        "nav_hash": "Hash",
        "nav_encode": "Encode",
        "nav_classic": "Classic",
        "nav_stego": "Stego",
        "nav_batch": "Batch",
        "nav_shred": "Shred",
        "nav_settings": "Settings",
        "nav_about": "About",
        "stat_files": "Files Encrypted",
        "stat_keys": "Keys Generated",
        "stat_vault": "Vault Entries",
        "stat_ops": "Total Operations",
        "quick_actions": "QUICK ACTIONS",
        "recent_activity": "RECENT ACTIVITY (LOCAL ONLY)",
        "encrypt": "Encrypt",
        "decrypt": "Decrypt",
        "copy": "Copy",
        "clear": "Clear",
        "ready": "Ready",
        "vault_locked": "Vault: Locked",
        "vault_unlocked": "Vault: Unlocked",
        "offline_badge": "100% OFFLINE • ZERO TELEMETRY",
    },
    "Arabic": {
        "app_subtitle": "تطوير Black Demon | فريق 101 HUB",
        "nav_home": "الرئيسية",
        "nav_text": "تشفير النصوص",
        "nav_file": "تشفير الملفات",
        "nav_python": "حماية بايثون",
        "nav_asym": "التشفير غير المتماثل",
        "nav_layers": "تعدد الطبقات",
        "nav_keys": "مولّد المفاتيح",
        "nav_vault": "الخزنة المشفرة",
        "nav_hash": "أدوات التجزئة",
        "nav_encode": "الترميز وفكه",
        "nav_classic": "التشفير الكلاسيكي",
        "nav_stego": "إخفاء البيانات",
        "nav_batch": "المعالجة الدفعية",
        "nav_shred": "التمزيق الآمن",
        "nav_settings": "الإعدادات",
        "nav_about": "حول الأداة",
        "stat_files": "الملفات المشفرة",
        "stat_keys": "المفاتيح المولدة",
        "stat_vault": "مدخلات الخزنة",
        "stat_ops": "إجمالي العمليات",
        "quick_actions": "إجراءات سريعة",
        "recent_activity": "النشاط الأخير (محلي فقط)",
        "encrypt": "تشفير",
        "decrypt": "فك التشفير",
        "copy": "نسخ",
        "clear": "مسح",
        "ready": "جاهز",
        "vault_locked": "الخزنة: مقفلة",
        "vault_unlocked": "الخزنة: مفتوحة",
        "offline_badge": "عمل محلي 100% • دون اتصال",
    },
}


class SettingsManager:
    def __init__(self, path: Path = SETTINGS_PATH) -> None:
        self.path = Path(path)
        self.data: dict[str, Any] = dict(DEFAULT_SETTINGS)
        self.load()

    def load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data.update(loaded)
            except Exception:
                pass
        return self.data

    def save(self) -> None:
        atomic_write_bytes(self.path, json.dumps(self.data, indent=2).encode("utf-8"))

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self.data[key] = value
        self.save()

    @property
    def is_rtl(self) -> bool:
        return self.data.get("language", "English") == "Arabic"

    def tr(self, key: str, fallback: str | None = None) -> str:
        lang = self.data.get("language", "English")
        tbl = TRANSLATIONS.get(lang, TRANSLATIONS["English"])
        return tbl.get(key, TRANSLATIONS["English"].get(key, fallback or key))


settings_manager = SettingsManager()
