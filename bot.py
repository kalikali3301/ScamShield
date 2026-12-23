import os
import re
import time
import uuid
import hashlib
import html
import ipaddress
import sqlite3
import ssl
import socket
import asyncio
import fcntl
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

import aiohttp
import whois
from dotenv import load_dotenv

from threat_intel import ThreatIntelStore, sync_enabled_sources
from ai_analyst import analyze_suspicious_text, ai_is_configured

try:
    import phonenumbers
except ImportError:
    phonenumbers = None

from aiogram import Bot, Dispatcher, F
from aiogram.filters import CommandStart, Command
from aiogram.types import Message, CallbackQuery, BotCommand
from aiogram.utils.keyboard import InlineKeyboardBuilder
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# ====================== НАСТРОЙКИ ======================
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
_admin_id_raw = os.getenv("ADMIN_ID", "").strip()
if not _admin_id_raw.isdigit() or int(_admin_id_raw) <= 0:
    raise RuntimeError("Укажите корректный ADMIN_ID в .env (числовой Telegram user ID).")
ADMIN_ID = int(_admin_id_raw)
_super_admin_id_raw = os.getenv("SUPER_ADMIN_ID", str(ADMIN_ID)).strip()
if not _super_admin_id_raw.isdigit() or int(_super_admin_id_raw) <= 0:
    raise RuntimeError("SUPER_ADMIN_ID в .env должен быть положительным числом.")
SUPER_ADMIN_ID = int(_super_admin_id_raw)
SUPPORT_CONTACT = os.getenv("SUPPORT_CONTACT", "@ScamShieldSupport").strip()

# Токен и сеть Crypto Pay API.
CRYPTO_PAY_TOKEN = os.getenv("CRYPTO_PAY_TOKEN", "").strip()
CRYPTO_PAY_NETWORK = os.getenv("CRYPTO_PAY_NETWORK", "mainnet").strip().lower()
if CRYPTO_PAY_NETWORK == "testnet":
    CRYPTO_PAY_API_URL = "https://testnet-pay.crypt.bot/api/"
elif CRYPTO_PAY_NETWORK == "mainnet":
    CRYPTO_PAY_API_URL = "https://pay.crypt.bot/api/"
else:
    print("ПРЕДУПРЕЖДЕНИЕ: неизвестный CRYPTO_PAY_NETWORK; используется mainnet. Допустимо: mainnet или testnet.")
    CRYPTO_PAY_NETWORK = "mainnet"
    CRYPTO_PAY_API_URL = "https://pay.crypt.bot/api/"
# URLhaus требует персональный Auth-Key для API-запросов.
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()

if not BOT_TOKEN:
    raise RuntimeError("Не найден BOT_TOKEN в существующем .env")
if not CRYPTO_PAY_TOKEN:
    print("ПРЕДУПРЕЖДЕНИЕ: CRYPTO_PAY_TOKEN не найден в .env; оплата CryptoBot работать не будет.")

# ====================== ХРАНИЛИЩЕ СОСТОЯНИЙ (MEMORY) ======================
bot = Bot(token=BOT_TOKEN)
dp = Dispatcher(storage=MemoryStorage())

FREE_LIMIT = 3
EXPERT_PRICE = 5
DEEP_CHECK_PRICE = 7
REFERRAL_BONUS_CHECKS = 3

TARIFFS = {
    "sub_7": {"name": "Подписка на 7 дней", "price": 5, "days": 7},
    "sub_14": {"name": "Подписка на 14 дней", "price": 9, "days": 14},
    "sub_30": {"name": "Подписка на 30 дней", "price": 15, "days": 30},
}

CHECK_PACKS = {
    "pack_5": {"name": "Пакет из 5 проверок", "price": 1.00, "checks": 5},
}

# ====================== БАЗА ДАННЫХ ======================
DB_PATH = Path(os.getenv("SCAMSHIELD_DB_PATH", str(BASE_DIR / "scamshield.db"))).expanduser()
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
DB = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=30)
DB.row_factory = sqlite3.Row
DB.execute("PRAGMA busy_timeout = 30000")
DB.execute("PRAGMA journal_mode = WAL")
DB.execute("PRAGMA synchronous = NORMAL")
DB.execute("PRAGMA foreign_keys = ON")

DB.execute("""
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY,
    username TEXT,
    balance REAL DEFAULT 0.0,
    free_used INTEGER DEFAULT 0,
    premium_until INTEGER DEFAULT 0,
    subscription_type TEXT DEFAULT '',
    extra_checks INTEGER DEFAULT 0,
    is_banned INTEGER DEFAULT 0,
    referred_by INTEGER
)
""")

# Безопасная миграция старых users: только добавляем недостающие поля,
# не удаляем таблицы/столбцы и не перезаписываем пользовательские данные.
_existing_user_columns = {row[1] for row in DB.execute("PRAGMA table_info(users)").fetchall()}
_user_migrations = {
    "username": "TEXT",
    "balance": "REAL DEFAULT 0.0",
    "free_used": "INTEGER DEFAULT 0",
    "premium_until": "INTEGER DEFAULT 0",
    "subscription_type": "TEXT DEFAULT ''",
    "extra_checks": "INTEGER DEFAULT 0",
    "is_banned": "INTEGER DEFAULT 0",
    "referred_by": "INTEGER",
}
for _column, _definition in _user_migrations.items():
    if _column not in _existing_user_columns:
        DB.execute(f"ALTER TABLE users ADD COLUMN {_column} {_definition}")

DB.execute("""
CREATE TABLE IF NOT EXISTS referrals (
    invited_user_id INTEGER PRIMARY KEY,
    referrer_id INTEGER NOT NULL,
    bonus_checks INTEGER NOT NULL DEFAULT 3,
    created_at INTEGER NOT NULL
)
""")

# Переносим уже существующие связи из users.referred_by без повторной выдачи бонусов.
# Старые пользователи сохраняются в статистике, но бонус повторно не начисляется.
DB.execute("""
INSERT OR IGNORE INTO referrals (invited_user_id, referrer_id, bonus_checks, created_at)
SELECT user_id, referred_by, ?, 0
FROM users
WHERE referred_by IS NOT NULL AND referred_by != 0
""", (REFERRAL_BONUS_CHECKS,))

DB.execute("""
CREATE TABLE IF NOT EXISTS expert_requests (
    id TEXT PRIMARY KEY,
    user_id INTEGER,
    description TEXT,
    status TEXT DEFAULT 'paid',
    created_at INTEGER
)
""")

DB.execute("""
CREATE TABLE IF NOT EXISTS scam_database (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT,
    value TEXT UNIQUE,
    description TEXT
)
""")

DB.execute("""
CREATE TABLE IF NOT EXISTS deep_checks (
    id TEXT PRIMARY KEY,
    user_id INTEGER,
    query_data TEXT,
    status TEXT DEFAULT 'paid',
    created_at INTEGER
)
""")

DB.execute("""
CREATE TABLE IF NOT EXISTS pending_payments (
    invoice_id INTEGER PRIMARY KEY,
    user_id INTEGER,
    payment_type TEXT,
    target_key TEXT,
    amount REAL,
    created_at INTEGER
)
""")

DB.execute("""
CREATE TABLE IF NOT EXISTS processed_payments (
    invoice_id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    payment_type TEXT NOT NULL,
    amount REAL NOT NULL,
    processed_at INTEGER NOT NULL
)
""")

DB.execute("""
CREATE TABLE IF NOT EXISTS url_cache (
    domain TEXT PRIMARY KEY,
    result_text TEXT,
    cached_at INTEGER
)
""")

DB.commit()

# Separate intelligence tables/connection; legacy users, payments and scam_database stay intact.
THREAT_INTEL = ThreatIntelStore(DB_PATH)
THREATFOX_AUTH_KEY = os.getenv("THREATFOX_AUTH_KEY", "").strip()
MALWAREBAZAAR_AUTH_KEY = os.getenv("MALWAREBAZAAR_AUTH_KEY", "").strip()
AI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()


# ====================== FSM ======================
class DeepCheckStates(StatesGroup):
    waiting_for_info = State()

class ExpertStates(StatesGroup):
    waiting_for_description = State()

class BroadcastStates(StatesGroup):
    waiting_for_message = State()

class TopUpStates(StatesGroup):
    waiting_for_amount = State()

class AdminReplyStates(StatesGroup):
    waiting_for_reply = State()

class AIAnalysisStates(StatesGroup):
    waiting_for_text = State()


# ====================== ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ======================
def get_user(user_id, username=None):
    DB.execute("INSERT OR IGNORE INTO users (user_id, username) VALUES (?, ?)", (user_id, username))
    DB.commit()
    return DB.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()


def register_user_with_referral(conn, user_id, username=None, referrer_id=None, created_at=None):
    """
    Регистрирует пользователя и применяет реферальный бонус только если
    INSERT действительно создал новую запись. Повторный /start не даёт бонус.
    Вызывается внутри транзакции (with conn:).
    """
    inserted = conn.execute(
        "INSERT OR IGNORE INTO users (user_id, username) VALUES (?, ?)",
        (user_id, username)
    )
    is_new_user = inserted.rowcount == 1

    referral_applied = False
    if is_new_user and referrer_id:
        referral_applied = apply_referral(
            conn, referrer_id, user_id, created_at=created_at
        )

    return is_new_user, referral_applied


def apply_referral(conn, referrer_id, invited_user_id, created_at=None):
    """Атомарно привязывает приглашённого и начисляет бонус один раз."""
    if not referrer_id or not invited_user_id or referrer_id == invited_user_id:
        return False

    referrer = conn.execute(
        "SELECT user_id, is_banned FROM users WHERE user_id = ?",
        (referrer_id,)
    ).fetchone()
    if not referrer or referrer["is_banned"]:
        return False

    invited = conn.execute(
        "SELECT user_id, referred_by FROM users WHERE user_id = ?",
        (invited_user_id,)
    ).fetchone()
    if not invited or invited["referred_by"] not in (None, 0):
        return False

    timestamp = int(time.time()) if created_at is None else int(created_at)
    inserted = conn.execute(
        "INSERT OR IGNORE INTO referrals (invited_user_id, referrer_id, bonus_checks, created_at) VALUES (?, ?, ?, ?)",
        (invited_user_id, referrer_id, REFERRAL_BONUS_CHECKS, timestamp)
    )
    if inserted.rowcount != 1:
        return False

    updated = conn.execute(
        "UPDATE users SET referred_by = ? WHERE user_id = ? AND (referred_by IS NULL OR referred_by = 0)",
        (referrer_id, invited_user_id)
    )
    if updated.rowcount != 1:
        raise RuntimeError("Не удалось сохранить связь реферала")

    conn.execute(
        "UPDATE users SET extra_checks = extra_checks + ? WHERE user_id = ?",
        (REFERRAL_BONUS_CHECKS, referrer_id)
    )
    return True


def referral_stats(user_id):
    row = DB.execute(
        "SELECT COUNT(*) AS invited, COALESCE(SUM(bonus_checks), 0) AS earned "
        "FROM referrals WHERE referrer_id = ?",
        (user_id,)
    ).fetchone()
    return row["invited"], row["earned"]


def is_banned(user_id):
    user = DB.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    if not user:
        return False
    try:
        return user["is_banned"] == 1
    except (IndexError, KeyError):
        return False


def is_premium(user):
    if user["premium_until"] > int(time.time()):
        return True
    if user["subscription_type"] != "":
        DB.execute("UPDATE users SET subscription_type = '', premium_until = 0 WHERE user_id = ?", (user["user_id"],))
        DB.commit()
    return False


def can_check(user):
    if user["user_id"] == SUPER_ADMIN_ID or user["user_id"] == ADMIN_ID:
        return True
    if is_premium(user):
        return True
    if user["extra_checks"] > 0:
        return True
    return user["free_used"] < FREE_LIMIT


def reserve_check(user_id, username=None):
    """Atomically authorize and consume one check, preventing concurrent limit bypasses."""
    now = int(time.time())
    try:
        DB.execute("BEGIN IMMEDIATE")
        DB.execute(
            "INSERT OR IGNORE INTO users (user_id, username) VALUES (?, ?)",
            (user_id, username)
        )
        user = DB.execute(
            "SELECT user_id, is_banned, premium_until, extra_checks, free_used "
            "FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        if not user or user["is_banned"]:
            DB.commit()
            return False, "banned"

        if user_id in (SUPER_ADMIN_ID, ADMIN_ID):
            DB.commit()
            return True, "admin"

        if int(user["premium_until"] or 0) > now:
            DB.commit()
            return True, "subscription"

        if int(user["premium_until"] or 0) and int(user["premium_until"]) <= now:
            DB.execute(
                "UPDATE users SET premium_until = 0, subscription_type = '' WHERE user_id = ?",
                (user_id,)
            )

        if int(user["extra_checks"] or 0) > 0:
            DB.execute(
                "UPDATE users SET extra_checks = extra_checks - 1 "
                "WHERE user_id = ? AND extra_checks > 0",
                (user_id,)
            )
            DB.commit()
            return True, "extra_check"

        if int(user["free_used"] or 0) < FREE_LIMIT:
            DB.execute(
                "UPDATE users SET free_used = free_used + 1 "
                "WHERE user_id = ? AND free_used < ?",
                (user_id, FREE_LIMIT)
            )
            DB.commit()
            return True, "free_check"

        DB.commit()
        return False, "limit_reached"
    except Exception:
        if DB.in_transaction:
            DB.rollback()
        raise


def reserve_checks(user_id, count, username=None):
    """Atomically reserve a whole batch or none of it; paid credits are used first."""
    if not isinstance(count, int) or count < 1 or count > 5:
        return False, "invalid_batch"
    now = int(time.time())
    try:
        DB.execute("BEGIN IMMEDIATE")
        DB.execute("INSERT OR IGNORE INTO users (user_id, username) VALUES (?, ?)", (user_id, username))
        user = DB.execute(
            "SELECT user_id, is_banned, premium_until, extra_checks, free_used FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()
        if not user or user["is_banned"]:
            DB.commit()
            return False, "banned"
        if user_id in (SUPER_ADMIN_ID, ADMIN_ID):
            DB.commit()
            return True, "admin"
        if int(user["premium_until"] or 0) > now:
            DB.commit()
            return True, "subscription"
        extra = max(0, int(user["extra_checks"] or 0))
        free_left = max(0, FREE_LIMIT - int(user["free_used"] or 0))
        if extra + free_left < count:
            DB.commit()
            return False, "limit_reached"
        from_extra = min(extra, count)
        from_free = count - from_extra
        if from_extra:
            DB.execute("UPDATE users SET extra_checks = extra_checks - ? WHERE user_id = ?", (from_extra, user_id))
        if from_free:
            DB.execute("UPDATE users SET free_used = free_used + ? WHERE user_id = ?", (from_free, user_id))
        DB.commit()
        return True, "batch_reserved"
    except Exception:
        if DB.in_transaction:
            DB.rollback()
        raise


def intel_match_reasons(matches, label="объект"):
    reasons = []
    for match in matches[:5]:
        reasons.append(
            f"{label.capitalize()} найден в источнике {match.get('display_name', match.get('source_id', 'Threat Intel'))}: "
            f"{match.get('threat_type') or 'угроза не классифицирована'}; confidence {match.get('confidence', 0)}/100."
        )
        if match.get("reference"):
            reasons.append(f"Ссылка на запись источника: {match['reference']}")
        reasons.append(f"Обновление локальной копии: {datetime.fromtimestamp(match.get('updated_at', 0), timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}.")
    return reasons


def intel_coverage_reasons():
    reasons = ["Покрытие локальных threat-intelligence feeds:"]
    for source in THREAT_INTEL.source_status():
        if source["last_success"]:
            age_hours = max(0, int(time.time()) - int(source["last_success"])) / 3600
            freshness = f"обновлялся {age_hours:.1f} ч назад"
        else:
            freshness = "ещё не синхронизирован"
        state = "доступен" if source["last_success"] else "данные не загружены"
        reasons.append(f"{source['display_name']}: {state}, {freshness}.")
    reasons.append("Недоступный или не настроенный источник не считается чистым результатом.")
    return reasons


def refund_check_reservation(user_id, reservation):
    if reservation == "extra_check":
        DB.execute("UPDATE users SET extra_checks = extra_checks + 1 WHERE user_id = ?", (user_id,))
        DB.commit()
    elif reservation == "free_check":
        DB.execute("UPDATE users SET free_used = MAX(0, free_used - 1) WHERE user_id = ?", (user_id,))
        DB.commit()


def risk_result(level, reasons):
    labels = {
        "low": "🟢 НИЗКИЙ РИСК ПО ПРОВЕРЕННЫМ СИГНАЛАМ",
        "medium": "🟡 ПОДОЗРИТЕЛЬНО",
        "high": "🔴 ВЫСОКИЙ РИСК",
        "unknown": "⚪ НЕДОСТАТОЧНО ДАННЫХ / НЕ ПОДТВЕРЖДЕНО",
        "unavailable": "⚪ НЕ УДАЛОСЬ ЗАВЕРШИТЬ ПРОВЕРКУ",
        "partial": "⚪ ПРОВЕРКА ЧАСТИЧНО ЗАВЕРШЕНА",
        "invalid": "🔴 НЕКОРРЕКТНЫЙ ФОРМАТ"
    }
    text = labels.get(level, labels["unavailable"]) + "\n\n"
    if reasons:
        text += "Причины и детали:\n"
        for reason in reasons:
            # Scanner reasons can contain user input, URLs, or database descriptions.
            # Escape them because reports are sent with Telegram parse_mode="HTML".
            text += f"• {html.escape(str(reason), quote=False)}\n"
    else:
        text += "Недостаточно подтверждённых данных для заключения.\n"
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    text += f"\n\n🕒 Проверено: {checked_at}"
    text += "\nВажно: отсутствие совпадений не доказывает безопасность. Автоматическая проверка не гарантирует абсолютную защиту."
    return text


def extract_urls(text):
    explicit = re.findall(r"https?://[^\s<>()]+|www\.[^\s<>()]+", text, flags=re.IGNORECASE)
    bare = re.findall(r"(?<![@/])\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::[0-9]{1,5})?(?:/[^\s<>()]*)?", text, flags=re.IGNORECASE)
    result = []
    seen = set()
    for item in explicit + bare:
        cleaned = item.rstrip(".,;!?)\\]")
        # The same URL may match once with a scheme and once as a bare domain.
        key = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE).rstrip("/").lower()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


def extract_phones(text):
    # Candidate extraction only; validity is checked separately with libphonenumber.
    return re.findall(r"(?<!\w)\+?\d[\d()\s.-]{6,}\d(?!\w)", text)


def extract_usernames(text):
    # Supports both @username and public t.me/username links.
    found = re.findall(r"(?<![A-Za-z0-9_])@([A-Za-z0-9_]{5,32})", text)
    found += re.findall(r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/([A-Za-z0-9_]{5,32})(?![A-Za-z0-9_])", text, flags=re.IGNORECASE)
    reserved = {"joinchat", "addstickers", "addemoji", "share", "proxy", "socks", "iv", "login"}
    result = []
    for item in found:
        value = item.lower()
        if value not in reserved and value not in result:
            result.append(value)
    return result


def identify_file_hash(value: str):
    candidate = (value or "").strip().lower()
    algorithms = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
    if len(candidate) in algorithms and re.fullmatch(r"[a-f0-9]+", candidate):
        return algorithms[len(candidate)], candidate
    return None


def analyze_file_hash(value: str):
    identified = identify_file_hash(value)
    if not identified:
        return risk_result("invalid", ["Хэш файла должен быть MD5 (32), SHA-1 (40) или SHA-256 (64) шестнадцатеричных символа."])
    algorithm, normalized = identified
    intel_matches = THREAT_INTEL.lookup("file_hash", normalized)
    if intel_matches:
        return risk_result("high", [
            f"Хэш {algorithm} найден в независимом источнике threat intelligence.",
            *intel_match_reasons(intel_matches, "Хэш файла"),
            "Совпадение не заменяет антивирусное сканирование файла."
        ])
    match = DB.execute(
        "SELECT description FROM scam_database WHERE type = 'file_hash' AND lower(value) = ? LIMIT 1",
        (normalized,)
    ).fetchone()
    if match:
        return risk_result("high", [
            f"Хэш {algorithm} найден в локальной базе сообщений о вредоносных файлах ScamShield.",
            f"SHA fingerprint: {normalized}.",
            f"Основание записи: {match['description'] or 'описание не указано'}.",
            "Совпадение — сильный негативный сигнал, но оно не устанавливает происхождение файла или действия пользователя."
        ])
    return risk_result("unknown", [
        f"Формат {algorithm} хэша корректен: {normalized}.",
        "Совпадений в локальной базе ScamShield не найдено.",
        "В этой версии не подключён антивирусный движок и не выполняется динамический анализ содержимого. Отсутствие совпадения не доказывает, что файл безопасен."
    ])


def extract_batch_entities(text, limit=5):
    """Extract unique supported entities from a message; Telegram links are not treated as websites."""
    found = []
    seen = set()
    def add(kind, value):
        key = (kind, str(value).strip().lower())
        if value and key not in seen:
            seen.add(key)
            found.append((kind, str(value).strip()))

    for candidate in extract_urls(text):
        try:
            normalized = normalize_url(candidate)
            host = (urlparse(normalized).hostname or "").lower()
            if host not in {"t.me", "telegram.me", "www.t.me", "www.telegram.me"}:
                add("url", normalized)
        except ValueError:
            continue

    for username in extract_usernames(text):
        add("telegram", username)

    for candidate in extract_phones(text):
        e164, valid, _, _ = normalize_phone_number(candidate, "UA")
        if valid and e164:
            add("phone", e164)

    crypto_patterns = (
        r"(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])",
        r"(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,87}(?![A-Za-z0-9])",
        r"(?<![A-Za-z0-9])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![A-Za-z0-9])",
    )
    for pattern in crypto_patterns:
        for candidate in re.findall(pattern, text):
            if identify_crypto_address(candidate):
                add("crypto", candidate)

    hash_pattern = r"(?<![A-Fa-f0-9x])(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})(?![A-Fa-f0-9])"
    for candidate in re.findall(hash_pattern, text):
        if not candidate.isdigit() and identify_file_hash(candidate):
            add("file_hash", candidate)
    return found[:limit], max(0, len(found) - limit)


def normalize_phone_number(value, default_region="UA"):
    """Return (E.164, validity, region, type_label); use UA for local-format numbers."""
    if phonenumbers is None:
        digits = re.sub(r"\D", "", value)
        if len(digits) < 9 or len(digits) > 15:
            return None, False, None, None
        # Fallback is deliberately marked as unverified; install phonenumbers for full validation.
        return ("+" + digits if value.strip().startswith("+") else "+380" + digits.lstrip("0")), False, None, None
    try:
        parsed = phonenumbers.parse(value, default_region)
        if not phonenumbers.is_possible_number(parsed) or not phonenumbers.is_valid_number(parsed):
            return None, False, None, None
        number_type = phonenumbers.number_type(parsed)
        type_names = {
            phonenumbers.PhoneNumberType.MOBILE: "мобильный",
            phonenumbers.PhoneNumberType.FIXED_LINE: "стационарный",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "стационарный/мобильный",
            phonenumbers.PhoneNumberType.VOIP: "VoIP",
            phonenumbers.PhoneNumberType.TOLL_FREE: "бесплатный номер",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "платный номер",
        }
        return (
            phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            True,
            phonenumbers.region_code_for_number(parsed),
            type_names.get(number_type, "тип не определён"),
        )
    except Exception:
        return None, False, None, None


def normalize_url(url):
    url = url.strip().rstrip(".,;!?)\\]")
    if url.lower().startswith("www."):
        url = "https://" + url
    elif not re.match(r"^[a-z][a-z0-9+.-]*://", url, flags=re.IGNORECASE):
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Поддерживаются только HTTP и HTTPS")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Некорректный адрес или URL с учётными данными")
    try:
        _ = parsed.port  # Проверяем корректность номера порта.
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError):
        raise ValueError("Некорректное доменное имя или порт")
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("Некорректное доменное имя")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
            raise ValueError("Некорректное доменное имя")
    netloc_host = f"[{host}]" if ":" in host else host
    return parsed._replace(netloc=netloc_host + ((":" + str(parsed.port)) if parsed.port else ""), fragment="").geturl()


# ====================== КРИПТОБОТ API (CRYPTO PAY) ======================
async def check_crypto_pay_connection() -> dict:
    """Read-only authentication check via Crypto Pay getMe; never exposes the token."""
    if not CRYPTO_PAY_TOKEN:
        return {"status": "missing_token"}

    headers = {"Crypto-Pay-API-Token": CRYPTO_PAY_TOKEN}
    timeout = aiohttp.ClientTimeout(total=10, connect=5)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(CRYPTO_PAY_API_URL + "getMe", headers=headers) as resp:
                try:
                    data = await resp.json(content_type=None)
                except (ValueError, aiohttp.ContentTypeError):
                    return {"status": "invalid_response", "http_status": resp.status}

                error = data.get("error") if isinstance(data, dict) else None
                error_name = error.get("name") if isinstance(error, dict) else None
                if resp.status == 401 or (isinstance(error, dict) and error.get("code") == 401):
                    return {"status": "unauthorized", "http_status": resp.status}
                if resp.status == 429:
                    return {"status": "rate_limited", "http_status": resp.status}
                if resp.status != 200:
                    return {"status": "http_error", "http_status": resp.status, "error_name": error_name}
                if not isinstance(data, dict) or data.get("ok") is not True or not isinstance(data.get("result"), dict):
                    return {"status": "api_error", "http_status": resp.status, "error_name": error_name}

                app = data["result"]
                return {
                    "status": "ok",
                    "app_id": app.get("app_id"),
                    "app_name": str(app.get("name") or ""),
                    "bot_username": str(app.get("payment_processing_bot_username") or ""),
                }
    except asyncio.TimeoutError:
        return {"status": "timeout"}
    except aiohttp.ClientError as error:
        return {"status": "network_error", "error_type": type(error).__name__}
    except Exception as error:
        return {"status": "unexpected_error", "error_type": type(error).__name__}


async def create_crypto_invoice(amount_usd: float, payload: str) -> dict:
    if not CRYPTO_PAY_TOKEN:
        print("CryptoPay: invoice creation skipped; CRYPTO_PAY_TOKEN is not configured.")
        return {}

    # Crypto Pay amounts are sent as decimal strings; reject malformed values
    # before making a remote request.
    from decimal import Decimal, InvalidOperation
    try:
        amount = Decimal(str(amount_usd))
        if not amount.is_finite() or amount <= 0 or amount != amount.quantize(Decimal("0.01")):
            print("CryptoPay: invoice creation rejected an invalid amount.")
            return {}
    except (InvalidOperation, ValueError, TypeError):
        print("CryptoPay: invoice creation rejected an invalid amount.")
        return {}

    headers = {"Crypto-Pay-API-Token": CRYPTO_PAY_TOKEN}
    data = {
        "asset": "USDT",
        "amount": format(amount, ".2f"),
        "description": f"Оплата услуг в ScamShield ({payload})",
        "payload": payload,
        "expires_in": 1800
    }
    try:
        timeout = aiohttp.ClientTimeout(total=10, connect=5)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(CRYPTO_PAY_API_URL + "createInvoice", headers=headers, json=data) as resp:
                try:
                    result = await resp.json(content_type=None)
                except (ValueError, aiohttp.ContentTypeError):
                    print(f"CryptoPay: createInvoice returned non-JSON response (HTTP {resp.status}).")
                    return {}

                if resp.status == 200 and isinstance(result, dict) and result.get("ok") is True:
                    invoice = result.get("result")
                    if isinstance(invoice, dict) and isinstance(invoice.get("invoice_id"), int) and invoice.get("invoice_id") > 0:
                        # Current Crypto Pay responses use bot_invoice_url;
                        # keep pay_url as an internal compatibility alias.
                        payment_url = invoice.get("bot_invoice_url") or invoice.get("pay_url")
                        if isinstance(payment_url, str) and payment_url.startswith("https://"):
                            invoice = dict(invoice)
                            invoice["pay_url"] = payment_url
                            return invoice
                    print("CryptoPay: createInvoice returned an incomplete invoice object.")
                    return {}

                error = result.get("error") if isinstance(result, dict) else None
                error_name = error.get("name") if isinstance(error, dict) else "unknown_error"
                error_code = error.get("code") if isinstance(error, dict) else "unknown"
                print(f"CryptoPay: createInvoice failed (HTTP {resp.status}, code={error_code}, name={error_name}).")
    except asyncio.TimeoutError:
        print("CryptoPay: createInvoice timed out.")
    except aiohttp.ClientError as error:
        print(f"CryptoPay: createInvoice network error ({type(error).__name__}).")
    except Exception as error:
        print(f"CryptoPay: createInvoice unexpected error ({type(error).__name__}).")
    return {}


# ====================== ИЗВЕСТНЫЕ ПОПУЛЯРНЫЕ ДОМЕНЫ ======================
# Только точное совпадение домена или его поддомена. Это НЕ белый список
# безопасности: URLhaus и технические проверки продолжают выполняться.
ALLOWED_POPULAR_DOMAINS = {
    "google.com", "youtube.com", "youtu.be", "gmail.com", "googleapis.com",
    "microsoft.com", "live.com", "outlook.com", "office.com", "windows.com",
    "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
    "github.com", "githubusercontent.com", "gitlab.com", "stackoverflow.com",
    "wikipedia.org", "wikimedia.org", "cloudflare.com", "mozilla.org",
    "openai.com", "chatgpt.com", "telegram.org", "t.me",
    "facebook.com", "instagram.com", "whatsapp.com", "x.com", "twitter.com",
    "linkedin.com", "reddit.com", "discord.com", "twitch.tv",
    "paypal.com", "stripe.com", "visa.com", "mastercard.com",
    "gov.ua", "diia.gov.ua", "bank.gov.ua", "privatbank.ua",
    "monobank.ua", "oschadbank.ua", "ukr.net", "rozetka.com.ua",
}

def is_popular_allowed_domain(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in ALLOWED_POPULAR_DOMAINS)


# ====================== ПРОВЕРКА URL С КЭШИРОВАНИЕМ ======================
def _get_domain_age_sync(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if not creation:
            return {"age_days": None, "created": None, "error": "Дата создания не найдена"}
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - creation).days
        return {"age_days": age_days, "created": creation.strftime("%Y-%m-%d"), "error": None}
    except Exception as e:
        return {"age_days": None, "created": None, "error": str(e)}


async def get_domain_age(domain: str) -> dict:
    # WHOIS is blocking; keep it off the event loop and bound the wait.
    try:
        return await asyncio.wait_for(asyncio.to_thread(_get_domain_age_sync, domain), timeout=8)
    except asyncio.TimeoutError:
        return {"age_days": None, "created": None, "error": "WHOIS timeout"}


async def resolve_public_addresses(domain: str) -> list:
    """Resolve once and reject loopback, private, link-local and reserved targets."""
    try:
        ip = ipaddress.ip_address(domain)
        addresses = [str(ip)]
    except ValueError:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, None, type=socket.SOCK_STREAM), timeout=6
        )
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if not addresses:
        raise ValueError("Домен не разрешается в IP-адрес")
    for value in addresses:
        ip_obj = ipaddress.ip_address(value.split("%", 1)[0])
        if not ip_obj.is_global:
            raise ValueError("Домен указывает на локальный, служебный или непубличный IP-адрес")
    return addresses


def _check_ssl_sync(domain: str, addresses: list, port: int = 443) -> dict:
    try:
        context = ssl.create_default_context()
        last_error = "Не удалось установить TLS-соединение"
        for address in addresses:
            try:
                with socket.create_connection((address, port), timeout=6) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        days_left = (not_after - datetime.utcnow()).days
                        return {"valid": True, "days_left": days_left, "issuer": dict(x[0] for x in cert.get('issuer', [])).get('organizationName', 'Unknown'), "error": None}
            except Exception as exc:
                last_error = str(exc)
        return {"valid": False, "days_left": None, "issuer": None, "error": last_error}
    except Exception as e:
        return {"valid": False, "days_left": None, "issuer": None, "error": str(e)}


async def check_ssl(domain: str, addresses: list, port: int = 443) -> dict:
    # Connect to the already-vetted IPs, preserving the hostname for TLS SNI.
    return await asyncio.to_thread(_check_ssl_sync, domain, addresses, port)


async def check_urlhaus(host: str):
    """Query URLhaus by hostname and distinguish active from historical URLs."""
    if not URLHAUS_AUTH_KEY:
        return {"status": "not_configured", "urls": [], "active_urls": []}

    api_url = "https://urlhaus-api.abuse.ch/v1/host/"
    headers = {"Auth-Key": URLHAUS_AUTH_KEY, "User-Agent": "ScamShield/2.5"}
    try:
        timeout = aiohttp.ClientTimeout(total=12, connect=5)
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            async with session.post(api_url, data={"host": host}) as response:
                if response.status in (401, 403):
                    return {"status": "auth_error", "urls": [], "active_urls": []}
                if response.status != 200:
                    return {"status": "unavailable", "urls": [], "active_urls": []}
                try:
                    data = await response.json(content_type=None)
                except Exception:
                    return {"status": "unavailable", "urls": [], "active_urls": []}
                if not isinstance(data, dict):
                    return {"status": "unavailable", "urls": [], "active_urls": []}
                query_status = data.get("query_status")
                if query_status == "ok":
                    urls = data.get("urls") or []
                    if not isinstance(urls, list):
                        return {"status": "unavailable", "urls": [], "active_urls": []}
                    active_urls = [
                        item for item in urls
                        if isinstance(item, dict) and str(item.get("url_status", "")).strip().lower() == "online"
                    ]
                    # URLhaus may return historical/offline entries. They remain evidence,
                    # but must not independently trigger an active high-risk verdict.
                    status = "malicious" if active_urls else ("listed_inactive" if urls else "unavailable")
                    return {"status": status, "urls": urls, "active_urls": active_urls}
                if query_status == "no_results":
                    return {"status": "not_listed", "urls": [], "active_urls": []}
                if query_status in ("invalid_host", "unknown_auth_key"):
                    return {"status": "auth_error" if query_status == "unknown_auth_key" else "unavailable", "urls": [], "active_urls": []}
                return {"status": "unavailable", "urls": [], "active_urls": []}
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        return {"status": "unavailable", "urls": [], "active_urls": []}
    except Exception:
        return {"status": "unavailable", "urls": [], "active_urls": []}


def redact_url_for_reputation(url: str) -> str:
    """Remove query/fragment and mask likely bearer/reset tokens before third-party lookup."""
    parsed = urlparse(url)
    parts = parsed.path.split("/")
    sensitive_next = False
    safe_parts = []
    sensitive_markers = {"token", "auth", "session", "reset", "verify", "verification", "invite", "confirm", "password", "key"}
    for part in parts:
        if sensitive_next and part:
            safe_parts.append("[redacted]")
            sensitive_next = False
            continue
        safe_parts.append(part)
        if part.lower() in sensitive_markers:
            sensitive_next = True
        elif len(part) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", part):
            safe_parts[-1] = "[redacted]"
    return parsed._replace(path="/".join(safe_parts), query="", fragment="").geturl()


async def check_urlhaus_url(url: str):
    """Check the exact URL (not just its host) against URLhaus."""
    if not URLHAUS_AUTH_KEY:
        return {"status": "not_configured", "url_status": None, "threat": None, "date_added": None}
    headers = {"Auth-Key": URLHAUS_AUTH_KEY, "User-Agent": "ScamShield/6.1"}
    # Query strings can contain session tokens, email addresses or reset codes.
    # Submit only scheme + host + path to the external reputation provider.
    reputation_target = redact_url_for_reputation(url)
    timeout = aiohttp.ClientTimeout(total=12, connect=5)
    try:
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            async with session.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": reputation_target}) as response:
                if response.status in (401, 403):
                    return {"status": "auth_error"}
                if response.status != 200:
                    return {"status": "unavailable"}
                data = await response.json(content_type=None)
                if not isinstance(data, dict):
                    return {"status": "unavailable"}
                status = data.get("query_status")
                if status == "no_results":
                    return {"status": "not_listed"}
                if status == "ok":
                    url_status = str(data.get("url_status") or "").lower()
                    return {
                        "status": "malicious" if url_status == "online" else "listed_inactive",
                        "url_status": url_status,
                        "threat": str(data.get("threat") or "")[:120],
                        "date_added": str(data.get("date_added") or "")[:40],
                    }
                if status == "unknown_auth_key":
                    return {"status": "auth_error"}
                return {"status": "unavailable"}
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError):
        return {"status": "unavailable"}
    except Exception:
        return {"status": "unavailable"}


class _PinnedResolver(aiohttp.abc.AbstractResolver):
    """Resolver that pins a request to IPs already checked as globally routable."""
    def __init__(self, addresses):
        self.addresses = list(addresses)

    async def resolve(self, host, port=0, family=socket.AF_INET):
        result = []
        for address in self.addresses:
            ip_obj = ipaddress.ip_address(address)
            result.append({
                "hostname": host, "host": address, "port": port,
                "family": socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET,
                "proto": 0, "flags": 0,
            })
        return result

    async def close(self):
        return None


async def check_redirect_chain(start_url, max_hops=5):
    """Follow redirects manually, validating and pinning every hop to public IPs."""
    current = normalize_url(start_url)
    chain = []
    redirect_codes = {301, 302, 303, 307, 308}
    for hop in range(max_hops + 1):
        parsed = urlparse(current)
        host = parsed.hostname or ""
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        expected_port = 443 if parsed.scheme == "https" else 80
        if port != expected_port:
            return {"status": "blocked", "chain": chain, "reason": f"Перенаправление использует нестандартный порт {port}."}
        try:
            addresses = await resolve_public_addresses(host)
        except ValueError as exc:
            return {"status": "blocked", "chain": chain, "reason": str(exc)}
        except (socket.gaierror, asyncio.TimeoutError, OSError) as exc:
            return {"status": "unavailable", "chain": chain, "reason": type(exc).__name__}
        resolver = _PinnedResolver(addresses)
        connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False, ssl=True)
        timeout = aiohttp.ClientTimeout(total=9, connect=5, sock_read=4)
        try:
            async with aiohttp.ClientSession(connector=connector, timeout=timeout, trust_env=False) as session:
                async with session.get(
                    current, allow_redirects=False,
                    headers={"Range": "bytes=0-0", "User-Agent": "ScamShield/6.1 redirect-audit"}
                ) as response:
                    status = int(response.status)
                    chain.append({"url": current, "status": status, "ip": addresses[0]})
                    location = response.headers.get("Location")
                    response.release()
            if status not in redirect_codes or not location:
                return {"status": "ok", "chain": chain, "final_url": current}
            if hop >= max_hops:
                return {"status": "blocked", "chain": chain, "reason": "Превышено допустимое число перенаправлений."}
            try:
                current = normalize_url(urljoin(current, location))
            except ValueError:
                return {"status": "blocked", "chain": chain, "reason": "Перенаправление ведёт на некорректный или запрещённый URL."}
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
            return {"status": "unavailable", "chain": chain, "reason": type(exc).__name__}
    return {"status": "blocked", "chain": chain, "reason": "Цепочка перенаправлений не завершена."}


def url_cache_key(url: str) -> str:
    """Cache exact URLs independently; domain-only keys can mix safe and malicious paths."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


async def analyze_url(url: str) -> str:
    try:
        url = normalize_url(url)
        parsed = urlparse(url)
        domain = parsed.hostname or ""
        intel_matches = THREAT_INTEL.lookup("url", url) or THREAT_INTEL.lookup("domain", domain)
        if intel_matches:
            return risk_result("high", [
                "URL или домен найден в подключённой threat-intelligence базе.",
                *intel_match_reasons(intel_matches, "URL / домен"),
                "Сверьте полный адрес и контекст: запись источника является сильным сигналом, но её актуальность зависит от времени обновления."
            ])
        local_url_match = DB.execute(
            "SELECT type, value, description FROM scam_database "
            "WHERE (type = 'url' AND lower(value) = ?) OR (type = 'domain' AND lower(value) = ?) LIMIT 1",
            (url.lower(), domain.lower())
        ).fetchone()
        if local_url_match:
            return risk_result("high", [
                f"URL или домен найден в локальной базе сообщений о мошенничестве ScamShield: {local_url_match['value']}.",
                f"Тип записи: {local_url_match['type']}.",
                f"Основание записи: {local_url_match['description'] or 'описание не указано'}.",
                "Запись является сигналом для осторожности; источник и контекст сообщения следует учитывать отдельно."
            ])
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        expected_port = 443 if parsed.scheme == "https" else 80
        if port != expected_port:
            return risk_result("unavailable", [
                f"Нестандартный порт {port}. Сейчас проверяются только HTTPS:443 и HTTP:80.",
                "Проверка для этого адреса не выполнялась."
            ])
        addresses = await resolve_public_addresses(domain)
    except socket.gaierror:
        return risk_result("unavailable", [
            "Домен не найден в DNS или DNS-сервер не ответил.",
            "Проверка репутации и соединения не завершена. Проверьте написание адреса и повторите попытку позже."
        ])
    except asyncio.TimeoutError:
        return risk_result("unavailable", ["Истекло время ожидания DNS-ответа. Проверка сайта не завершена."])
    except (ValueError, OSError) as error:
        safe_message = str(error)
        if isinstance(error, OSError):
            safe_message = "Не удалось установить сетевое соединение или получить DNS-ответ."
        return risk_result("unavailable", [f"Не удалось проверить адрес: {safe_message}"])
    except Exception as error:
        return risk_result("unavailable", [f"Не удалось подготовить проверку сайта: {type(error).__name__}"])

    cache_key = url_cache_key(url)
    cached = DB.execute("SELECT result_text, cached_at FROM url_cache WHERE domain = ?", (cache_key,)).fetchone()
    if cached and cached["cached_at"]:
        cached_age = int(time.time()) - cached["cached_at"]
        # Короткий TTL также ускоряет обновление ранее закэшированных результатов.
        if 0 <= cached_age < 120:
            cached_text = str(cached["result_text"] or "")
            cache_marker = "[[SCAMSHIELD_HTML_ESCAPED_V1]]\n"
            if cached_text.startswith(cache_marker):
                return cached_text[len(cache_marker):]
            # Older cache entries predate report escaping. They contain plain report
            # text (no intentional HTML tags), so escape the complete legacy result.
            return html.escape(cached_text, quote=False)

    reasons = [f"Домен: {domain}", f"Схема соединения: {parsed.scheme.upper()}."]
    reasons.extend(intel_coverage_reasons())
    if "xn--" in domain:
        reasons.append("Домен содержит IDN/Punycode-метку. Это может быть легитимная локализованная запись, но стоит вручную сверить написание с официальным доменом бренда.")
    allowlisted = is_popular_allowed_domain(domain)
    if allowlisted:
        reasons.append("Домен входит во встроенный список известных популярных доменов ScamShield. Это положительный репутационный сигнал, но не гарантия безопасности конкретной страницы.")
    else:
        reasons.append("Домен не входит во встроенный список известных популярных доменов.")

    score = 0
    urlhaus_data, exact_url_data = await asyncio.gather(
        check_urlhaus(domain), check_urlhaus_url(url)
    )
    urlhaus_result = urlhaus_data["status"]
    exact_url_result = exact_url_data.get("status", "unavailable")
    listed_urls = urlhaus_data.get("urls", [])
    active_urls = urlhaus_data.get("active_urls", [])
    if exact_url_result == "malicious":
        score += 100
        reasons.append(
            f"URLhaus обнаружил URL-путь (без query-параметров) в активном вредоносном состоянии (threat: {exact_url_data.get('threat') or 'не указан'}). Это сильный сигнал риска."
        )
    elif exact_url_result == "listed_inactive":
        reasons.append("URL-путь присутствует в URLhaus как историческая/неактивная запись; текущая активность не подтверждена.")
    elif exact_url_result == "not_listed":
        reasons.append("Путь URL (без query-параметров и фрагмента, которые могут содержать секреты) не найден в URLhaus на момент проверки; это не гарантия безопасности.")
    elif exact_url_result == "not_configured":
        reasons.append("Проверка URL-пути в URLhaus пропущена: Auth-Key не настроен. При внешнем запросе query-параметры удаляются, а похожие на токены сегменты пути маскируются.")
    elif exact_url_result == "auth_error":
        reasons.append("URLhaus отклонил ключ при проверке точного URL.")
    else:
        reasons.append("Проверка точного URL в URLhaus временно недоступна.")
    reasons.append("Для внешней проверки URLhaus query-параметры и fragment не передаются; вероятные токены в пути маскируются.")
    if urlhaus_result == "malicious":
        score += 100
        reasons.append(f"URLhaus обнаружил активные вредоносные URL на домене: активных записей — {len(active_urls)}, всего записей — {len(listed_urls)}. Это серьёзный сигнал риска.")
    elif urlhaus_result == "listed_inactive":
        reasons.append(f"URLhaus содержит исторические/неактивные записи для домена: {len(listed_urls)}. Активных URL сейчас не обнаружено. Это повод для осторожности, но само по себе не подтверждает текущую вредоносную активность.")
    elif urlhaus_result == "not_listed":
        reasons.append("URLhaus не обнаружил известных вредоносных URL на этом домене на момент проверки. Это не является гарантией безопасности.")
    elif urlhaus_result == "not_configured":
        reasons.append("URLhaus не опрашивался: в .env не настроен URLHAUS_AUTH_KEY. Остальные технические проверки выполняются независимо.")
    elif urlhaus_result == "auth_error":
        reasons.append("URLhaus отклонил Auth-Key. Проверьте URLHAUS_AUTH_KEY в .env; это проблема настройки источника, а не признак опасности домена.")
    else:
        reasons.append("URLhaus временно не ответил. Это сбой внешнего источника, а не признак опасности домена.")

    if urlhaus_result == "malicious" or exact_url_result == "malicious":
        redirect_info = {"status": "skipped", "chain": [], "reason": "Пропущено: URL уже отмечен URLhaus как активный вредоносный."}
        reasons.append("Переходы по ссылке не выполнялись, поскольку URLhaus уже сообщил об активной вредоносной записи.")
    else:
        redirect_info = await check_redirect_chain(url)
    if redirect_info.get("status") == "ok":
        hops = redirect_info.get("chain", [])
        reasons.append(f"Цепочка перенаправлений проверена: переходов/ответов — {len(hops)}; конечный адрес: {redirect_info.get('final_url', url)}.")
        if len(hops) > 1:
            reasons.append("Сайт использует перенаправления. Проверьте, соответствует ли конечный домен ожидаемому сервису.")
    elif redirect_info.get("status") == "blocked":
        score += 35
        reasons.append(f"Небезопасная цепочка перенаправлений заблокирована: {redirect_info.get('reason', 'небезопасный переход')}.")
    else:
        reasons.append("Цепочку перенаправлений не удалось полностью проверить; сетевой результат считается частичным.")

    age_info = await get_domain_age(domain)
    if age_info.get("age_days") is not None:
        age = max(0, int(age_info["age_days"]))
        if age < 14:
            score += 45
            reasons.append(f"Домен очень молодой: {age} дн. Это дополнительный риск, но не доказательство мошенничества.")
        elif age < 60:
            score += 25
            reasons.append(f"Возраст домена: {age} дн.; недавняя регистрация требует осторожности.")
        else:
            reasons.append(f"Возраст домена: {age} дн.")
    else:
        reasons.append("Возраст домена не удалось установить; отсутствие WHOIS-данных не трактуется как доказательство опасности.")

    ssl_info = {"valid": False, "days_left": None, "error": "TLS не используется"}
    if parsed.scheme == "https":
        ssl_info = await check_ssl(domain, addresses, port)
        if not ssl_info.get("valid"):
            score += 35
            reasons.append(f"TLS-сертификат не удалось подтвердить: {ssl_info.get('error') or 'неизвестная ошибка'}.")
        else:
            days_left = ssl_info.get("days_left")
            if isinstance(days_left, int) and days_left < 0:
                score += 35
                reasons.append("TLS-сертификат просрочен.")
            elif isinstance(days_left, int) and days_left <= 7:
                score += 10
                reasons.append(f"TLS-сертификат скоро истекает: осталось {days_left} дн.")
            else:
                reasons.append(f"TLS-сертификат действителен (осталось дней: {days_left if days_left is not None else 'неизвестно'}). HTTPS само по себе не доказывает безопасность.")
    else:
        score += 15
        reasons.append("Сайт использует HTTP без шифрования соединения. Это риск перехвата данных, но не доказательство мошенничества.")

    if score >= 70 or urlhaus_result == "malicious":
        level = "high"
    elif score >= 25:
        level = "medium"
    elif urlhaus_result in ("unavailable", "not_configured", "auth_error"):
        level = "partial"
    elif urlhaus_result == "listed_inactive":
        level = "unknown"
    elif urlhaus_result == "not_listed" and exact_url_result == "not_listed" and redirect_info.get("status") == "ok" and parsed.scheme == "https" and ssl_info.get("valid") and (allowlisted or (age_info.get("age_days") is not None and age_info["age_days"] >= 60)):
        level = "low"
    else:
        level = "unknown"

    checked_sources = ["DNS-разрешение", "WHOIS (если доступен)", "TLS" if parsed.scheme == "https" else "проверка схемы HTTP", "список популярных доменов ScamShield"]
    if urlhaus_result in ("malicious", "listed_inactive", "not_listed") or exact_url_result in ("malicious", "listed_inactive", "not_listed"):
        checked_sources.insert(0, "URLhaus (точный URL и/или домен)")
    checked_sources.append("цепочка перенаправлений с DNS/IP-проверкой" if redirect_info.get("status") == "ok" else "попытка проверки перенаправлений (частично/заблокировано)")
    reasons.append("Выполнено: " + ", ".join(checked_sources) + ".")
    if urlhaus_result in ("unavailable", "not_configured", "auth_error"):
        reasons.append("Итог: технические проверки выполнены; репутационный источник URLhaus не дал результата. Это частичная проверка, а не подтверждение безопасности или опасности.")
    reasons.append("Не анализируются HTML/JavaScript, формы авторизации, содержимое загрузок и поведение страницы после её открытия. Проверка перенаправлений ограничена пятью переходами и не означает, что содержимое сайта безопасно.")
    result = risk_result(level, reasons)
    cache_marker = "[[SCAMSHIELD_HTML_ESCAPED_V1]]\n"
    DB.execute("INSERT OR REPLACE INTO url_cache (domain, result_text, cached_at) VALUES (?, ?, ?)", (cache_key, cache_marker + result, int(time.time())))
    DB.commit()
    return result


# ====================== ПРОВЕРКА КРИПТОАДРЕСОВ ======================
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {char: index for index, char in enumerate(_B58_ALPHABET)}


def _base58check_payload(value: str):
    """Decode Base58Check and return payload bytes, or None on checksum failure."""
    number = 0
    try:
        for char in value:
            number = number * 58 + _B58_INDEX[char]
    except KeyError:
        return None
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_zeroes = len(value) - len(value.lstrip("1"))
    raw = b"\x00" * leading_zeroes + raw
    if len(raw) < 5:
        return None
    payload, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return payload if checksum == expected else None


def _bech32_polymod(values):
    generators = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    check = 1
    for value in values:
        top = check >> 25
        check = ((check & 0x1ffffff) << 5) ^ value
        for index, generator in enumerate(generators):
            if (top >> index) & 1:
                check ^= generator
    return check


def _bech32_hrp_expand(hrp):
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _convertbits(data, frombits, tobits, pad=False):
    accumulator = 0
    bits = 0
    result = []
    max_value = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        accumulator = (accumulator << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            result.append((accumulator >> bits) & max_value)
    if pad:
        if bits:
            result.append((accumulator << (tobits - bits)) & max_value)
    elif bits >= frombits or ((accumulator << (tobits - bits)) & max_value):
        return None
    return result


def validate_bitcoin_address(address: str):
    """Validate Bitcoin mainnet legacy Base58Check and SegWit Bech32/Bech32m."""
    if not isinstance(address, str) or not (14 <= len(address) <= 90):
        return None
    if address.lower().startswith("bc1"):
        if address.lower() != address and address.upper() != address:
            return None  # BIP-173 forbids mixed case.
        value = address.lower()
        if len(value) > 90 or value.rfind("1") < 1:
            return None
        separator = value.rfind("1")
        hrp, data_part = value[:separator], value[separator + 1:]
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        if hrp != "bc" or len(data_part) < 7:
            return None
        try:
            data = [charset.index(char) for char in data_part]
        except ValueError:
            return None
        polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
        if polymod not in (1, 0x2bc830a3):
            return None
        payload = data[:-6]
        if not payload:
            return None
        witness_version = payload[0]
        if witness_version > 16:
            return None
        program = _convertbits(payload[1:], 5, 8, False)
        if program is None or not (2 <= len(program) <= 40):
            return None
        if witness_version == 0:
            if polymod != 1 or len(program) not in (20, 32):
                return None
            return "Bitcoin mainnet SegWit v0"
        if polymod != 0x2bc830a3:
            return None
        if witness_version == 1 and len(program) == 32:
            return "Bitcoin mainnet Taproot (v1)"
        return "Bitcoin mainnet SegWit v" + str(witness_version)

    if not (26 <= len(address) <= 35):
        return None
    payload = _base58check_payload(address)
    if payload is None or len(payload) != 21:
        return None
    if payload[0] == 0x00:
        return "Bitcoin mainnet P2PKH"
    if payload[0] == 0x05:
        return "Bitcoin mainnet P2SH"
    return None


def identify_crypto_address(value: str):
    """Return (network/type, normalized address) for supported address formats."""
    candidate = value.strip()
    if re.fullmatch(r"0x[a-fA-F0-9]{40}", candidate):
        # Mixed-case EIP-55 requires Keccak-256; do not confuse NIST SHA3-256 with Keccak.
        checksum_note = "Формат EVM-адреса распознан; контрольная сумма EIP-55 не проверялась."
        if candidate[2:].islower() or candidate[2:].isupper():
            checksum_note = "Адрес записан в едином регистре; контрольная сумма EIP-55 отсутствует и не может быть подтверждена."
        return "EVM-совместимый адрес (Ethereum и совместимые сети)", candidate.lower(), checksum_note
    btc_type = validate_bitcoin_address(candidate)
    if btc_type:
        return btc_type, candidate, "Контрольная сумма адреса Bitcoin проверена."
    return None


# Небольшой in-memory cache защищает публичный API от повторных одинаковых запросов.
BITCOIN_ANALYSIS_CACHE = {}
BITCOIN_ANALYSIS_CACHE_TTL = 60
BITCOIN_API_BASE = "https://mempool.space/api"
EVM_ANALYSIS_CACHE = {}
EVM_ANALYSIS_CACHE_TTL = 120
EVM_NETWORKS = {
    "ethereum": {"name": "Ethereum", "symbol": "ETH", "explorer": "https://eth.blockscout.com", "api": "https://eth.blockscout.com/api/v2"},
    "polygon": {"name": "Polygon PoS", "symbol": "POL", "explorer": "https://polygon.blockscout.com", "api": "https://polygon.blockscout.com/api/v2"},
}
BNB_RPC_URL = "https://bsc-dataseed.bnbchain.org"


async def fetch_bitcoin_chain_data(address: str):
    """Fetch public Bitcoin address stats and a bounded recent transaction sample."""
    cached = BITCOIN_ANALYSIS_CACHE.get(address)
    now = time.time()
    if cached and now - cached[0] < BITCOIN_ANALYSIS_CACHE_TTL:
        return cached[1]

    timeout = aiohttp.ClientTimeout(total=12, connect=5)
    headers = {"User-Agent": "ScamShield/2.0 (public address risk check)"}
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        async with session.get(f"{BITCOIN_API_BASE}/address/{address}") as response:
            if response.status == 429:
                raise RuntimeError("rate_limited")
            if response.status != 200:
                raise RuntimeError(f"provider_http_{response.status}")
            stats = await response.json(content_type=None)
        async with session.get(f"{BITCOIN_API_BASE}/address/{address}/txs") as response:
            if response.status == 429:
                raise RuntimeError("rate_limited")
            if response.status != 200:
                raise RuntimeError(f"provider_http_{response.status}")
            transactions = await response.json(content_type=None)

    if not isinstance(stats, dict) or not isinstance(transactions, list):
        raise RuntimeError("invalid_provider_response")
    result = (stats, transactions[:10])
    BITCOIN_ANALYSIS_CACHE[address] = (now, result)
    return result


def _btc_amount(satoshis):
    try:
        return f"{int(satoshis) / 100_000_000:.8f} BTC"
    except (TypeError, ValueError):
        return "неизвестно"


def _summarize_bitcoin_transactions(address, transactions, limit=5):
    summaries = []
    for tx in transactions[:limit]:
        if not isinstance(tx, dict):
            continue
        txid = str(tx.get("txid", ""))
        status = tx.get("status") or {}
        confirmed = bool(status.get("confirmed"))
        timestamp = status.get("block_time")
        if confirmed and isinstance(timestamp, (int, float)):
            date_label = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
        else:
            date_label = "ожидает подтверждения" if not confirmed else "дата неизвестна"

        input_value = 0
        output_value = 0
        for item in tx.get("vin", []):
            prevout = item.get("prevout") or {}
            if prevout.get("scriptpubkey_address") == address:
                input_value += int(prevout.get("value", 0) or 0)
        for item in tx.get("vout", []):
            if item.get("scriptpubkey_address") == address:
                output_value += int(item.get("value", 0) or 0)

        net = output_value - input_value
        if net > 0:
            direction = "входящая"
            amount = _btc_amount(net)
        elif net < 0:
            direction = "исходящая"
            amount = _btc_amount(abs(net))
        else:
            direction = "движение не определено"
            amount = "—"
        if txid:
            summaries.append(
                f"Чистое изменение по адресу ({direction}): {amount}; {date_label}; TXID {txid[:16]}…; "
                f"{'подтверждена' if confirmed else 'не подтверждена'}"
            )
    return summaries


async def _evm_get_json(session, url):
    async with session.get(url) as response:
        if response.status == 429:
            raise RuntimeError("rate_limited")
        if response.status != 200:
            raise RuntimeError(f"provider_http_{response.status}")
        data = await response.json(content_type=None)
        if not isinstance(data, (dict, list)):
            raise RuntimeError("invalid_provider_response")
        return data


def _wei_to_native(value, symbol):
    try:
        return f"{int(value or 0) / 10**18:.8f} {symbol}"
    except (TypeError, ValueError):
        return "неизвестно"


def _evm_short(value):
    return value[:10] + "…" + value[-6:] if isinstance(value, str) and len(value) > 20 else (value or "неизвестно")


async def _fetch_blockscout_network(session, address, network_key, config):
    base = config["api"]
    address_data, counters, transactions, token_transfers = await asyncio.gather(
        _evm_get_json(session, f"{base}/addresses/{address}"),
        _evm_get_json(session, f"{base}/addresses/{address}/counters"),
        _evm_get_json(session, f"{base}/addresses/{address}/transactions"),
        _evm_get_json(session, f"{base}/addresses/{address}/token-transfers?type=ERC-20,ERC-721,ERC-1155"),
        return_exceptions=True,
    )
    if isinstance(address_data, BaseException):
        raise address_data
    if not isinstance(address_data, dict):
        raise RuntimeError("invalid_address_data")

    balance = address_data.get("coin_balance")
    tx_count = None
    if isinstance(counters, dict):
        tx_count = counters.get("transactions_count") or counters.get("transactionsCount")
    if tx_count is None:
        tx_count = address_data.get("transactions_count")

    tx_items = transactions.get("items", []) if isinstance(transactions, dict) else []
    token_items = token_transfers.get("items", []) if isinstance(token_transfers, dict) else []
    tx_summaries = []
    for tx in tx_items[:5]:
        if not isinstance(tx, dict):
            continue
        tx_hash = tx.get("hash") or tx.get("transaction_hash")
        sender = (tx.get("from") or {}).get("hash", "") if isinstance(tx.get("from"), dict) else ""
        recipient = (tx.get("to") or {}).get("hash", "") if isinstance(tx.get("to"), dict) else ""
        amount = _wei_to_native(tx.get("value", "0"), config["symbol"])
        timestamp = tx.get("timestamp") or "дата неизвестна"
        method = tx.get("method") or "обычный перевод/вызов"
        direction = "исходящая" if sender.lower() == address.lower() else "входящая" if recipient.lower() == address.lower() else "связанная"
        if tx_hash:
            tx_summaries.append(f"{direction}: {amount}; {timestamp}; {method}; TX {tx_hash[:14]}…")

    token_summaries = []
    for item in token_items[:5]:
        if not isinstance(item, dict):
            continue
        token = item.get("token") or {}
        symbol = token.get("symbol") or token.get("name") or "токен"
        sender = (item.get("from") or {}).get("hash", "") if isinstance(item.get("from"), dict) else ""
        recipient = (item.get("to") or {}).get("hash", "") if isinstance(item.get("to"), dict) else ""
        direction = "отправка" if sender.lower() == address.lower() else "получение" if recipient.lower() == address.lower() else "движение"
        token_summaries.append(f"{direction}: {symbol}; {item.get('timestamp') or 'дата неизвестна'}")

    return {
        "name": config["name"], "symbol": config["symbol"], "balance": balance,
        "tx_count": tx_count, "transactions": tx_summaries,
        "token_transfers_count": counters.get("token_transfers_count") if isinstance(counters, dict) else None,
        "token_transfers": token_summaries,
        "explorer": config["explorer"],
        "status": "ok" if isinstance(transactions, dict) and isinstance(token_transfers, dict) else "partial",
    }


async def _fetch_bnb_network(session, address):
    async def rpc(method):
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": [address, "latest"]}
        async with session.post(BNB_RPC_URL, json=payload) as response:
            if response.status == 429:
                raise RuntimeError("rate_limited")
            if response.status != 200:
                raise RuntimeError(f"provider_http_{response.status}")
            data = await response.json(content_type=None)
            if not isinstance(data, dict) or data.get("error") or not data.get("result"):
                raise RuntimeError("invalid_rpc_response")
            return int(data["result"], 16)

    balance_wei, nonce = await asyncio.gather(rpc("eth_getBalance"), rpc("eth_getTransactionCount"))
    return {
        "name": "BNB Smart Chain", "symbol": "BNB", "balance": str(balance_wei),
        "tx_count": nonce, "transactions": [], "token_transfers_count": None,
        "token_transfers": [], "explorer": "https://bscscan.com", "status": "partial",
    }


async def fetch_evm_multichain_data(address):
    cached = EVM_ANALYSIS_CACHE.get(address.lower())
    now = time.time()
    if cached and now - cached[0] < EVM_ANALYSIS_CACHE_TTL:
        return cached[1]

    timeout = aiohttp.ClientTimeout(total=18, connect=6)
    headers = {"User-Agent": "ScamShield/2.4 (public EVM address risk check)"}
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        jobs = [
            _fetch_blockscout_network(session, address, key, cfg)
            for key, cfg in EVM_NETWORKS.items()
        ]
        jobs.append(_fetch_bnb_network(session, address))
        results = await asyncio.gather(*jobs, return_exceptions=True)

    networks = {}
    for name, result in zip(("Ethereum", "Polygon PoS", "BNB Smart Chain"), results):
        if isinstance(result, BaseException):
            reason = "лимит запросов" if str(result) == "rate_limited" else "внешний обозреватель временно недоступен"
            networks[name] = {"status": "unavailable", "error": reason}
        else:
            networks[name] = result
    if not any(item.get("status") in ("ok", "partial") for item in networks.values()):
        raise RuntimeError("all_evm_providers_unavailable")
    EVM_ANALYSIS_CACHE[address.lower()] = (now, networks)
    return networks


async def analyze_evm_address(address, validation_note, checked_at):
    try:
        networks = await fetch_evm_multichain_data(address)
    except asyncio.TimeoutError:
        return risk_result("unavailable", [
            "EVM-адрес распознан, но сетевые обозреватели не ответили вовремя.",
            "Баланс и история транзакций не подтверждены. Повторите проверку позднее."
        ])
    except Exception:
        return risk_result("unavailable", [
            "EVM-адрес распознан, но получить данные из Ethereum, Polygon и BNB Smart Chain не удалось.",
            "Это не доказывает безопасность или опасность адреса. Проверьте позднее."
        ])

    lines = [
        "EVM-АДРЕС: МУЛЬТИСЕТЕВАЯ ПРОВЕРКА",
        f"Адрес: {address}", f"Время проверки: {checked_at}.", validation_note,
        "Один и тот же EVM-адрес может существовать в нескольких сетях. Проверены сети независимо; совпадение адреса не означает, что активы или история между сетями общие."
    ]
    successful = 0
    for name in ("Ethereum", "Polygon PoS", "BNB Smart Chain"):
        data = networks.get(name, {})
        lines.append(f"\n{name}:")
        if data.get("status") == "unavailable":
            lines.append(f"Данные недоступны: {data.get('error', 'ошибка источника')}.")
            continue
        successful += 1
        lines.append(f"Нативный баланс: {_wei_to_native(data.get('balance'), data.get('symbol', 'coin'))}.")
        count = data.get("tx_count")
        if count is not None:
            if name == "BNB Smart Chain":
                lines.append(f"Счётчик исходящих транзакций (nonce): {count}. Полная история входящих/исходящих операций этим RPC не предоставляется.")
            else:
                lines.append(f"Всего транзакций по данным обозревателя: {count}.")
        else:
            lines.append("Счётчик транзакций недоступен.")
        if data.get("transactions"):
            lines.append("Последние нативные транзакции:")
            lines.extend(data["transactions"])
        elif name != "BNB Smart Chain":
            lines.append("В доступной выборке нативные транзакции не найдены.")
        if data.get("token_transfers_count") is not None:
            lines.append(f"Количество переводов токенов: {data['token_transfers_count']}.")
        if data.get("token_transfers"):
            lines.append("Последние движения токенов:")
            lines.extend(data["token_transfers"])
        if data.get("status") == "partial":
            lines.append("Проверка сети частичная: часть истории или токен-данных не получена.")
        lines.append(f"Обозреватель: {data.get('explorer')}.")

    if successful < 3:
        lines.append(f"Проверка завершена частично: данные получены для {successful} из 3 сетей.")
    else:
        lines.append("Публичные данные получены для всех трёх сетей.")
    lines.extend([
        "Локальная скам-база ScamShield не обнаружила совпадений (проверка выполнена отдельно перед анализом блокчейна)." if successful else "",
        "Это техническая проверка публичных данных, а не AML-отчёт и не установление личности владельца.",
        "Отсутствие жалоб, транзакций или баланса в одной сети не доказывает безопасность адреса в других сетях."
    ])
    return risk_result("unknown", [line for line in lines if line])


async def analyze_crypto_address(value: str):
    identified = identify_crypto_address(value)
    if not identified:
        return risk_result("invalid", [
            "Некорректный криптовалютный адрес: формат или контрольная сумма не прошли проверку.",
            "Bitcoin: проверьте адрес Legacy (1...), P2SH (3...) или SegWit/Taproot (bc1...). EVM: нужен адрес 0x и ровно 40 шестнадцатеричных символов после него.",
            "Поддерживаются Bitcoin mainnet и распознавание формата EVM. Для EVM-адресов история блокчейна пока не подключена."
        ])

    network, normalized, validation_note = identified
    intel_value = normalized.lower() if network.startswith("EVM") else normalized
    intel_matches = THREAT_INTEL.lookup("crypto", intel_value)
    if intel_matches:
        return risk_result("high", [
            f"Криптоадрес {normalized} найден в threat-intelligence базе.",
            *intel_match_reasons(intel_matches, "Криптоадрес"),
            "Совпадение является риск-сигналом; оно не устанавливает личность владельца и не является юридическим заключением."
        ])
    # Bitcoin Base58 is case-sensitive; EVM addresses are compared case-insensitively.
    if network.startswith("Bitcoin"):
        scam = DB.execute(
            "SELECT * FROM scam_database WHERE type = 'crypto' AND value = ?", (normalized,)
        ).fetchone()
    else:
        scam = DB.execute(
            "SELECT * FROM scam_database WHERE type = 'crypto' AND lower(value) = ?", (normalized.lower(),)
        ).fetchone()
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if scam:
        return risk_result("high", [
            f"Адрес {normalized} найден в локальной базе сообщений о мошенничестве ScamShield.",
            f"Тип адреса: {network}.",
            f"Время проверки: {checked_at}.",
            f"Основание записи: {scam['description']}",
            "Совпадение является сигналом для осторожности, но не официальным подтверждением противоправной деятельности."
        ])

    if not network.startswith("Bitcoin"):
        return await analyze_evm_address(normalized, validation_note, checked_at)

    try:
        stats, transactions = await fetch_bitcoin_chain_data(normalized)
        chain = stats.get("chain_stats") or {}
        mempool = stats.get("mempool_stats") or {}
        confirmed_count = int(chain.get("tx_count", 0) or 0)
        pending_count = int(mempool.get("tx_count", 0) or 0)
        received = int(chain.get("funded_txo_sum", 0) or 0)
        spent = int(chain.get("spent_txo_sum", 0) or 0)
        balance = received - spent
        lines = [
            f"Распознан тип адреса: {network}.",
            f"Время проверки: {checked_at}.",
            validation_note,
            "ДАННЫЕ БЛОКЧЕЙНА BITCOIN (источник: mempool.space):",
            f"Подтверждённых транзакций: {confirmed_count}.",
            f"Неподтверждённых транзакций в мемпуле: {pending_count}.",
            f"Всего получено по адресу: {_btc_amount(received)}.",
            f"Всего потрачено по адресу: {_btc_amount(spent)}.",
            f"Расчётный текущий остаток UTXO: {_btc_amount(balance)}.",
        ]
        tx_summaries = _summarize_bitcoin_transactions(normalized, transactions)
        if tx_summaries:
            lines.append("Последние операции (чистое изменение баланса адреса; до 5 из доступной выборки):")
            lines.extend(tx_summaries)
        else:
            lines.append("В доступной выборке недавние операции не найдены.")
        lines.extend([
            "Это техническая сводка публичного блокчейна, а не AML-проверка и не идентификация владельца.",
            "Связь с биржей, санкционными субъектами или мошенничеством не устанавливается только по объёму и истории переводов.",
            "Данные получены от стороннего публичного провайдера; при его ограничении или сбое проверка будет обозначена как незавершённая."
        ])
        return risk_result("unknown", lines)
    except asyncio.TimeoutError:
        return risk_result("unavailable", [
            f"Адрес распознан: {network}.",
            "Провайдер данных Bitcoin не ответил за отведённое время.",
            "История транзакций не проверена. Повторите запрос позднее."
        ])
    except Exception as error:
        reason = "провайдер временно ограничил запросы" if str(error) == "rate_limited" else "не удалось получить или обработать ответ провайдера"
        return risk_result("unavailable", [
            f"Адрес распознан: {network}.",
            f"Данные блокчейна не получены: {reason}.",
            "Это не означает, что адрес безопасен или опасен; проверка истории не завершена."
        ])


# ====================== ПРОВЕРКА TELEGRAM / ТЕЛЕФОНА ======================
def check_scam_db(check_type, value):
    return DB.execute("SELECT * FROM scam_database WHERE type = ? AND value = ?", (check_type, value.lower().strip())).fetchone()


def extract_telegram_candidate(text: str):
    """Detect an attempted @username or Telegram public link, including malformed ones."""
    value = (text or "").strip()
    if value.startswith("@"):
        return value[1:].split()[0].strip(".,;!?)") if value[1:].strip() else ""
    match = re.search(r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/([^/?#\s]+)", value, re.IGNORECASE)
    if match:
        return match.group(1).strip(".,;!?)")
    return None


async def check_telegram_public_username(username: str) -> str:
    """Best-effort lookup of a public t.me page; ambiguous pages are never treated as existing."""
    url = f"https://t.me/{username}"
    headers = {"User-Agent": "Mozilla/5.0 (compatible; ScamShield/2.3)"}
    timeout = aiohttp.ClientTimeout(total=10, connect=5)
    try:
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            async with session.get(url, allow_redirects=True) as response:
                body = await response.text(errors="ignore")
                final_host = (urlparse(str(response.url)).hostname or "").lower()
                if final_host not in {"t.me", "telegram.me", "www.t.me", "www.telegram.me"}:
                    return "unavailable"

                body_lower = body.lower()
                # Telegram sometimes responds with an HTTP 200 error page; require
                # an explicit not-found message rather than interpreting 200 as success.
                not_found_markers = (
                    "username not found",
                    "this user doesn't exist",
                    "this user does not exist",
                    "page not found",
                    "sorry, this page doesn't exist",
                )
                if response.status == 404 or any(marker in body_lower for marker in not_found_markers):
                    return "not_found"

                if response.status == 200:
                    title_match = re.search(
                        r'<div[^>]+class=["\'][^"\']*\btgme_page_title\b[^"\']*["\'][^>]*>(.*?)</div>',
                        body,
                        flags=re.IGNORECASE | re.DOTALL,
                    )
                    if title_match:
                        title_text = re.sub(r"<[^>]+>", " ", title_match.group(1))
                        title_text = " ".join(html.unescape(title_text).split())
                        if title_text and title_text.lower() not in {"telegram", "telegram messenger"}:
                            return "exists"
                return "unavailable"
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        return "unavailable"
    except Exception:
        return "unavailable"


async def analyze_telegram(text):
    candidate = extract_telegram_candidate(text)
    usernames = extract_usernames(text)
    if candidate is None:
        return risk_result("invalid", ["Не удалось распознать Telegram username. Отправьте @username или ссылку https://t.me/username."])
    if len(usernames) != 1 or not re.fullmatch(r"[A-Za-z0-9_]{5,32}", candidate or ""):
        return risk_result("invalid", ["Некорректный Telegram username или ссылка.", "Username должен содержать от 5 до 32 символов: латинские буквы, цифры и подчёркивания. Пришлите один публичный username, например @example_user."])

    username = candidate
    intel_matches = THREAT_INTEL.lookup("telegram", username)
    if intel_matches:
        return risk_result("high", [
            f"Telegram username @{username} найден в threat-intelligence базе.",
            *intel_match_reasons(intel_matches, "Telegram username"),
            "Публичная запись не подтверждает личность владельца аккаунта."
        ])
    existence = await check_telegram_public_username(username)
    if existence == "not_found":
        return risk_result("invalid", [
            f"Публичная страница Telegram для @{username} не найдена. Вероятно, аккаунт или публичное имя пользователя не существует либо уже удалено.",
            "Проверка выполнена по публичной странице t.me; если username недавно изменён или Telegram временно ограничивает доступ, повторите проверку позже."
        ])
    if existence == "unavailable":
        return risk_result("unavailable", [
            f"Формат @{username} корректный, но Telegram не позволил достоверно подтвердить существование аккаунта.",
            "Проверка публичной страницы t.me не дала однозначного ответа. Telegram Bot API не предоставляет способа надёжно проверить произвольный личный аккаунт по username.",
            "Совпадения в локальной базе можно проверить отдельно, но существование аккаунта сейчас не подтверждено."
        ])

    scam = check_scam_db("username", username)
    if scam:
        return risk_result("high", [
            f"Публичная страница Telegram @{username} доступна; username присутствует в локальной базе сообщений о мошенничестве ScamShield.",
            f"Основание записи: {scam['description']}",
            "Совпадение указывает на зарегистрированное сообщение. Перед взаимодействием с аккаунтом проявите осторожность."
        ])

    return risk_result("unknown", [
        f"Публичная страница Telegram @{username} найдена.",
        "Совпадений в локальной базе ScamShield не найдено.",
        "Проверка существования публичной страницы не подтверждает личность владельца и не означает безопасность аккаунта."
    ])


def find_phone_report(e164, raw_value=None):
    # Compare normalized values so old entries with spaces, brackets or local format still match.
    rows = DB.execute("SELECT * FROM scam_database WHERE type = 'phone'").fetchall()
    for row in rows:
        stored_e164, valid, _, _ = normalize_phone_number(row["value"], "UA")
        if valid and stored_e164 == e164:
            return row
        if raw_value and re.sub(r"\D", "", row["value"]) == re.sub(r"\D", "", raw_value):
            return row
    return None


def analyze_phone(text):
    phones = extract_phones(text)
    if not phones:
        return risk_result("invalid", ["Некорректный или нераспознанный номер телефона.", "Отправьте один номер, например +380XXXXXXXXX. Для локальных украинских номеров используется код страны UA."])

    normalized = []
    for candidate in phones:
        e164, valid, region, number_type = normalize_phone_number(candidate, "UA")
        if valid and e164:
            normalized.append((candidate, e164, region, number_type))

    if not normalized:
        if phonenumbers is None:
            return risk_result("unknown", ["Для полноценной проверки формата установите библиотеку phonenumbers: pip install phonenumbers.", "До установки бот не будет выдавать заключение о валидности номера."])
        return risk_result("invalid", ["Некорректный номер телефона: он не прошёл проверку формата и контрольной структуры libphonenumber.", "Проверьте код страны и количество цифр. Для Украины используйте +380 и номер без лишнего нуля после кода страны."])

    if len(normalized) > 1:
        return risk_result("unknown", ["В сообщении найдено несколько похожих на номера последовательностей. Отправьте один номер за раз."])

    candidate, e164, region, number_type = normalized[0]
    intel_matches = THREAT_INTEL.lookup("phone", e164)
    if intel_matches:
        return risk_result("high", [
            f"Номер {e164} найден в threat-intelligence базе.",
            *intel_match_reasons(intel_matches, "Телефон"),
            "Совпадение требует контекстной проверки; номер мог быть перепривязан."
        ])
    scam = find_phone_report(e164, candidate)
    if scam:
        return risk_result("high", [
            f"Номер {e164} найден в локальной базе сообщений о мошенничестве.",
            f"Основание записи: {scam['description']}",
            "Совпадение является сигналом для осторожности, но не официальным подтверждением вины владельца номера."
        ])

    region_text = region or "не определён"
    return risk_result("unknown", [
        f"Номер {e164} прошёл проверку формата libphonenumber.",
        f"Регион нумерации: {region_text}; тип: {number_type}.",
        "Совпадений в локальной базе ScamShield не найдено. Проверка формата не устанавливает владельца номера и не подтверждает его безопасность."
    ])


async def check_access(message):
    allowed, reason = reserve_check(message.from_user.id, message.from_user.username)
    if allowed:
        return True
    if reason == "banned":
        await message.answer("❌ Ваш аккаунт заблокирован.")
        return False
    await message.answer(
        "🎟 Срок подписки истек или лимит проверок исчерпан.\n\n"
        "Пополните баланс или оформите тариф через /tariffs.\n"
        f"Поддержка: {SUPPORT_CONTACT}"
    )
    return False


# ====================== ХЕНДЛЕРЫ ======================
def main_menu_keyboard():
    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="🔎 Проверить объект", callback_data="ui_scan")
    keyboard.button(text="👤 Личный кабинет", callback_data="ui_profile")
    keyboard.button(text="💎 Тарифы и оплата", callback_data="ui_tariffs")
    keyboard.button(text="🧠 AI-анализ сообщения", callback_data="ui_ai")
    keyboard.button(text="🧠 Deep Check", callback_data="ui_deep")
    keyboard.button(text="📚 Источники данных", callback_data="ui_sources")
    keyboard.button(text="👨‍💻 Экспертная проверка", callback_data="ui_expert")
    keyboard.button(text="🎁 Реферальная программа", callback_data="ui_referrals")
    keyboard.button(text="📖 Как это работает", callback_data="ui_help")
    keyboard.button(text="🆘 Поддержка", callback_data="ui_support")
    keyboard.adjust(2, 2, 2, 2, 2)
    return keyboard.as_markup()


def main_menu_text(user):
    remaining = max(0, FREE_LIMIT - int(user["free_used"] or 0))
    subscription = "АКТИВНА" if int(user["premium_until"] or 0) > int(time.time()) else "НЕ АКТИВНА"
    return (
        "🛡 <b>SCAMSHIELD</b>  <code>SECURITY INTELLIGENCE</code>\n"
        "━━━━━━━━━━━━━━━━━━━━\n"
        "Проверяйте цифровые контакты и платежные реквизиты до того, как доверять им.\n"
        "Мульти-источниковая разведка угроз + AI-анализ сообщений.\n\n"
        "<b>ВАШ ДОСТУП</b>\n"
        f"💎 Подписка: <b>{subscription}</b>\n"
        f"🎟 Бесплатные проверки: <b>{remaining}/{FREE_LIMIT}</b>\n"
        f"📦 Дополнительные проверки: <b>{int(user['extra_checks'] or 0)}</b>\n"
        f"💳 Баланс: <b>${float(user['balance'] or 0):.2f}</b>\n"
        "━━━━━━━━━━━━━━━━━━━━\n"
        "<i>Выберите действие. Для быстрой проверки отправьте ссылку, номер, Telegram username, криптоадрес, хэш или файл до 20 МБ.</i>"
    )


@dp.message(Command("menu"))
async def menu_command(message: Message):
    if is_banned(message.from_user.id):
        return
    user = get_user(message.from_user.id, message.from_user.username)
    await message.answer(main_menu_text(user), reply_markup=main_menu_keyboard(), parse_mode="HTML")


@dp.callback_query(F.data.startswith("ui_"))
async def ui_navigation(callback: CallbackQuery, state: FSMContext):
    if is_banned(callback.from_user.id):
        await callback.answer("Аккаунт заблокирован", show_alert=True)
        return
    action = callback.data[3:]
    if action == "scan":
        await callback.message.answer(
            "🔎 <b>ЦЕНТР ПРОВЕРОК</b>\n\n"
            "Отправьте один объект или сообщение с несколькими объектами (до 5 за раз).\n\n"
            "<b>Поддерживается:</b>\n"
            "🌐 Сайты и ссылки HTTP/HTTPS\n"
            "✈️ Публичные Telegram username и t.me ссылки\n"
            "📞 Телефонные номера\n"
            "₿ Bitcoin и EVM-адреса\n"
            "📁 SHA-256 / SHA-1 / MD5 и хэш загруженного файла (до 20 МБ)\n\n"
            "Пакетная проверка резервирует весь лимит атомарно: если проверок не хватает, списания не будет.\n"
            "Для анализа текста сообщения используйте отдельный пункт AI-анализ; содержимое будет передано внешнему AI-провайдеру.",
            reply_markup=main_menu_keyboard(), parse_mode="HTML"
        )
    elif action == "profile":
        user = get_user(callback.from_user.id, callback.from_user.username)
        invited, earned = referral_stats(callback.from_user.id)
        until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(user["premium_until"])) if user["premium_until"] else "—"
        await callback.message.answer(
            "👤 <b>ЛИЧНЫЙ КАБИНЕТ</b>\n━━━━━━━━━━━━━━━━━━━━\n"
            f"ID: <code>{user['user_id']}</code>\nБаланс: <b>${float(user['balance'] or 0):.2f}</b>\n"
            f"Доп. проверки: <b>{user['extra_checks']}</b>\nБесплатно использовано: <b>{user['free_used']}/{FREE_LIMIT}</b>\n"
            f"Подписка до: <b>{until}</b>\nПриглашено: <b>{invited}</b> · Бонусов начислено: <b>{earned}</b>",
            reply_markup=main_menu_keyboard(), parse_mode="HTML"
        )
    elif action == "tariffs":
        user = get_user(callback.from_user.id, callback.from_user.username)
        keyboard = InlineKeyboardBuilder()
        keyboard.button(text="7 дней · $5", callback_data="buy_sub_7")
        keyboard.button(text="14 дней · $9", callback_data="buy_sub_14")
        keyboard.button(text="30 дней · $15", callback_data="buy_sub_30")
        keyboard.button(text="5 проверок · $1", callback_data="buy_pack_5")
        keyboard.button(text="Пополнить на свою сумму", callback_data="topup_balance")
        keyboard.button(text="↩ Главное меню", callback_data="ui_home")
        keyboard.adjust(2, 1, 1, 1)
        await callback.message.answer(
            "💎 <b>SCAMSHIELD PLANS</b>\n━━━━━━━━━━━━━━━━━━━━\n"
            f"Баланс: <b>${float(user['balance'] or 0):.2f}</b>\n\n"
            "<b>PRO ACCESS</b>\n7 дней — $5\n14 дней — $9\n30 дней — $15\n\n"
            "<b>ON-DEMAND</b>\n5 проверок — $1\nПополнение — от $0.01 до $1000\n\n"
            "Deep Check — $7 · Экспертная проверка — $5\nОплата обрабатывается через Crypto Pay.",
            reply_markup=keyboard.as_markup(), parse_mode="HTML"
        )
    elif action == "ai":
        await state.clear()
        if not ai_is_configured():
            await callback.message.answer("🧠 <b>AI-АНАЛИТИК</b>\n\nСервис ИИ пока не настроен: администратору нужно добавить OPENAI_API_KEY в локальный .env. Без ключа ScamShield продолжит выполнять обычные проверки.", parse_mode="HTML")
        else:
            await state.set_state(AIAnalysisStates.waiting_for_text)
            await callback.message.answer("🧠 <b>AI-АНАЛИЗ СООБЩЕНИЯ</b>\n\nПерешлите или вставьте подозрительное сообщение (до 6000 символов). ИИ ищет признаки социальной инженерии, фишинга и давления.\n\nВажно: текст будет передан внешнему AI-провайдеру OpenAI. Не отправляйте пароли, коды, seed-фразы, приватные ключи и персональные документы. Анализ ИИ — дополнительная оценка, не доказательство.", parse_mode="HTML")
    elif action == "deep":
        await state.clear()
        await state.set_state(DeepCheckStates.waiting_for_info)
        await callback.message.answer(
            f"🧠 <b>DEEP CHECK · ${DEEP_CHECK_PRICE}</b>\n\nОпишите ситуацию и отправьте доступные сведения одним сообщением. Перед списанием проверим доступность средств.",
            parse_mode="HTML"
        )
    elif action == "expert":
        await state.clear()
        await state.set_state(ExpertStates.waiting_for_description)
        await callback.message.answer(
            f"👨‍💻 <b>EXPERT REVIEW · ${EXPERT_PRICE}</b>\n\nОпишите ситуацию, приложите контекст и укажите, что именно нужно проверить. Не отправляйте пароли, seed-фразы или коды подтверждения.",
            parse_mode="HTML"
        )
    elif action == "referrals":
        user = get_user(callback.from_user.id, callback.from_user.username)
        invited, earned = referral_stats(callback.from_user.id)
        ref_link = f"https://t.me/{(await bot.me()).username}?start=ref_{callback.from_user.id}"
        keyboard = InlineKeyboardBuilder()
        keyboard.button(text="Открыть реферальную ссылку", url=ref_link)
        keyboard.button(text="↩ Главное меню", callback_data="ui_home")
        keyboard.adjust(1)
        await callback.message.answer(
            "🎁 <b>REFERRAL PROGRAM</b>\n━━━━━━━━━━━━━━━━━━━━\n"
            f"Приглашено: <b>{invited}</b>\nНачислено проверок: <b>{earned}</b>\nДоступно бонусных проверок: <b>{user['extra_checks']}</b>\n\n"
            f"За каждого нового пользователя: +{REFERRAL_BONUS_CHECKS} проверки.\n<code>{ref_link}</code>",
            reply_markup=keyboard.as_markup(), parse_mode="HTML"
        )
    elif action == "sources":
        lines = ["📚 <b>ИСТОЧНИКИ SCAMSHIELD</b>", "━━━━━━━━━━━━━━━━━━━━",
                 "Сервис использует несколько независимых источников. Их доступность и свежесть могут различаться."]
        for source in THREAT_INTEL.source_status():
            if source["last_success"]:
                freshness = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(source["last_success"]))
                state_text = f"обновлено {freshness}; записей: {source['records_count']}"
            else:
                state_text = "данные ещё не загружены / источник не настроен"
            lines.append(f"• <b>{html.escape(source['display_name'], quote=False)}</b> — {state_text}")
        lines.append("\nОтсутствие совпадений или недоступность источника не означают безопасность объекта.")
        lines.append("\nAI-анализ сообщения доступен в главном меню отдельно и не заменяет техническую проверку.")
        await callback.message.answer("\n".join(lines), reply_markup=main_menu_keyboard(), parse_mode="HTML")
    elif action == "help":
        await callback.message.answer(
            "📖 <b>КАК РАБОТАЕТ SCAMSHIELD</b>\n\n"
            "1. Отправьте ссылку, телефон, Telegram username или криптоадрес.\n"
            "2. Сервис проверит доступные технические и репутационные источники.\n"
            "3. Вы получите результат, основания, время и ограничения.\n\n"
            "🟢 Низкий риск — только по проверенным сигналам.\n🟡 Подозрительно — есть отдельные риск-сигналы.\n🔴 Высокий риск — найдено сильное негативное свидетельство.\n⚪ Не найдено — данных недостаточно, это не означает безопасность.\n\n"
            "ScamShield не устанавливает личность владельца и не гарантирует отсутствие мошенничества.",
            reply_markup=main_menu_keyboard(), parse_mode="HTML"
        )
    elif action == "support":
        await callback.message.answer(
            "🆘 <b>ПОДДЕРЖКА SCAMSHIELD</b>\n\nСвязаться с командой: " + html.escape(SUPPORT_CONTACT, quote=False),
            reply_markup=main_menu_keyboard(), parse_mode="HTML"
        )
    elif action == "home":
        user = get_user(callback.from_user.id, callback.from_user.username)
        await callback.message.answer(main_menu_text(user), reply_markup=main_menu_keyboard(), parse_mode="HTML")
    await callback.answer()


@dp.message(CommandStart())
async def start(message: Message, state: FSMContext):
    await state.clear()
    user_id = message.from_user.id
    if is_banned(user_id):
        await message.answer("❌ Ваш аккаунт заблокирован.")
        return

    args = (message.text or "").split()
    referrer_id = None
    if len(args) > 1 and args[1].startswith("ref_"):
        try:
            referrer_id = int(args[1][4:])
        except (ValueError, TypeError):
            referrer_id = None

    # INSERT OR IGNORE атомарно определяет, создан ли пользователь впервые.
    # Только фактически новая запись может получить реферальную привязку/бонус.
    referral_applied = False
    try:
        with DB:
            is_new_user, referral_applied = register_user_with_referral(
                DB,
                user_id,
                message.from_user.username,
                referrer_id=referrer_id
            )
        if referral_applied:
            try:
                await bot.send_message(
                    referrer_id,
                    f"🎁 По вашей реферальной ссылке присоединился новый пользователь!\n"
                    f"Начислено: +{REFERRAL_BONUS_CHECKS} бесплатные проверки.",
                    parse_mode="HTML"
                )
            except Exception:
                pass
    except (sqlite3.Error, RuntimeError):
        # Ошибка реферальной операции не должна ломать /start.
        pass

    user = get_user(user_id, message.from_user.username)
    remaining = max(0, FREE_LIMIT - user["free_used"])
    sub_active = is_premium(user)
    sub_text = "💎 Подписка: <b>Активна (Безлимит)</b>" if sub_active else f"Бесплатных проверок осталось: {remaining}"

    ref_link = f"https://t.me/{(await bot.me()).username}?start=ref_{user_id}"

    admin_panel_text = ""
    if user_id in (ADMIN_ID, SUPER_ADMIN_ID):
        admin_panel_text = "\n\n🛠 /admin — Панель администратора"

    await message.answer(
        main_menu_text(user) + f"\n\n🔗 Ваша ссылка: <code>{html.escape(ref_link, quote=False)}</code>" + admin_panel_text,
        reply_markup=main_menu_keyboard(),
        parse_mode="HTML"
    )


@dp.message(Command("ai"))
async def ai_command(message: Message, state: FSMContext):
    if is_banned(message.from_user.id):
        return
    if not ai_is_configured():
        await message.answer("ИИ пока не настроен. Администратору нужно добавить OPENAI_API_KEY в локальный .env.")
        return
    await state.clear()
    await state.set_state(AIAnalysisStates.waiting_for_text)
    await message.answer("🧠 Отправьте подозрительное сообщение для AI-анализа (до 6000 символов). Текст будет передан внешнему провайдеру OpenAI. Не отправляйте пароли, коды, seed-фразы или приватные ключи.")


@dp.message(AIAnalysisStates.waiting_for_text, F.text)
async def process_ai_analysis(message: Message, state: FSMContext):
    if is_banned(message.from_user.id):
        await state.clear()
        return
    content = (message.text or "").strip()
    if content.startswith("/") and content.split()[0] in {"/cancel", "/menu"}:
        await state.clear()
        await message.answer("AI-анализ отменён.", reply_markup=main_menu_keyboard())
        return
    if not content or len(content) > 6000:
        await message.answer("Нужен текст от 1 до 6000 символов. Попробуйте ещё раз или отправьте /cancel.")
        return
    if re.search(r"(?i)(seed phrase|recovery phrase|private key|пароль|password|одноразовый код|2fa code)\s*[:=]", content):
        await message.answer("Похоже, текст может содержать секретные данные. Удалите пароли, коды и ключи перед отправкой.")
        return
    allowed, reservation = reserve_check(message.from_user.id, message.from_user.username)
    if not allowed:
        await state.clear()
        if reservation == "banned":
            await message.answer("❌ Ваш аккаунт заблокирован.")
        else:
            await message.answer("🎟 Лимит проверок исчерпан. Пополните доступ через /tariffs.")
        return
    await message.answer("⏳ Анализирую признаки мошенничества…")
    result = await analyze_suspicious_text(content)
    await state.clear()
    if result.get("status") != "ok":
        refund_check_reservation(message.from_user.id, reservation)
        await message.answer("ИИ-анализ не завершён: " + html.escape(result.get("detail", "ошибка провайдера"), quote=False) + "\nСписание проверки отменено. Обычные проверки ScamShield доступны отдельно.")
        return
    labels = {"low": "НИЗКИЙ РИСК ПО ПРИЗНАКАМ", "medium": "ЕСТЬ ПОДОЗРИТЕЛЬНЫЕ ПРИЗНАКИ", "high": "ВЫСОКИЙ РИСК", "unknown": "НЕДОСТАТОЧНО ДАННЫХ"}
    lines = ["🧠 <b>SCAMSHIELD AI ANALYSIS</b>", "━━━━━━━━━━━━━━━━━━━━",
             "Оценка ИИ: <b>" + labels[result["risk_level"]] + "</b>",
             "\n<b>Вывод</b>\n" + html.escape(result["summary"], quote=False)]
    for title, key in (("Сигналы", "signals"), ("Что делать", "recommended_actions"), ("Неопределённость", "uncertainties")):
        items = result.get(key) or []
        if items:
            lines.append("\n<b>" + title + "</b>")
            lines.extend("• " + html.escape(str(item), quote=False) for item in items[:6])
    lines.append("\n<i>ИИ может ошибаться. Это анализ текста, а не проверка сайта, аккаунта или транзакции. Совпадения в threat-intelligence источниках имеют отдельный приоритет.</i>")
    await message.answer("\n".join(lines), parse_mode="HTML", reply_markup=main_menu_keyboard())


@dp.message(Command("sources"))
async def sources_command(message: Message):
    lines = ["📚 <b>ИСТОЧНИКИ SCAMSHIELD</b>", "━━━━━━━━━━━━━━━━━━━━"]
    for source in THREAT_INTEL.source_status():
        if source["last_success"]:
            freshness = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(source["last_success"]))
            state_text = f"обновлено {freshness}; записей: {source['records_count']}"
        else:
            state_text = "данные ещё не загружены / источник не настроен"
        lines.append(f"• <b>{html.escape(source['display_name'], quote=False)}</b> — {state_text}")
    lines.append("\nОтсутствие совпадений или недоступность источника не означают безопасность объекта.")
    await message.answer("\n".join(lines), parse_mode="HTML", reply_markup=main_menu_keyboard())


@dp.message(Command("help"))
async def help_command(message: Message):
    if is_banned(message.from_user.id):
        return
    await message.answer(
        "📖 <b>Инструкция по использованию ScamShield</b>\n\n"
        "1. <b>Автоматическая проверка сайтов, телефонов и Telegram</b>:\n"
        "Отправьте ссылку, номер телефона, @username или криптоадрес. Для сайтов проверяются URLhaus (при настроенном Auth-Key), DNS, WHOIS (если доступен), TLS и список популярных официальных доменов; для телефонов и Telegram — формат и совпадения с локальной базой; для Bitcoin — формат, локальная база и публичные данные блокчейна. Некорректный формат будет отмечен отдельно. Отсутствие совпадений не гарантирует безопасность.\n\n"
        "2. <b>Глубокий пробив людей (/deepcheck)</b>:\n"
        "Позволяет отправить любую информацию. Если информация не будет найдена, <b>деньги автоматически вернутся на ваш баланс</b>.\n\n"
        "3. <b>Проверка экспертом (/expert)</b>:\n"
        "Ручной разбор вашей ситуации квалифицированным специалистом.\n\n"
        "4. <b>Реферальная система (/referrals)</b>:\n"
        f"Делитесь своей ссылкой и получайте +{REFERRAL_BONUS_CHECKS} проверки за каждого нового пользователя!",
        parse_mode="HTML"
    )


@dp.message(Command("support"))
async def support_command(message: Message):
    if is_banned(message.from_user.id):
        return
    await message.answer(f"🛠 <b>Служба поддержки ScamShield</b>\n\nПишите по любым вопросам:\n👉 {html.escape(SUPPORT_CONTACT, quote=False)}", parse_mode="HTML")


@dp.message(Command("profile"))
async def profile_command(message: Message):
    if is_banned(message.from_user.id):
        return

    user = get_user(message.from_user.id, message.from_user.username)
    sub_active = is_premium(user)
    sub_status = f"Активна (до {time.strftime('%Y-%m-%d %H:%M', time.localtime(user['premium_until']))})" if sub_active else "Не активна"

    ref_link = f"https://t.me/{(await bot.me()).username}?start=ref_{user['user_id']}"
    invited_count, earned_checks = referral_stats(user['user_id'])
    text = (
        "👤 <b>Личный кабинет</b>\n\n"
        f"🆔 ID: <code>{user['user_id']}</code>\n"
        f"💰 Баланс: <b>${user['balance']:.2f}</b>\n"
        f"🎟 Доп. проверки: {user['extra_checks']} шт.\n"
        f"💎 Подписка: {sub_status}\n\n"
        "🎁 <b>Реферальная программа</b>\n"
        f"👥 Приглашено: {invited_count}\n"
        f"🏆 Заработано бонусных проверок: {earned_checks}\n"
        f"🔗 Ваша ссылка:\n<code>{ref_link}</code>\n"
        f"За каждого нового пользователя: +{REFERRAL_BONUS_CHECKS} проверки."
    )
    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="💳 Пополнить баланс", callback_data="topup_balance")
    keyboard.button(text="🔗 Открыть реферальную ссылку", url=ref_link)
    keyboard.adjust(1)
    await message.answer(text, reply_markup=keyboard.as_markup(), parse_mode="HTML")


@dp.message(Command("referrals"))
async def referrals_command(message: Message):
    if is_banned(message.from_user.id):
        return
    user = get_user(message.from_user.id, message.from_user.username)
    invited_count, earned_checks = referral_stats(user["user_id"])
    ref_link = f"https://t.me/{(await bot.me()).username}?start=ref_{user['user_id']}"
    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="🔗 Открыть мою ссылку", url=ref_link)
    await message.answer(
        "🎁 <b>Ваша реферальная программа</b>\n\n"
        f"👥 Приглашено пользователей: <b>{invited_count}</b>\n"
        f"🏆 Всего начислено бонусных проверок: <b>{earned_checks}</b>\n"
        f"🎟 Сейчас доступно дополнительных проверок: <b>{user['extra_checks']}</b>\n\n"
        f"За каждого нового пользователя начисляется +{REFERRAL_BONUS_CHECKS} проверки.\n"
        f"Ваша ссылка:\n<code>{ref_link}</code>",
        reply_markup=keyboard.as_markup(),
        parse_mode="HTML"
    )


@dp.message(Command("tariffs"))
async def tariffs_command(message: Message):
    if is_banned(message.from_user.id):
        return

    user = get_user(message.from_user.id, message.from_user.username)
    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="💳 Подписка 7 дней ($5)", callback_data="buy_sub_7")
    keyboard.button(text="💳 Подписка 14 дней ($9)", callback_data="buy_sub_14")
    keyboard.button(text="💳 Подписка 30 дней ($15)", callback_data="buy_sub_30")
    keyboard.button(text="🧪 5 проверок — $1", callback_data="buy_pack_5")
    keyboard.button(text="💳 Пополнить баланс на свою сумму", callback_data="topup_balance")
    keyboard.adjust(1)

    await message.answer(
        "💎 <b>Тарифы и услуги ScamShield</b>\n\n"
        f"💰 Ваш текущий баланс: <b>${user['balance']:.2f}</b>\n\n"
        "📦 <b>Подписки (Безлимит на проверки):</b>\n"
        "• 7 дней — $5\n"
        "• 14 дней — $9\n"
        "• 30 дней — $15\n\n"
        "🧪 <b>Пробный пакет:</b> 5 проверок — $1 (без подписки)\n\n"
        f"• Проверка экспертом — ${EXPERT_PRICE} (/expert)\n"
        f"• Глубокая проверка — ${DEEP_CHECK_PRICE} (/deepcheck)\n\n"
        "👇 <b>Выберите тариф или пополните баланс на любую сумму:</b>",
        reply_markup=keyboard.as_markup(),
        parse_mode="HTML"
    )


# ====================== АДМИН-ПАНЕЛЬ И КОМАНДЫ ======================
def is_admin(user_id):
    return user_id in (ADMIN_ID, SUPER_ADMIN_ID)


@dp.message(Command("cryptopay"))
async def admin_crypto_pay_status(message: Message):
    if not is_admin(message.from_user.id):
        await message.answer("⛔ Нет доступа.")
        return

    result = await check_crypto_pay_connection()
    status = result.get("status")
    network_label = "тестовая сеть" if CRYPTO_PAY_NETWORK == "testnet" else "основная сеть"

    if status == "ok":
        app_name = html.escape(result.get("app_name") or "не указано")
        bot_username = html.escape(result.get("bot_username") or "не указан")
        app_id = html.escape(str(result.get("app_id") or "не указан"))
        text = (
            "<b>Crypto Pay: авторизация успешна</b>\n"
            f"Сеть: {network_label}\n"
            f"Приложение: <b>{app_name}</b>\n"
            f"App ID: <code>{app_id}</code>\n"
            f"Платёжный бот: @{bot_username}\n\n"
            "Запрос getMe только проверяет доступ и не создаёт счёт."
        )
    elif status == "missing_token":
        text = (
            "<b>Crypto Pay: токен не загружен</b>\n"
            "Проверьте переменную CRYPTO_PAY_TOKEN в .env и перезапустите процесс бота."
        )
    elif status == "unauthorized":
        text = (
            "<b>Crypto Pay: HTTP 401 UNAUTHORIZED</b>\n"
            f"Выбранная сеть: {network_label}.\n"
            "Проверьте, что токен скопирован полностью, не отозван и принадлежит приложению именно в этой сети. "
            "Токен @CryptoBot используется с mainnet, токен @CryptoTestnetBot — с testnet.\n"
            "Секретный токен никому не отправляйте."
        )
    elif status == "rate_limited":
        text = "Crypto Pay временно ограничил запросы (HTTP 429). Подождите и повторите /cryptopay."
    elif status == "timeout":
        text = "Не получен ответ от Crypto Pay за 10 секунд. Проверьте подключение и повторите позже."
    elif status == "network_error":
        text = f"Сетевая ошибка при обращении к Crypto Pay ({html.escape(result.get('error_type', 'unknown'))})."
    else:
        detail = result.get("http_status", "неизвестен")
        text = f"Crypto Pay не подтвердил авторизацию. Статус: {html.escape(str(status))}; HTTP: {html.escape(str(detail))}."

    await message.answer(text, parse_mode="HTML")


@dp.message(Command("intel_status"))
async def intel_status_command(message: Message):
    if message.from_user.id not in (ADMIN_ID, SUPER_ADMIN_ID):
        return
    stats = THREAT_INTEL.stats()
    lines = ["🗄 <b>THREAT INTELLIGENCE STATUS</b>",
             f"Активных индикаторов: <b>{stats['total']}</b>",
             f"Уникальных значений: <b>{stats['unique_values']}</b>",
             "\n<b>Источники</b>"]
    for source in THREAT_INTEL.source_status():
        status = "не синхронизирован" if not source["last_success"] else time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(source["last_success"]))
        error = (" · " + html.escape(source["last_error"], quote=False)) if source["last_error"] else ""
        lines.append(f"• <b>{html.escape(source['display_name'], quote=False)}</b>: {status}; записей: {source['records_count']}{error}")
    lines.append("\nСинхронизация: /intel_sync")
    await message.answer("\n".join(lines), parse_mode="HTML")


@dp.message(Command("intel_sync"))
async def intel_sync_command(message: Message):
    if message.from_user.id not in (ADMIN_ID, SUPER_ADMIN_ID):
        return
    await message.answer("⏳ Обновляю threat-intelligence источники. Это может занять до минуты.")
    results = await sync_enabled_sources(THREAT_INTEL, urlhaus_key=URLHAUS_AUTH_KEY, threatfox_key=THREATFOX_AUTH_KEY, malwarebazaar_key=MALWAREBAZAAR_AUTH_KEY)
    lines = ["🗄 <b>РЕЗУЛЬТАТ СИНХРОНИЗАЦИИ</b>"]
    for item in results:
        status = "OK" if item.status == "ok" else "НЕ НАСТРОЕН" if item.status == "not_configured" else "ОШИБКА"
        lines.append(f"• {html.escape(item.source_id)}: <b>{status}</b>; получено {item.received}, сохранено {item.stored} {html.escape(item.detail)}")
    await message.answer("\n".join(lines), parse_mode="HTML")


@dp.message(Command("admin"))
async def admin_panel(message: Message):
    if not is_admin(message.from_user.id):
        await message.answer("⛔ У вас нет доступа к панели администратора.")
        return
    await message.answer(
        "🛠 <b>Панель администратора ScamShield</b>\n\n"
        "<b>Пользователи:</b>\n"
        "/stats — статистика\n"
        "/setbalance ID сумма — установить баланс\n"
        "/addsub ID дни — выдать подписку\n"
        "/ban ID — заблокировать\n"
        "/unban ID — разблокировать\n\n"
        "<b>База мошенников:</b>\n"
        "/addscam username значение описание\n"
        "/addscam phone значение описание\n"
        "/addscam crypto адрес описание\n"
        "/delscam тип значение — удалить запись\n\n"
        "<b>Заявки и связь:</b>\n"
        "/requests — последние заявки\n"
        "/reply ID текст — ответить пользователю\n"
        "/broadcast — рассылка пользователям\n\n"
        "<b>Реферальная система:</b>\n"
        "/referralstats — общая статистика\n"
        "/referraltest — безопасный тест без изменения базы",
        parse_mode="HTML"
    )


@dp.message(Command("referralstats"))
async def admin_referral_stats(message: Message):
    if not is_admin(message.from_user.id):
        return
    total = DB.execute("SELECT COUNT(*) FROM referrals").fetchone()[0]
    bonus_total = DB.execute("SELECT COALESCE(SUM(bonus_checks), 0) FROM referrals").fetchone()[0]
    top = DB.execute(
        "SELECT referrer_id, COUNT(*) AS invited, COALESCE(SUM(bonus_checks), 0) AS earned "
        "FROM referrals GROUP BY referrer_id ORDER BY invited DESC LIMIT 10"
    ).fetchall()
    lines = [
        "📊 <b>Реферальная статистика</b>",
        f"Всего приглашённых: <b>{total}</b>",
        f"Всего начислено проверок: <b>{bonus_total}</b>",
        "\n<b>Топ приглашающих:</b>"
    ]
    if top:
        for row in top:
            lines.append(f"ID <code>{row['referrer_id']}</code> — {row['invited']} чел. / {row['earned']} проверок")
    else:
        lines.append("Пока нет приглашений.")
    await message.answer("\n".join(lines), parse_mode="HTML")


@dp.message(Command("referraltest"))
async def admin_referral_test(message: Message):
    if not is_admin(message.from_user.id):
        return
    # Изолированная SQLite БД: команда ничего не меняет в рабочей базе.
    test_db = sqlite3.connect(":memory:")
    test_db.row_factory = sqlite3.Row
    try:
        test_db.execute("CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT, extra_checks INTEGER DEFAULT 0, is_banned INTEGER DEFAULT 0, referred_by INTEGER)")
        test_db.execute("CREATE TABLE referrals (invited_user_id INTEGER PRIMARY KEY, referrer_id INTEGER NOT NULL, bonus_checks INTEGER NOT NULL, created_at INTEGER NOT NULL)")
        test_db.executemany(
            "INSERT INTO users (user_id, extra_checks, is_banned, referred_by) VALUES (?, 0, 0, NULL)",
            [(910000001,), (910000002,), (910000003,)]
        )
        first = apply_referral(test_db, 910000001, 910000002, created_at=1)
        duplicate = apply_referral(test_db, 910000001, 910000002, created_at=2)

        # Новый пользователь: регистрация создаёт строку и выдаёт бонус.
        with test_db:
            new_user, new_user_referral = register_user_with_referral(
                test_db, 910000004, "new_user", 910000001, created_at=3
            )

        # Уже существующий пользователь, открывший чужую ссылку: бонус запрещён.
        with test_db:
            existing_user, existing_user_referral = register_user_with_referral(
                test_db, 910000003, "existing_user", 910000001, created_at=4
            )

        self_referral = apply_referral(test_db, 910000003, 910000003, created_at=5)
        unknown_referrer = apply_referral(test_db, 999999999, 910000003, created_at=6)
        inviter = test_db.execute("SELECT extra_checks FROM users WHERE user_id = 910000001").fetchone()[0]
        invited_by = test_db.execute("SELECT referred_by FROM users WHERE user_id = 910000002").fetchone()[0]
        existing_user_referrer = test_db.execute("SELECT referred_by FROM users WHERE user_id = 910000003").fetchone()[0]
        count = test_db.execute("SELECT COUNT(*) FROM referrals").fetchone()[0]
        passed = (
            first and not duplicate and new_user and new_user_referral
            and not existing_user and not existing_user_referral
            and not self_referral and not unknown_referrer
            and inviter == REFERRAL_BONUS_CHECKS * 2
            and invited_by == 910000001
            and existing_user_referrer is None
            and count == 2
        )
        status = "✅ Все тесты пройдены." if passed else "❌ Обнаружена ошибка."
        await message.answer(
            "🧪 <b>Тест реферальной системы</b>\n\n"
            f"Первое приглашение начисляет +{REFERRAL_BONUS_CHECKS}: {'OK' if first else 'FAIL'}\n"
            f"Новый пользователь получает бонус: {'OK' if new_user and new_user_referral else 'FAIL'}\n"
            f"Существующий пользователь не получает бонус: {'OK' if not existing_user_referral and not existing_user else 'FAIL'}\n"
            f"Повторное приглашение не начисляет бонус: {'OK' if not duplicate else 'FAIL'}\n"
            f"Самореферал отклоняется: {'OK' if not self_referral else 'FAIL'}\n"
            f"Несуществующий пригласивший отклоняется: {'OK' if not unknown_referrer else 'FAIL'}\n"
            f"Итоговый бонус пригласившего: {inviter}\n"
            f"Количество записей: {count}\n\n"
            f"{status}\n"
            "Рабочая база данных не изменялась.",
            parse_mode="HTML"
        )
    finally:
        test_db.close()


@dp.message(Command("stats"))
async def admin_stats(message: Message):
    if not is_admin(message.from_user.id):
        return
    users = DB.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    banned = DB.execute("SELECT COUNT(*) FROM users WHERE is_banned = 1").fetchone()[0]
    premium = DB.execute("SELECT COUNT(*) FROM users WHERE premium_until > ?", (int(time.time()),)).fetchone()[0]
    experts = DB.execute("SELECT COUNT(*) FROM expert_requests").fetchone()[0]
    referrals_total = DB.execute("SELECT COUNT(*) FROM referrals").fetchone()[0]
    deep = DB.execute("SELECT COUNT(*) FROM deep_checks").fetchone()[0]
    balance = DB.execute("SELECT COALESCE(SUM(balance), 0) FROM users").fetchone()[0]
    await message.answer(
        "📊 <b>Статистика ScamShield</b>\n\n"
        f"👥 Пользователей: {users}\n💎 Активных подписок: {premium}\n"
        f"🚫 Заблокировано: {banned}\n👨‍💻 Заявок эксперту: {experts}\n"
        f"🎁 Рефералов: {referrals_total}\n"
        f"🔍 Глубоких проверок: {deep}\n💰 Балансы пользователей: ${balance:.2f}",
        parse_mode="HTML"
    )


@dp.message(Command("setbalance"))
async def admin_set_balance(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split()
    if len(args) != 3:
        await message.answer("Использование: /setbalance <user_id> <amount>"); return
    try:
        target_id, amount = int(args[1]), float(args[2])
        if amount < 0: raise ValueError
    except ValueError:
        await message.answer("❌ Укажите корректный ID и неотрицательную сумму."); return
    get_user(target_id)
    DB.execute("UPDATE users SET balance = ? WHERE user_id = ?", (amount, target_id)); DB.commit()
    await message.answer(f"✅ Баланс пользователя {target_id}: ${amount:.2f}")


@dp.message(Command("addsub"))
async def admin_add_sub(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split()
    if len(args) != 3:
        await message.answer("Использование: /addsub <user_id> <days>"); return
    try:
        target_id, days = int(args[1]), int(args[2])
        if days < 1 or days > 3650: raise ValueError
    except ValueError:
        await message.answer("❌ Укажите корректный ID и число дней от 1 до 3650."); return
    user = get_user(target_id)
    until = max(user["premium_until"] or 0, int(time.time())) + days * 86400
    DB.execute("UPDATE users SET premium_until = ?, subscription_type = 'manual_sub' WHERE user_id = ?", (until, target_id)); DB.commit()
    await message.answer(f"✅ Подписка пользователю {target_id} выдана на {days} дн. До {time.strftime('%Y-%m-%d %H:%M', time.localtime(until))}.")


@dp.message(Command("ban"))
async def admin_ban_user(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split()
    if len(args) != 2:
        await message.answer("Использование: /ban <user_id>"); return
    try: target_id = int(args[1])
    except ValueError:
        await message.answer("❌ Некорректный ID."); return
    if target_id in (ADMIN_ID, SUPER_ADMIN_ID):
        await message.answer("❌ Нельзя заблокировать администратора."); return
    get_user(target_id)
    DB.execute("UPDATE users SET is_banned = 1 WHERE user_id = ?", (target_id,)); DB.commit()
    await message.answer(f"🚫 Пользователь {target_id} заблокирован.")


@dp.message(Command("unban"))
async def admin_unban_user(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split()
    if len(args) != 2:
        await message.answer("Использование: /unban <user_id>"); return
    try: target_id = int(args[1])
    except ValueError:
        await message.answer("❌ Некорректный ID."); return
    DB.execute("UPDATE users SET is_banned = 0 WHERE user_id = ?", (target_id,)); DB.commit()
    await message.answer(f"✅ Пользователь {target_id} разблокирован.")


@dp.message(Command("addscam"))
async def admin_add_scam(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split(maxsplit=3)
    if len(args) < 4 or args[1].lower() not in ("username", "phone", "crypto", "url", "domain", "file_hash"):
        await message.answer("Формат: /addscam username|phone|crypto|url|domain|file_hash значение описание"); return
    kind, value, description = args[1].lower(), args[2].strip(), args[3].strip()
    if kind == "username":
        value = value.lower().lstrip("@")
        if not re.fullmatch(r"[a-z0-9_]{5,32}", value):
            await message.answer("❌ Некорректный username. Используйте 5–32 символа: латинские буквы, цифры и _. ")
            return
    elif kind == "phone":
        e164, valid, _, _ = normalize_phone_number(value, "UA")
        if not valid or not e164:
            await message.answer("❌ Номер не прошёл проверку. Укажите международный номер, например +380XXXXXXXXX. Установите phonenumbers, если библиотека ещё не установлена.")
            return
        value = e164
    elif kind == "file_hash":
        identified_hash = identify_file_hash(value)
        if not identified_hash:
            await message.answer("❌ Укажите MD5, SHA-1 или SHA-256 хэш.")
            return
        _, value = identified_hash
    elif kind in ("url", "domain"):
        try:
            normalized = normalize_url(value)
            value = normalized if kind == "url" else (urlparse(normalized).hostname or "").lower()
            if not value:
                raise ValueError("empty host")
        except ValueError:
            await message.answer("❌ Некорректный URL или домен. Пример: /addscam domain example.com описание")
            return
    else:
        identified = identify_crypto_address(value)
        if not identified:
            await message.answer("❌ Адрес не прошёл проверку поддерживаемых форматов Bitcoin или EVM.")
            return
        _, value, _ = identified
    DB.execute("INSERT OR REPLACE INTO scam_database (type, value, description) VALUES (?, ?, ?)", (kind, value, description)); DB.commit()
    await message.answer(f"✅ Добавлено в базу: {kind} {value}")


@dp.message(Command("delscam"))
async def admin_del_scam(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split(maxsplit=2)
    if len(args) != 3:
        await message.answer("Формат: /delscam username значение"); return
    kind, value = args[1].lower(), args[2].strip()
    if kind == "username":
        value = value.lower().lstrip("@")
    elif kind == "phone":
        e164, valid, _, _ = normalize_phone_number(value, "UA")
        if not valid or not e164:
            await message.answer("❌ Не удалось нормализовать номер. Укажите корректный номер.")
            return
        value = e164
    elif kind == "crypto":
        identified = identify_crypto_address(value)
        if not identified:
            await message.answer("❌ Адрес не прошёл проверку поддерживаемых форматов Bitcoin или EVM.")
            return
        _, value, _ = identified
    elif kind in ("url", "domain"):
        try:
            normalized = normalize_url(value)
            value = normalized if kind == "url" else (urlparse(normalized).hostname or "").lower()
            if not value:
                raise ValueError("empty host")
        except ValueError:
            await message.answer("❌ Некорректный URL или домен.")
            return
    elif kind == "file_hash":
        identified_hash = identify_file_hash(value)
        if not identified_hash:
            await message.answer("❌ Укажите MD5, SHA-1 или SHA-256 хэш.")
            return
        _, value = identified_hash
    else:
        await message.answer("Тип должен быть username, phone, crypto, url, domain или file_hash.")
        return
    cur = DB.execute("DELETE FROM scam_database WHERE type = ? AND value = ?", (kind, value)); DB.commit()
    await message.answer("✅ Запись удалена." if cur.rowcount else "Запись не найдена.")


@dp.message(Command("requests"))
async def admin_requests(message: Message):
    if not is_admin(message.from_user.id): return
    rows = DB.execute("SELECT id, user_id, status, created_at, description FROM expert_requests ORDER BY created_at DESC LIMIT 10").fetchall()
    deep_rows = DB.execute("SELECT id, user_id, status, created_at, query_data FROM deep_checks ORDER BY created_at DESC LIMIT 10").fetchall()
    if not rows and not deep_rows:
        await message.answer("Заявок пока нет."); return
    out = ["📋 <b>Последние заявки</b>"]
    for r in rows:
        out.append(f"\nЭксперт <code>{r['id']}</code> · user <code>{r['user_id']}</code> · {r['status']}\n{html.escape(str(r['description'] or '')[:250], quote=False)}")
    for r in deep_rows:
        out.append(f"\nDeepCheck <code>{r['id']}</code> · user <code>{r['user_id']}</code> · {r['status']}\n{html.escape(str(r['query_data'] or '')[:250], quote=False)}")
    await message.answer("".join(out), parse_mode="HTML")


@dp.message(Command("reply"))
async def admin_reply(message: Message):
    if not is_admin(message.from_user.id): return
    args = (message.text or "").split(maxsplit=2)
    if len(args) < 3:
        await message.answer("Формат: /reply <user_id> <текст ответа>"); return
    try: target_id = int(args[1])
    except ValueError:
        await message.answer("❌ Некорректный ID пользователя."); return
    try:
        await bot.send_message(target_id, "👨‍💻 <b>Ответ команды ScamShield:</b>\n\n" + html.escape(args[2], quote=False), parse_mode="HTML")
        await message.answer("✅ Ответ отправлен.")
    except Exception as e:
        await message.answer(f"❌ Не удалось отправить ответ: {e}")


@dp.message(Command("broadcast"))
async def admin_broadcast_start(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id): return
    await state.set_state(BroadcastStates.waiting_for_message)
    await message.answer("📢 Отправьте следующим сообщением текст или медиа для рассылки. Для отмены отправьте /cancel.")


@dp.message(Command("cancel"), BroadcastStates.waiting_for_message)
async def admin_broadcast_cancel(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id): return
    await state.clear(); await message.answer("Рассылка отменена.")


@dp.message(BroadcastStates.waiting_for_message)
async def admin_broadcast_send(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        await state.clear(); return
    users = DB.execute("SELECT user_id FROM users WHERE is_banned = 0").fetchall()
    await message.answer(f"⏳ Начинаю рассылку для {len(users)} пользователей...")
    sent = failed = 0
    for row in users:
        try:
            await message.copy_to(chat_id=row["user_id"]); sent += 1
        except Exception:
            failed += 1
        await asyncio.sleep(0.05)
    await state.clear()
    await message.answer(f"📊 Рассылка завершена.\n✅ Доставлено: {sent}\n❌ Ошибок: {failed}")


# --- СВОБОДНЫЙ ВВОД СУММЫ ПОПОЛНЕНИЯ БАЛАНСА ---
@dp.callback_query(F.data == "topup_balance")
async def topup_balance_start(callback: CallbackQuery, state: FSMContext):
    await state.set_state(TopUpStates.waiting_for_amount)
    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="🔙 Назад в профиль", callback_data="profile_menu")
    keyboard.adjust(1)
    
    await callback.message.edit_text(
        "💳 <b>Пополнение баланса</b>\n\n"
        "Введите желаемую сумму пополнения в USD цифрами (например: <code>10</code> или <code>25.5</code>):",
        reply_markup=keyboard.as_markup(),
        parse_mode="HTML"
    )
    await callback.answer()


@dp.message(TopUpStates.waiting_for_amount)
async def process_custom_topup_amount(message: Message, state: FSMContext):
    from decimal import Decimal, InvalidOperation
    text = (message.text or "").strip().replace(",", ".")
    try:
        amount_decimal = Decimal(text)
        if (not amount_decimal.is_finite()
                or amount_decimal < Decimal("0.01")
                or amount_decimal > Decimal("1000.00")
                or amount_decimal != amount_decimal.quantize(Decimal("0.01"))):
            raise ValueError()
        amount = float(amount_decimal)
    except (InvalidOperation, ValueError, TypeError):
        await message.answer(
            "❌ Сумма должна быть от $0.01 до $1000.00 с точностью до цента. "
            "Например: <code>10</code> или <code>25.50</code>.",
            parse_mode="HTML"
        )
        return

    await state.clear()

    invoice = await create_crypto_invoice(amount, f"topup_{amount}_{message.from_user.id}")
    if not invoice:
        await message.answer("❌ Ошибка создания счета в CryptoBot. Попробуйте позже.")
        return

    DB.execute("INSERT INTO pending_payments (invoice_id, user_id, payment_type, target_key, amount, created_at) VALUES (?, ?, ?, ?, ?, ?)",
               (invoice["invoice_id"], message.from_user.id, "topup", "balance", amount, int(time.time())))
    DB.commit()

    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="🔗 Оплатить через CryptoBot", url=invoice["pay_url"])
    keyboard.button(text="🔄 Проверить оплату", callback_data=f"check_pay_{invoice['invoice_id']}")
    keyboard.button(text="❌ Отменить", callback_data="cancel_payment")
    keyboard.adjust(1)

    await message.answer(
        f"💳 <b>Счет на пополнение баланса: ${amount:.2f}</b>\n\n"
        "Нажмите кнопку ниже для быстрой оплаты криптовалютой. После оплаты нажмите «Проверить оплату».",
        reply_markup=keyboard.as_markup(),
        parse_mode="HTML"
    )


@dp.callback_query(F.data == "buy_pack_5")
async def process_check_pack_purchase(callback: CallbackQuery):
    if is_banned(callback.from_user.id):
        await callback.answer("Доступ ограничен.", show_alert=True)
        return
    pack_key = "pack_5"
    pack = CHECK_PACKS[pack_key]
    user = get_user(callback.from_user.id, callback.from_user.username)

    # Prefer spending existing balance; otherwise create a $1 Crypto Pay invoice.
    DB.execute("BEGIN IMMEDIATE")
    user = DB.execute("SELECT * FROM users WHERE user_id = ?", (callback.from_user.id,)).fetchone()
    purchased_from_balance = bool(user and float(user["balance"]) >= pack["price"])
    if purchased_from_balance:
        new_balance = float(user["balance"]) - pack["price"]
        DB.execute(
            "UPDATE users SET balance = ?, extra_checks = extra_checks + ? WHERE user_id = ?",
            (new_balance, pack["checks"], callback.from_user.id)
        )
        DB.commit()
        await callback.message.edit_text(
            f"✅ <b>{pack['name']} активирован!</b>\n\n"
            f"Начислено: <b>+{pack['checks']} проверок</b>.\n"
            f"Списано с баланса: <b>${pack['price']:.2f}</b>.\n"
            f"Остаток: <b>${new_balance:.2f}</b>",
            parse_mode="HTML"
        )
        await callback.answer()
        return
    DB.execute("ROLLBACK")

    invoice = await create_crypto_invoice(pack["price"], f"{pack_key}_{callback.from_user.id}")
    if not invoice:
        await callback.answer("❌ Не удалось создать счёт. Попробуйте позже.", show_alert=True)
        return

    DB.execute(
        "INSERT INTO pending_payments (invoice_id, user_id, payment_type, target_key, amount, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (invoice["invoice_id"], callback.from_user.id, "check_pack", pack_key, pack["price"], int(time.time()))
    )
    DB.commit()

    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="🔗 Оплатить $1", url=invoice["pay_url"])
    keyboard.button(text="🔄 Проверить оплату", callback_data=f"check_pay_{invoice['invoice_id']}")
    keyboard.button(text="❌ Отменить", callback_data="cancel_payment")
    keyboard.adjust(1)
    await callback.message.edit_text(
        "🧪 <b>Пробный пакет — 5 проверок за $1</b>\n\n"
        "После оплаты нажмите «Проверить оплату». Пакет не включает подписку.",
        reply_markup=keyboard.as_markup(), parse_mode="HTML"
    )
    await callback.answer()


@dp.callback_query(F.data.startswith("buy_sub_"))
async def process_tariff_selection(callback: CallbackQuery):
    tariff_key = callback.data.replace("buy_", "")
    if tariff_key not in TARIFFS:
        await callback.answer("Тариф не найден.", show_alert=True)
        return

    if is_banned(callback.from_user.id):
        await callback.answer("Доступ ограничен.", show_alert=True)
        return

    tariff = TARIFFS[tariff_key]
    get_user(callback.from_user.id, callback.from_user.username)

    # Lock and re-read the balance inside the transaction so two rapid
    # purchase callbacks cannot spend the same funds twice.
    DB.execute("BEGIN IMMEDIATE")
    user = DB.execute(
        "SELECT * FROM users WHERE user_id = ?",
        (callback.from_user.id,)
    ).fetchone()
    if user and float(user["balance"]) >= tariff["price"]:
        new_balance = float(user["balance"]) - tariff["price"]
        current_time = int(time.time())
        base_time = max(int(user["premium_until"]), current_time)
        new_until = base_time + tariff["days"] * 24 * 60 * 60

        DB.execute(
            "UPDATE users SET balance = ?, premium_until = ?, subscription_type = ? WHERE user_id = ?",
            (new_balance, new_until, tariff_key, callback.from_user.id)
        )
        DB.commit()

        sub_end_date = time.strftime('%Y-%m-%d %H:%M', time.localtime(new_until))
        await callback.message.edit_text(
            f"🎉 <b>Успешная покупка с баланса!</b>\n\n"
            f"Активирована: <b>{tariff['name']}</b>\n"
            f"Действует до: <b>{sub_end_date}</b>\n"
            f"Остаток на балансе: ${new_balance:.2f}",
            parse_mode="HTML"
        )
        await callback.answer()
        return
    DB.execute("ROLLBACK")

    invoice = await create_crypto_invoice(tariff["price"], f"sub_{tariff_key}_{callback.from_user.id}")
    if not invoice:
        await callback.answer("❌ Ошибка создания счета оплаты.", show_alert=True)
        return

    DB.execute("INSERT INTO pending_payments (invoice_id, user_id, payment_type, target_key, amount, created_at) VALUES (?, ?, ?, ?, ?, ?)",
               (invoice["invoice_id"], callback.from_user.id, "subscription", tariff_key, tariff["price"], int(time.time())))
    DB.commit()

    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="🔗 Оплатить тариф", url=invoice["pay_url"])
    keyboard.button(text="🔄 Проверить оплату", callback_data=f"check_pay_{invoice['invoice_id']}")
    keyboard.button(text="❌ Отменить", callback_data="cancel_payment")
    keyboard.adjust(1)

    await callback.message.edit_text(
        f"💳 <b>Оплата тарифа: {tariff['name']}</b>\n\n"
        f"Сумма: <b>${tariff['price']}</b>\n\n"
        "Нажмите кнопку для оплаты через CryptoBot. После завершения нажмите «Проверить оплату».",
        reply_markup=keyboard.as_markup(),
        parse_mode="HTML"
    )
    await callback.answer()


def expected_crypto_payload(payment_row):
    """Reconstruct the payload that was attached to this locally stored order."""
    user_id = int(payment_row["user_id"])
    payment_type = payment_row["payment_type"]
    target = payment_row["target_key"]
    if payment_type == "topup":
        return f"topup_{float(payment_row['amount'])}_{user_id}"
    if payment_type == "check_pack":
        return f"{target}_{user_id}"
    if payment_type == "subscription":
        return f"sub_{target}_{user_id}"
    return None


def find_matching_crypto_invoice(items, invoice_id, payment_row):
    """Return only the exact remote invoice belonging to this local order."""
    if not isinstance(items, list):
        return None
    invoice = next((item for item in items
                    if isinstance(item, dict)
                    and str(item.get("invoice_id", "")) == str(invoice_id)), None)
    if invoice is None:
        return None
    expected_payload = expected_crypto_payload(payment_row)
    if not expected_payload or invoice.get("payload") != expected_payload:
        return None
    return invoice


def crypto_invoice_amount_matches(invoice, payment_row):
    """Require the paid asset and exact cent-precision amount to match the order."""
    if not isinstance(invoice, dict) or invoice.get("asset") != "USDT":
        return False
    from decimal import Decimal, InvalidOperation
    try:
        expected = Decimal(str(payment_row["amount"]))
        paid = Decimal(str(invoice.get("amount", "")))
        if not expected.is_finite() or not paid.is_finite() or expected <= 0:
            return False
        return paid.quantize(Decimal("0.01")) == expected.quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError, TypeError):
        return False


@dp.callback_query(F.data.startswith("check_pay_"))
async def check_payment_status(callback: CallbackQuery):
    try:
        invoice_id = int(callback.data.replace("check_pay_", "", 1))
    except (TypeError, ValueError):
        await callback.answer("Некорректный номер счета.", show_alert=True)
        return

    row = DB.execute(
        "SELECT * FROM pending_payments WHERE invoice_id = ?",
        (invoice_id,)
    ).fetchone()

    if not row:
        processed = DB.execute(
            "SELECT user_id FROM processed_payments WHERE invoice_id = ?",
            (invoice_id,)
        ).fetchone()
        if processed and processed["user_id"] == callback.from_user.id:
            await callback.answer("✅ Этот платеж уже был зачислен.", show_alert=True)
        else:
            await callback.answer("❌ Счет не найден.", show_alert=True)
        return

    if row["user_id"] != callback.from_user.id:
        await callback.answer("⛔ Этот счет принадлежит другому пользователю.", show_alert=True)
        return

    if not CRYPTO_PAY_TOKEN:
        await callback.answer("Оплата временно недоступна. Сообщите поддержке.", show_alert=True)
        return

    headers = {"Crypto-Pay-API-Token": CRYPTO_PAY_TOKEN}
    try:
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(
                CRYPTO_PAY_API_URL + f"getInvoices?invoice_ids={invoice_id}",
                headers=headers
            ) as resp:
                try:
                    res = await resp.json(content_type=None)
                except (ValueError, aiohttp.ContentTypeError):
                    await callback.answer("CryptoBot вернул некорректный ответ. Попробуйте позже.", show_alert=True)
                    return

                if resp.status != 200 or not isinstance(res, dict) or res.get("ok") is not True:
                    await callback.answer("Не удалось проверить платеж. Попробуйте позже.", show_alert=True)
                    return

                result = res.get("result")
                items = result.get("items", []) if isinstance(result, dict) else []
                if not isinstance(items, list) or not items:
                    await callback.answer("Счет не найден в CryptoBot.", show_alert=True)
                    return

                # Bind the remote response to both the exact invoice and local order.
                invoice = find_matching_crypto_invoice(items, invoice_id, row)
                if invoice is None:
                    await callback.answer("Данные счета не совпадают с заказом. Средства не зачислены.", show_alert=True)
                    return

                if invoice.get("status") != "paid":
                    await callback.answer("⏳ Платеж еще не поступил или обрабатывается.", show_alert=True)
                    return

                if not crypto_invoice_amount_matches(invoice, row):
                    await callback.answer(
                        "⚠️ Сумма или валюта платежа не совпадает. Средства не зачислены; обратитесь в поддержку.",
                        show_alert=True
                    )
                    return

                p_type = row["payment_type"]
                target = row["target_key"]
                amount = float(row["amount"])
                uid = int(row["user_id"])
                now = int(time.time())

                try:
                    DB.execute("BEGIN IMMEDIATE")
                    existing = DB.execute(
                        "SELECT invoice_id FROM processed_payments WHERE invoice_id = ?",
                        (invoice_id,)
                    ).fetchone()

                    if existing:
                        DB.execute("ROLLBACK")
                        await callback.answer("✅ Этот платеж уже был зачислен.", show_alert=True)
                        return

                    user = DB.execute(
                        "SELECT * FROM users WHERE user_id = ?",
                        (uid,)
                    ).fetchone()
                    if not user:
                        DB.execute("ROLLBACK")
                        await callback.answer("Пользователь не найден. Обратитесь в поддержку.", show_alert=True)
                        return

                    if p_type == "topup":
                        new_balance = float(user["balance"]) + amount
                        DB.execute(
                            "UPDATE users SET balance = ? WHERE user_id = ?",
                            (new_balance, uid)
                        )
                        success_text = (
                            f"🎉 <b>Оплата успешно получена!</b>\n"
                            f"Баланс пополнен на ${amount:.2f}.\n"
                            f"Текущий баланс: ${new_balance:.2f}"
                        )
                    elif p_type == "subscription" and target in TARIFFS:
                        tariff = TARIFFS[target]
                        base_time = max(int(user["premium_until"]), now)
                        new_until = base_time + tariff["days"] * 24 * 60 * 60
                        DB.execute(
                            "UPDATE users SET premium_until = ?, subscription_type = ? WHERE user_id = ?",
                            (new_until, target, uid)
                        )
                        sub_end_date = time.strftime('%Y-%m-%d %H:%M', time.localtime(new_until))
                        success_text = (
                            f"🎉 <b>Оплата подтверждена!</b>\n"
                            f"Активирована услуга: <b>{tariff['name']}</b> до {sub_end_date}"
                        )
                    elif p_type == "check_pack" and target in CHECK_PACKS:
                        pack = CHECK_PACKS[target]
                        DB.execute(
                            "UPDATE users SET extra_checks = extra_checks + ? WHERE user_id = ?",
                            (pack["checks"], uid)
                        )
                        success_text = (
                            f"🎉 <b>Оплата подтверждена!</b>\n"
                            f"Начислен пакет: <b>{pack['name']}</b>.\n"
                            f"Добавлено проверок: <b>+{pack['checks']}</b>."
                        )
                    else:
                        DB.execute("ROLLBACK")
                        await callback.answer("Неизвестный тип платежа. Обратитесь в поддержку.", show_alert=True)
                        return

                    DB.execute(
                        "INSERT INTO processed_payments (invoice_id, user_id, payment_type, amount, processed_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (invoice_id, uid, p_type, amount, now)
                    )
                    DB.execute("DELETE FROM pending_payments WHERE invoice_id = ?", (invoice_id,))
                    DB.commit()

                except Exception:
                    DB.execute("ROLLBACK")
                    raise

                await callback.message.edit_text(success_text, parse_mode="HTML")
                await callback.answer()
                return

    except Exception as e:
        print(f"Check payment error: {e}")
        await callback.answer("Ошибка проверки платежа. Попробуйте позже.", show_alert=True)
        return


@dp.callback_query(F.data == "cancel_payment")
async def cancel_payment_callback(callback: CallbackQuery, state: FSMContext):
    await state.clear()
    try:
        await callback.message.edit_text("❌ Действие отменено.", parse_mode="HTML")
    except Exception:
        pass
    await callback.answer()


@dp.callback_query(F.data == "profile_menu")
async def profile_menu_callback(callback: CallbackQuery, state: FSMContext):
    await state.clear()
    await profile_command(callback.message)
    await callback.answer()


# --- ЭКСПЕРТ И ГЛУБОКАЯ ПРОВЕРКА (STATE ХЭНДЛЕРЫ ВЫШЕ УНИВЕРСАЛЬНОГО ТЕКСТА) ---
@dp.message(Command("expert"))
async def expert_command(message: Message, state: FSMContext):
    if is_banned(message.from_user.id):
        return

    user = get_user(message.from_user.id, message.from_user.username)
    price = EXPERT_PRICE

    if user["balance"] < price:
        await message.answer(f"❌ Недостаточно средств. Стоимость: ${price} | Баланс: ${user['balance']:.2f}\nПополните баланс в /tariffs.")
        return

    await state.set_state(ExpertStates.waiting_for_description)
    await message.answer(
        "👨‍💻 <b>Проверка специалистом</b>\n"
        f"Стоимость услуги: <b>${EXPERT_PRICE}</b>.\n\n"
        "Опишите вашу ситуацию одним сообщением (передайте всю информацию, ссылки, детали):",
        parse_mode="HTML"
    )


@dp.message(ExpertStates.waiting_for_description)
async def process_expert_description(message: Message, state: FSMContext):
    description = message.text.strip()
    await state.clear()

    user = get_user(message.from_user.id, message.from_user.username)
    price = EXPERT_PRICE

    if user["balance"] < price:
        await message.answer(f"❌ Недостаточно средств. Стоимость: ${price} | Баланс: ${user['balance']:.2f}\nПополните баланс в /tariffs.")
        return

    new_balance = user["balance"] - price
    DB.execute("UPDATE users SET balance = ? WHERE user_id = ?", (new_balance, user["user_id"]))
    DB.commit()

    request_id = uuid.uuid4().hex[:12]
    DB.execute("INSERT INTO expert_requests (id, user_id, description, status, created_at) VALUES (?, ?, ?, 'paid', ?)",
               (request_id, message.from_user.id, description, int(time.time())))
    DB.commit()

    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="💬 Ответить на заявку", callback_data=f"start_reply_{message.from_user.id}_{request_id}")

    try:
        await bot.send_message(ADMIN_ID, f"🔔 <b>Заявка на эксперта!</b>\nID: <code>{message.from_user.id}</code>\nЗаявка: <code>{request_id}</code>\nТекст: {html.escape(description, quote=False)}", reply_markup=keyboard.as_markup(), parse_mode="HTML")
    except Exception:
        pass

    await message.answer(f"👨‍💻 Заявка оформлена! Списано: ${price}. Остаток: ${new_balance:.2f}", parse_mode="HTML")


@dp.message(Command("deepcheck"))
async def deepcheck_command(message: Message, state: FSMContext):
    if is_banned(message.from_user.id):
        return

    user = get_user(message.from_user.id, message.from_user.username)
    if user["balance"] < DEEP_CHECK_PRICE:
        await message.answer(f"❌ Недостаточно средств. Стоимость: ${DEEP_CHECK_PRICE} | Баланс: ${user['balance']:.2f}\nПополните баланс в /tariffs.")
        return

    await state.set_state(DeepCheckStates.waiting_for_info)
    await message.answer(
        "🔍 <b>Глубокая проверка (Deep Check)</b>\n\n"
        "Напишите всю имеющуюся у вас информацию (ФИО, номера, ссылки, соцсети и т.д.) одним сообщением.\n\n"
        "💡 <i>Если информация не будет найдена, деньги автоматически вернутся на ваш баланс!</i>",
        parse_mode="HTML"
    )


@dp.message(DeepCheckStates.waiting_for_info)
async def process_deepcheck_info(message: Message, state: FSMContext):
    query_text = message.text.strip()
    await state.clear()

    user = get_user(message.from_user.id, message.from_user.username)
    if user["balance"] < DEEP_CHECK_PRICE:
        await message.answer(f"❌ Недостаточно средств. Стоимость: ${DEEP_CHECK_PRICE} | Баланс: ${user['balance']:.2f}\nПополните баланс в /tariffs.")
        return

    new_balance = user["balance"] - DEEP_CHECK_PRICE
    DB.execute("UPDATE users SET balance = ? WHERE user_id = ?", (new_balance, user["user_id"]))
    DB.commit()

    request_id = uuid.uuid4().hex[:12]
    DB.execute("INSERT INTO deep_checks (id, user_id, query_data, status, created_at) VALUES (?, ?, ?, 'paid', ?)",
               (request_id, message.from_user.id, query_text, int(time.time())))
    DB.commit()

    keyboard = InlineKeyboardBuilder()
    keyboard.button(text="💬 Ответить", callback_data=f"start_reply_{message.from_user.id}_{request_id}")
    keyboard.button(text="❌ Информация не найдена (возврат $7)", callback_data=f"refund_dc_{request_id}_{message.from_user.id}")
    keyboard.adjust(1)

    try:
        await bot.send_message(
            ADMIN_ID,
            f"🔍 <b>Новая глубокая проверка!</b>\n"
            f"ID: <code>{message.from_user.id}</code> | Заявка: <code>{request_id}</code>\n\n"
            f"{html.escape(query_text, quote=False)}",
            reply_markup=keyboard.as_markup(),
            parse_mode="HTML"
        )
    except Exception:
        pass

    await message.answer(f"✅ Заявка принята и оплачена! Списано: ${DEEP_CHECK_PRICE}. Ожидайте результатов.", parse_mode="HTML")


@dp.callback_query(F.data.startswith("refund_dc_"))
async def admin_refund_deepcheck(callback: CallbackQuery):
    if not (callback.from_user.id == ADMIN_ID or callback.from_user.id == SUPER_ADMIN_ID):
        await callback.answer("Нет прав.", show_alert=True)
        return

    parts = callback.data.split("_")
    request_id = parts[2]
    target_user_id = int(parts[3])

    dc = DB.execute("SELECT * FROM deep_checks WHERE id = ? AND status = 'paid'", (request_id,)).fetchone()
    if not dc:
        await callback.answer("Заявка не найдена или уже возвращена.", show_alert=True)
        return

    DB.execute("UPDATE deep_checks SET status = 'refunded' WHERE id = ?", (request_id,))
    DB.execute("UPDATE users SET balance = balance + ? WHERE user_id = ?", (DEEP_CHECK_PRICE, target_user_id))
    DB.commit()

    try:
        await bot.send_message(target_user_id, f"💡 По заявке на глубокую проверку информация не найдена. На ваш баланс возвращено **${DEEP_CHECK_PRICE}**.", parse_mode="Markdown")
    except Exception:
        pass

    await callback.message.edit_text(callback.message.text + "\n\n❌ <b>СТАТУС: Средства возвращены пользователю ($7)</b>", parse_mode="HTML")
    await callback.answer("Деньги успешно возвращены пользователю.")


# Ответ на заявку через существующую inline-кнопку
@dp.callback_query(F.data.startswith("start_reply_"))
async def start_admin_reply(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет прав.", show_alert=True); return
    parts = callback.data.split("_")
    if len(parts) < 4:
        await callback.answer("Некорректная заявка.", show_alert=True); return
    target_id = int(parts[2])
    await state.update_data(reply_user_id=target_id)
    await state.set_state(AdminReplyStates.waiting_for_reply)
    await callback.message.answer(f"Введите ответ пользователю {target_id} одним сообщением.")
    await callback.answer()


@dp.message(AdminReplyStates.waiting_for_reply)
async def send_admin_reply(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        await state.clear(); return
    data = await state.get_data()
    target_id = data.get("reply_user_id")
    try:
        await bot.send_message(target_id, "👨‍💻 <b>Ответ команды ScamShield:</b>\n\n" + html.escape(message.text or "", quote=False), parse_mode="HTML")
        await message.answer("✅ Ответ отправлен пользователю.")
    except Exception as error:
        await message.answer(f"❌ Не удалось отправить ответ: {error}")
    await state.clear()


async def run_batch_scan(message: Message, entities, omitted_count=0):
    """Reserve all checks atomically, then run up to five supported entity scans."""
    allowed, reason = reserve_checks(message.from_user.id, len(entities), message.from_user.username)
    if not allowed:
        if reason == "banned":
            await message.answer("❌ Ваш аккаунт заблокирован.")
        else:
            await message.answer(
                f"Для пакетной проверки {len(entities)} объектов нужно столько же доступных проверок. "
                "Ничего не списано. Пополните лимит через /tariffs."
            )
        return
    await message.answer(
        f"🛡 <b>Пакетная проверка запущена</b>\nОбъектов: {len(entities)}" +
        (f"\nЕщё не обработано из-за лимита пакета: {omitted_count}" if omitted_count else "") +
        "\nПроверки выполняются независимо; недоступность одного источника не отменяет остальные.",
        parse_mode="HTML"
    )
    for index, (kind, value) in enumerate(entities, 1):
        title = {"url": "САЙТ / URL", "telegram": "TELEGRAM", "phone": "ТЕЛЕФОН", "crypto": "КРИПТОАДРЕС", "file_hash": "ХЭШ ФАЙЛА"}.get(kind, "ОБЪЕКТ")
        try:
            if kind == "url":
                report = await analyze_url(value)
            elif kind == "telegram":
                report = await analyze_telegram("@" + value)
            elif kind == "phone":
                report = analyze_phone(value)
            elif kind == "file_hash":
                report = analyze_file_hash(value)
            else:
                report = await analyze_crypto_address(value)
        except Exception as exc:
            print(f"Batch scan error ({kind}): {type(exc).__name__}")
            report = risk_result("unavailable", ["Проверку не удалось завершить из-за внутренней ошибки. Попробуйте позже."])
        await message.answer(
            f"<b>ПРОВЕРКА {index}/{len(entities)} · {title}</b>\n<code>{html.escape(value, quote=False)}</code>\n\n{report}",
            parse_mode="HTML"
        )


@dp.message(F.document)
async def document_hash_check(message: Message):
    """Hash-only file triage. Never executes or stores the uploaded file."""
    if is_banned(message.from_user.id):
        return
    document = message.document
    max_size = 20 * 1024 * 1024
    if not document or not document.file_size or document.file_size > max_size:
        await message.answer("Файл не принят: допустимый размер — до 20 МБ. Файл не был загружен и проверка не списана.")
        return
    allowed, reservation = reserve_check(message.from_user.id, message.from_user.username)
    if not allowed:
        await message.answer("Лимит проверок исчерпан. Пополните доступ через /tariffs.")
        return
    try:
        file_info = await bot.get_file(document.file_id)
        content = await bot.download_file(file_info.file_path)
        if hasattr(content, "getvalue"):
            raw = content.getvalue()
        else:
            raw = content.read()
        if len(raw) > max_size:
            raise ValueError("download_exceeds_limit")
        digest = hashlib.sha256(raw).hexdigest()
        filename = html.escape(str(document.file_name or "без имени")[:120], quote=False)
        report = analyze_file_hash(digest)
        await message.answer(
            "📁 <b>FILE HASH TRIAGE</b>\n"
            f"Файл: <code>{filename}</code>\nРазмер: {len(raw)} байт\n"
            f"SHA-256: <code>{digest}</code>\n\n{report}\n\n"
            "Файл не сохранялся на диск и не запускался. Это проверка репутации хэша, не антивирусное сканирование содержимого.",
            parse_mode="HTML"
        )
    except Exception as exc:
        # Restore the exact reserved credit if Telegram file retrieval failed.
        if reservation == "extra_check":
            DB.execute("UPDATE users SET extra_checks = extra_checks + 1 WHERE user_id = ?", (message.from_user.id,))
            DB.commit()
        elif reservation == "free_check":
            DB.execute("UPDATE users SET free_used = MAX(0, free_used - 1) WHERE user_id = ?", (message.from_user.id,))
            DB.commit()
        print(f"File hash retrieval failed: {type(exc).__name__}")
        await message.answer("Не удалось получить файл от Telegram. Проверка отменена, использованный лимит восстановлен.")


# --- УНИВЕРСАЛЬНЫЙ АВТОМАТИЧЕСКИЙ ПАРСЕР (ВСЕГДА В САМОМ НИЗУ) ---
@dp.message(F.text & ~F.text.startswith("/"))
async def universal_parser_handler(message: Message):
    if is_banned(message.from_user.id):
        return

    text = message.text.strip()
    urls = extract_urls(text)
    phones = extract_phones(text)
    usernames = extract_usernames(text)
    telegram_candidate = extract_telegram_candidate(text)
    crypto_candidate = identify_crypto_address(text)
    file_hash_candidate = identify_file_hash(text)
    crypto_text = text.strip()
    crypto_looks_like = (
        crypto_text.lower().startswith("0x")
        or bool(re.fullmatch(r"bc1[0-9A-Za-z]{3,}", crypto_text, re.IGNORECASE))
        or bool(re.fullmatch(r"[13][A-Za-z0-9]{25,40}", crypto_text))
    )
    phone_looks_like = bool(re.fullmatch(r"[+\d][\d()\s.-]{2,}", text.strip()))

    batch_entities, omitted_count = extract_batch_entities(text, limit=5)
    if len(batch_entities) > 1:
        await run_batch_scan(message, batch_entities, omitted_count)
        return

    if crypto_candidate:
        if not await check_access(message):
            return
        result = await analyze_crypto_address(text)
        await message.answer(result, parse_mode="HTML")
    elif crypto_looks_like:
        result = await analyze_crypto_address(text)
        await message.answer(result, parse_mode="HTML")
    elif file_hash_candidate:
        if not await check_access(message):
            return
        result = analyze_file_hash(text)
        await message.answer(result, parse_mode="HTML")
    elif telegram_candidate is not None:
        # Неверный формат не списывает проверку; корректный username — платная проверка.
        if re.fullmatch(r"[A-Za-z0-9_]{5,32}", telegram_candidate or ""):
            if not await check_access(message):
                return
            result = await analyze_telegram(text)
        else:
            # Некорректный username получает объяснение без расхода лимита.
            result = await analyze_telegram(text)
        await message.answer(result, parse_mode="HTML")
    elif urls:
        if not await check_access(message):
            return
        result = await analyze_url(urls[0])
        await message.answer(result, parse_mode="HTML")
    elif phones or phone_looks_like:
        # Некорректный номер получает понятную ошибку и не расходует проверку.
        phone_result = analyze_phone(text)
        is_valid_phone = "прошёл проверку формата" in phone_result
        if is_valid_phone:
            if not await check_access(message):
                return
        # Отвечаем и на некорректный/неподтверждённый номер: молчание
        # не должно выглядеть как зависание бота. Лимит списывается только
        # для номера, прошедшего проверку формата.
        await message.answer(phone_result, parse_mode="HTML")
    else:
        await message.answer("ℹ️ Отправьте ссылку на сайт, номер телефона, @username или криптоадрес Bitcoin/EVM. Если формат некорректен, бот сообщит об этом без списания проверки.")


# ====================== ЗАПУСК БОТА ======================
async def intel_refresh_loop():
    # Initial refresh on startup, then periodic refresh. Provider failures are isolated.
    while True:
        try:
            results = await sync_enabled_sources(THREAT_INTEL, urlhaus_key=URLHAUS_AUTH_KEY, threatfox_key=THREATFOX_AUTH_KEY, malwarebazaar_key=MALWAREBAZAAR_AUTH_KEY)
            summary = ", ".join(f"{item.source_id}:{item.status}/{item.received}" for item in results)
            print("Threat-intel refresh: " + summary)
        except Exception as exc:
            print("Threat-intel refresh failed: " + type(exc).__name__)
        await asyncio.sleep(3600)


async def main():
    lock_path = BASE_DIR / ".bot.lock"
    with open(lock_path, "w") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Уже запущен другой экземпляр ScamShield bot.py. Остановите его перед запуском второго.")
        try:
            await bot.set_my_commands([
                BotCommand(command="start", description="Открыть ScamShield"),
                BotCommand(command="menu", description="Главное меню"),
                BotCommand(command="help", description="Как пользоваться сервисом"),
                BotCommand(command="profile", description="Личный кабинет"),
                BotCommand(command="tariffs", description="Тарифы и оплата"),
                BotCommand(command="expert", description="Заказать экспертную проверку"),
                BotCommand(command="deepcheck", description="Заказать Deep Check"),
                BotCommand(command="support", description="Связаться с поддержкой"),
                BotCommand(command="ai", description="AI-анализ подозрительного сообщения"),
                BotCommand(command="sources", description="Источники и актуальность баз"),
            ])
        except Exception as exc:
            print(f"Не удалось обновить меню команд Telegram: {type(exc).__name__}")
        print("ScamShield 6.2.2-rc1 (multi-source threat intelligence and optional AI analyst) запущен.")
        intel_task = asyncio.create_task(intel_refresh_loop())
        try:
            await dp.start_polling(bot)
        finally:
            intel_task.cancel()
            try:
                await intel_task
            except asyncio.CancelledError:
                pass

if __name__ == "__main__":
    asyncio.run(main())