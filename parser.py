import asyncio
import fcntl
import hashlib
import os
import re
import sqlite3
import time
from urllib.parse import urlsplit, urlunsplit
from pathlib import Path

from dotenv import load_dotenv
from telethon import TelegramClient, events

try:
    import phonenumbers
except ImportError as exc:
    raise RuntimeError("Не установлена phonenumbers. Выполните: pip install -r requirements.txt") from exc

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

try:
    API_ID = int(os.getenv("TELEGRAM_API_ID", "").strip())
except ValueError as exc:
    raise RuntimeError("TELEGRAM_API_ID в .env должен быть числом") from exc
API_HASH = os.getenv("TELEGRAM_API_HASH", "").strip()
SESSION_NAME = os.getenv("TELEGRAM_SESSION_NAME", "user_session").strip()
CHANNELS_TO_MONITOR = [x.strip().lstrip("@") for x in os.getenv(
    "SCAM_CHANNELS",
    "IdsReader_bot,ScamBaseBlack,baza_scam4kov,GID_ScamBase,barujka_scambase"
).split(",") if x.strip()]
DB_PATH = Path(os.getenv("SCAMSHIELD_DB_PATH", str(BASE_DIR / "scamshield.db"))).expanduser()
if not DB_PATH.is_absolute():
    DB_PATH = (BASE_DIR / DB_PATH).resolve()

if not API_ID or not API_HASH:
    raise RuntimeError("Заполните TELEGRAM_API_ID и TELEGRAM_API_HASH в .env")
if not CHANNELS_TO_MONITOR:
    raise RuntimeError("SCAM_CHANNELS пуст: укажите хотя бы один канал в .env")


def normalize_phone(value, region="UA"):
    try:
        parsed = phonenumbers.parse(value, region)
        if phonenumbers.is_valid_number(parsed):
            return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except phonenumbers.NumberParseException:
        pass
    return None


def _b58_payload(value):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    try:
        for char in value:
            number = number * 58 + alphabet.index(char)
    except ValueError:
        return None
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    raw = b"\0" * (len(value) - len(value.lstrip("1"))) + raw
    if len(raw) < 5:
        return None
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        return None
    return payload


def _bech32_polymod(values):
    generators = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ value
        for i, generator in enumerate(generators):
            if (top >> i) & 1:
                chk ^= generator
    return chk


def _convertbits(data, frombits, tobits):
    acc = bits = 0
    result = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or value >> frombits:
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            result.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return result


def valid_btc(value):
    if not isinstance(value, str) or not 14 <= len(value) <= 90:
        return False
    if value.lower().startswith("bc1"):
        if value.lower() != value and value.upper() != value:
            return False
        value = value.lower()
        pos = value.rfind("1")
        if pos < 1 or value[:pos] != "bc":
            return False
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        try:
            data = [charset.index(c) for c in value[pos + 1:]]
        except ValueError:
            return False
        hrp = value[:pos]
        expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
        check = _bech32_polymod(expanded + data)
        if check not in (1, 0x2bc830a3) or len(data) < 7:
            return False
        payload = data[:-6]
        if not payload or payload[0] > 16:
            return False
        program = _convertbits(payload[1:], 5, 8)
        if program is None or not 2 <= len(program) <= 40:
            return False
        if payload[0] == 0:
            return check == 1 and len(program) in (20, 32)
        return check == 0x2bc830a3
    payload = _b58_payload(value) if 26 <= len(value) <= 35 else None
    return bool(payload and len(payload) == 21 and payload[0] in (0x00, 0x05))


def identify_crypto(value):
    if re.fullmatch(r"0x[a-fA-F0-9]{40}", value):
        return value.lower()
    if valid_btc(value):
        return value.lower() if value.lower().startswith("bc1") else value
    return None


def open_database():
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


DB = None


def save_to_db(record_type, value, source_channel):
    try:
        DB.execute(
            "INSERT OR IGNORE INTO scam_database (type, value, description) VALUES (?, ?, ?)",
            (record_type, value, f"Импорт из @{source_channel}; зафиксировано {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}")
        )
        DB.commit()
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            time.sleep(0.25)
            DB.execute(
                "INSERT OR IGNORE INTO scam_database (type, value, description) VALUES (?, ?, ?)",
                (record_type, value, f"Импорт из @{source_channel}")
            )
            DB.commit()
        else:
            print(f"[-] Ошибка SQLite: {exc}")
    except sqlite3.Error as exc:
        print(f"[-] Ошибка записи в БД: {exc}")


def extract_url_entities(text):
    """Extract canonical HTTP(S) URLs and hostnames from public scam-report messages."""
    candidates = re.findall(r"https?://[^\s<>()]+|www\.[^\s<>()]+|(?<![@/])\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s<>()]*)?", text, flags=re.IGNORECASE)
    results = set()
    for raw in candidates:
        raw = raw.rstrip(".,;!?)\\]")
        if raw.lower().startswith("www."):
            raw = "https://" + raw
        elif not re.match(r"^https?://", raw, flags=re.IGNORECASE):
            raw = "https://" + raw
        try:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                continue
            host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
            if host in {"t.me", "telegram.me", "www.t.me", "www.telegram.me"}:
                continue
            port = parsed.port
            netloc = f"[{host}]" if ":" in host else host
            if port:
                netloc += f":{port}"
            canonical = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "", parsed.query, ""))
            results.add(("url", canonical))
            results.add(("domain", host))
        except (UnicodeError, ValueError):
            continue
    return results


def parse_text_and_save(text, channel_name):
    if not text:
        return 0
    candidates = set(extract_url_entities(text))
    for username in re.findall(r"(?<![A-Za-z0-9_])@([A-Za-z0-9_]{5,32})", text):
        candidates.add(("username", username.lower()))
    for username in re.findall(r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/([A-Za-z0-9_]{5,32})(?![A-Za-z0-9_])", text, flags=re.IGNORECASE):
        if username.lower() not in {"joinchat", "addstickers", "addemoji", "share", "proxy", "socks", "iv", "login"}:
            candidates.add(("username", username.lower()))
    for raw_phone in re.findall(r"(?<!\w)\+?\d[\d()\s.-]{6,}\d(?!\w)", text):
        normalized = normalize_phone(raw_phone)
        if normalized:
            candidates.add(("phone", normalized))
    hash_pattern = r"(?<![A-Fa-f0-9x])(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})(?![A-Fa-f0-9])"
    for candidate in re.findall(hash_pattern, text):
        if not candidate.isdigit():
            candidates.add(("file_hash", candidate.lower()))
    crypto_regexes = (
        r"(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])",
        r"(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,87}(?![A-Za-z0-9])",
        r"(?<![A-Za-z0-9])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![A-Za-z0-9])",
    )
    for pattern in crypto_regexes:
        for candidate in re.findall(pattern, text):
            normalized = identify_crypto(candidate)
            if normalized:
                candidates.add(("crypto", normalized))
    for kind, value in candidates:
        save_to_db(kind, value, channel_name)
    return len(candidates)


async def main():
    global DB
    lock_path = BASE_DIR / ".parser.lock"
    with open(lock_path, "w") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Уже запущен другой экземпляр parser.py. Остановите его перед повторным запуском.")

        DB = open_database()
        session_path = BASE_DIR / SESSION_NAME
        client = TelegramClient(str(session_path), API_ID, API_HASH)

        async def handle_new_message(event):
            message_text = event.message.message or ""
            chat = await event.get_chat()
            channel_name = getattr(chat, "username", None) or str(getattr(chat, "id", "unknown"))
            found = parse_text_and_save(message_text, channel_name)
            if found:
                print(f"[+] Новое сообщение в @{channel_name}: найдено объектов {found}.")

        client.add_event_handler(handle_new_message, events.NewMessage(chats=CHANNELS_TO_MONITOR))
        try:
            print("Инициализация клиента Telegram...")
            await client.start()
            print("Telegram подключён. Загружаю историю каналов...")
            for channel in CHANNELS_TO_MONITOR:
                total = 0
                print(f"Парсинг истории из @{channel}...")
                try:
                    async for message in client.iter_messages(channel, limit=1000):
                        if message.message:
                            total += parse_text_and_save(message.message, channel)
                    print(f"[+] @{channel}: обработано объектов {total}.")
                except Exception as exc:
                    print(f"[-] Не удалось обработать @{channel}: {exc}")
            print("Парсер ожидает новые сообщения. Для остановки нажмите Ctrl+C.")
            await client.run_until_disconnected()
        finally:
            await client.disconnect()
            DB.close()
            DB = None


if __name__ == "__main__":
    asyncio.run(main())
