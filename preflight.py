import os
import sqlite3
import sys
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:
    raise SystemExit("Не установлен python-dotenv. Выполните: pip install -r requirements.txt")

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
errors = []
warnings = []

bot_token = os.getenv("BOT_TOKEN", "").strip()
if not bot_token or bot_token.startswith("PASTE_"):
    errors.append("BOT_TOKEN отсутствует или не заполнен")
admin_id = os.getenv("ADMIN_ID", "").strip()
if not admin_id.isdigit() or int(admin_id or "0") <= 0:
    errors.append("ADMIN_ID должен быть положительным числовым Telegram user ID")
super_id = os.getenv("SUPER_ADMIN_ID", admin_id).strip()
if not super_id.isdigit() or int(super_id or "0") <= 0:
    errors.append("SUPER_ADMIN_ID должен быть положительным числовым Telegram user ID")
if not os.getenv("CRYPTO_PAY_TOKEN", "").strip():
    warnings.append("CRYPTO_PAY_TOKEN не задан: приём платежей недоступен")
if not os.getenv("URLHAUS_AUTH_KEY", "").strip():
    warnings.append("URLHAUS_AUTH_KEY не задан: URLhaus bulk feed недоступен (OpenPhish может работать отдельно)")
if not os.getenv("THREATFOX_AUTH_KEY", "").strip():
    warnings.append("THREATFOX_AUTH_KEY не задан: ThreatFox feed не будет синхронизироваться")
if not os.getenv("MALWAREBAZAAR_AUTH_KEY", "").strip():
    warnings.append("MALWAREBAZAAR_AUTH_KEY не задан: feed хэшей MalwareBazaar не будет синхронизироваться")
if not os.getenv("OPENAI_API_KEY", "").strip():
    warnings.append("OPENAI_API_KEY не задан: AI-анализ сообщений выключен, обычные проверки доступны")
api_id = os.getenv("TELEGRAM_API_ID", "").strip()
api_hash = os.getenv("TELEGRAM_API_HASH", "").strip()
if bool(api_id) != bool(api_hash):
    errors.append("Для Telethon нужны оба значения: TELEGRAM_API_ID и TELEGRAM_API_HASH")
elif not api_id:
    warnings.append("Telethon parser не настроен (API ID/HASH отсутствуют)")
elif not api_id.isdigit():
    errors.append("TELEGRAM_API_ID должен быть числом")

db_raw = os.getenv("SCAMSHIELD_DB_PATH", str(BASE_DIR / "scamshield.db"))
db_path = Path(db_raw).expanduser()
if not db_path.is_absolute():
    db_path = (BASE_DIR / db_path).resolve()
if db_path.exists():
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        if integrity != "ok":
            errors.append(f"SQLite integrity_check: {integrity}")
        for table in ("users", "scam_database", "pending_payments", "processed_payments"):
            if table not in tables:
                errors.append(f"В базе отсутствует обязательная таблица: {table}")
    except Exception as exc:
        errors.append(f"Не удалось проверить БД в режиме read-only: {type(exc).__name__}: {exc}")
else:
    warnings.append(f"База пока не найдена: {db_path} (бот создаёт новую при первом запуске)")

print("ScamShield preflight — read-only")
print(f"Каталог проекта: {BASE_DIR}")
print(f"Путь к БД: {db_path}")
for item in warnings:
    print(f"ПРЕДУПРЕЖДЕНИЕ: {item}")
for item in errors:
    print(f"ОШИБКА: {item}")
if errors:
    print(f"ИТОГ: НЕ ГОТОВО ({len(errors)} ошибок, {len(warnings)} предупреждений)")
    sys.exit(1)
print(f"ИТОГ: базовая конфигурация пройдена ({len(warnings)} предупреждений)")
