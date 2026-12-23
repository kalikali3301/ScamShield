import sqlite3
from pathlib import Path
import os
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
DB_PATH = Path(os.getenv("SCAMSHIELD_DB_PATH", str(BASE_DIR / "scamshield.db"))).expanduser()
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

conn = sqlite3.connect(str(DB_PATH), timeout=30)
try:
    conn.execute("""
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
    existing = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    migrations = {
        "username": "TEXT",
        "balance": "REAL DEFAULT 0.0",
        "free_used": "INTEGER DEFAULT 0",
        "premium_until": "INTEGER DEFAULT 0",
        "subscription_type": "TEXT DEFAULT ''",
        "extra_checks": "INTEGER DEFAULT 0",
        "is_banned": "INTEGER DEFAULT 0",
        "referred_by": "INTEGER",
    }
    for column, definition in migrations.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
    conn.commit()
    print(f"Схема users проверена без удаления данных: {DB_PATH}")
except Exception:
    conn.rollback()
    raise
finally:
    conn.close()
