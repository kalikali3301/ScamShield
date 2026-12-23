ScamShield
Telegram-бот для проверки цифровых контактов и реквизитов до того, как им доверять.

Проверяет сайты и URL, телефоны, публичные Telegram username, Bitcoin/EVM-адреса и хэши файлов.
Использует локальную базу жалоб, внешние threat-intelligence feeds и опциональный AI-разбор текста сообщений.

Автоматическая проверка не гарантирует безопасность. Отсутствие совпадений ≠ «можно доверять».
Возможности
Объект	Что проверяется
URL / домен	DNS, TLS, WHOIS (если доступен), URLhaus, локальная база, threat intel
Telegram	формат username, публичная страница t.me, локальная база
Телефон	валидность (libphonenumber), локальная база
Криптоадрес	формат Bitcoin/EVM, локальная база, публичные данные блокчейна (BTC / EVM)
Хэш файла	MD5 / SHA-1 / SHA-256, MalwareBazaar / ThreatFox / локальная база
Текст сообщения	опциональный AI-анализ признаков фишинга и социнженерии (/ai)
Дополнительно:

лимиты бесплатных проверок, пакеты и подписки (Crypto Pay)
реферальная программа
заявки на экспертную проверку и Deep Check
фоновая синхронизация threat intel (URLhaus, ThreatFox, MalwareBazaar)
Стек
Python 3.11+
aiogram 3.x
SQLite (WAL)
aiohttp, python-whois, phonenumbers
Telethon (отдельный парсер каналов)
OpenAI Responses API (опционально)
Структура
bot.py              # основной Telegram-бот
threat_intel.py     # ingestion и lookup threat intelligence
parser.py           # Telethon: импорт индикаторов из каналов
ai_analyst.py       # опциональный AI-анализ текста
preflight.py        # read-only проверка .env и БД
migrate_db.py       # безопасная миграция scam_database
init_users_db.py    # схема users без удаления данных
requirements.txt
.env.example
Быстрый старт
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env              # заполните ключи
python preflight.py
python bot.py
Опционально — парсер каналов со scam-репортами:

python parser.py
Переменные окружения
См. .env.example. Минимум для запуска бота:

Переменная	Назначение
BOT_TOKEN	токен от @BotFather
ADMIN_ID	ваш числовой Telegram user ID
SUPER_ADMIN_ID	супер-админ (по умолчанию = ADMIN_ID)
Рекомендуется:

Переменная	Назначение
CRYPTO_PAY_TOKEN	оплата через Crypto Bot
URLHAUS_AUTH_KEY	feed URLhaus (abuse.ch)
THREATFOX_AUTH_KEY	IOC ThreatFox
MALWAREBAZAAR_AUTH_KEY	хэши MalwareBazaar
OPENAI_API_KEY	команда /ai
Ключ abuse.ch: auth.abuse.ch.
Один Auth-Key обычно подходит для URLhaus / ThreatFox / MalwareBazaar.

OPENPHISH_COMMERCIAL_LICENSED — не ключ. Включайте true только если у вас есть право использовать OpenPhish Community Feed в вашем сценарии (community-версия ограничена по terms).

Команды бота
/start /menu — главное меню
/help — инструкция
/profile — кабинет и рефералка
/tariffs — подписки и пакеты
/ai — AI-анализ текста
/sources — статус threat-intel источников
/expert /deepcheck — платные ручные услуги
/support — контакт поддержки
Либо просто отправьте ссылку, номер, @username, криптоадрес, хэш или файл (до 20 МБ).

Безопасность
Не коммитьте .env, *.db, *.session, логи.
В .gitignore это уже учтено.
Отчёты экранируются для HTML parse mode.
AI получает только переданный текст; инструкции внутри текста игнорируются промптом.
Файл при hash-check не сохраняется на диск и не запускается.
Ограничения
Это сигналы и эвристики, не юридическое заключение и не AML-отчёт.
Недоступность внешнего источника ≠ «объект чистый».
Telegram Bot API не даёт надёжно проверить любой личный аккаунт по username.
AI может ошибаться; приоритет у совпадений в threat intelligence.
Лицензия
Укажите лицензию (например MIT), если публикуете код открыто.

ScamShield предоставляется «как есть». Авторы не несут ответственности за решения, принятые на основе автоматических отчётов.
