from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunsplit

import aiohttp

USER_AGENT = "ScamShield-ThreatIntel/6.2.2 (+https://scamshield.local; contact: admin)"
MAX_FEED_BYTES = 30 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_sources (
    source_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_success INTEGER NOT NULL DEFAULT 0,
    last_attempt INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    records_count INTEGER NOT NULL DEFAULT 0,
    refresh_interval INTEGER NOT NULL DEFAULT 3600
);
CREATE TABLE IF NOT EXISTS threat_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    source_id TEXT NOT NULL,
    threat_type TEXT NOT NULL DEFAULT '',
    confidence INTEGER NOT NULL DEFAULT 50,
    first_seen TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL DEFAULT 0,
    reference TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL,
    UNIQUE(indicator_type, indicator_value, source_id)
);
CREATE INDEX IF NOT EXISTS idx_threat_indicator_lookup
ON threat_indicators(indicator_type, indicator_value, expires_at);
CREATE INDEX IF NOT EXISTS idx_threat_indicator_source
ON threat_indicators(source_id, updated_at);
"""


def normalize_indicator(kind: str, value: str) -> tuple[str, str] | None:
    kind = (kind or "").strip().lower()
    value = (value or "").strip().strip("<>\"'")
    if not value or len(value) > 4096:
        return None
    if kind in {"url", "domain"}:
        candidate = value if "://" in value else "https://" + value
        try:
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
            if not host or len(host) > 253:
                return None
            # Avoid treating private literal IPs as threat-feed targets.
            try:
                ip = ipaddress.ip_address(host)
                if not ip.is_global:
                    return None
            except ValueError:
                if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", host):
                    return None
            if kind == "domain":
                return kind, host
            if parsed.scheme.lower() not in {"http", "https"}:
                return None
            path = parsed.path or "/"
            # URL paths and query values can be case-sensitive; normalize only scheme/host.
            return kind, urlunsplit((parsed.scheme.lower(), host, path, parsed.query, ""))
        except (ValueError, UnicodeError):
            return None
    if kind in {"md5", "sha1", "sha256", "file_hash"}:
        value = value.lower()
        if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", value):
            return None
        return "file_hash", value
    if kind in {"ip", "ip:port"}:
        try:
            ip = ipaddress.ip_address(value.split(":", 1)[0])
            if not ip.is_global:
                return None
            return "ip", value.lower()
        except ValueError:
            return None
    if kind in {"telegram", "telegram_username", "username"}:
        value = value.lstrip("@").lower()
        if re.fullmatch(r"[a-z0-9_]{5,32}", value):
            return "telegram", value
        return None
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        if 7 <= len(digits) <= 15:
            return "phone", digits
    if kind == "crypto":
        if re.fullmatch(r"0x[a-fA-F0-9]{40}", value):
            return "crypto", value.lower()
        if re.fullmatch(r"bc1[0-9A-Za-z]{20,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,40}", value):
            return "crypto", value
    return None


class ThreatIntelStore:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._register_sources()

    def _register_sources(self):
        sources = [
            ("openphish", "OpenPhish Community Feed", "https://openphish.com/feed.txt", 1, 1800),
            ("urlhaus", "URLhaus recent URL export", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", 1, 3600),
            ("threatfox", "ThreatFox recent IOC API", "https://threatfox-api.abuse.ch/api/v1/", 1, 3600),
            ("malwarebazaar", "MalwareBazaar recent malware hashes", "https://mb-api.abuse.ch/api/v1/", 1, 3600),
        ]
        for row in sources:
            self.conn.execute(
                "INSERT OR IGNORE INTO intel_sources(source_id,display_name,source_url,enabled,refresh_interval) VALUES(?,?,?,?,?)",
                row,
            )
        self.conn.commit()

    def close(self):
        self.conn.close()

    def lookup(self, kind: str, value: str) -> list[dict[str, Any]]:
        normalized = normalize_indicator(kind, value)
        if not normalized:
            return []
        now = int(time.time())
        rows = self.conn.execute(
            "SELECT i.*,s.display_name FROM threat_indicators i JOIN intel_sources s USING(source_id) "
            "WHERE indicator_type=? AND indicator_value=? AND (expires_at=0 OR expires_at>?) "
            "ORDER BY confidence DESC, updated_at DESC LIMIT 10",
            (normalized[0], normalized[1], now),
        ).fetchall()
        return [dict(row) for row in rows]

    def source_status(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.conn.execute(
            "SELECT source_id,display_name,enabled,last_success,last_attempt,last_error,records_count,refresh_interval "
            "FROM intel_sources ORDER BY display_name"
        ).fetchall()]

    def stats(self) -> dict[str, int]:
        row = self.conn.execute(
            "SELECT COUNT(*) total, COUNT(DISTINCT indicator_value) unique_values, "
            "COUNT(DISTINCT source_id) sources FROM threat_indicators WHERE expires_at=0 OR expires_at>?",
            (int(time.time()),),
        ).fetchone()
        return dict(row)

    def due_sources(self) -> list[str]:
        now = int(time.time())
        return [r[0] for r in self.conn.execute(
            "SELECT source_id FROM intel_sources WHERE enabled=1 AND last_success < ?",
            (now - 60,),
        ).fetchall() if self._source_due(r[0], now)]

    def _source_due(self, source_id: str, now: int) -> bool:
        row = self.conn.execute("SELECT last_success,refresh_interval FROM intel_sources WHERE source_id=?", (source_id,)).fetchone()
        return bool(row and now - int(row["last_success"] or 0) >= int(row["refresh_interval"] or 3600))

    def mark_attempt(self, source_id: str):
        self.conn.execute("UPDATE intel_sources SET last_attempt=?,last_error='' WHERE source_id=?", (int(time.time()), source_id))
        self.conn.commit()

    def mark_error(self, source_id: str, error: str):
        self.conn.execute("UPDATE intel_sources SET last_attempt=?,last_error=? WHERE source_id=?",
                          (int(time.time()), str(error)[:240], source_id))
        self.conn.commit()

    def upsert_many(self, source_id: str, records: list[dict[str, Any]], ttl: int) -> int:
        now = int(time.time())
        inserted = 0
        with self.conn:
            self.conn.execute("DELETE FROM threat_indicators WHERE expires_at > 0 AND expires_at < ?", (now - 30 * 86400,))
            for item in records:
                normalized = normalize_indicator(item.get("type", ""), item.get("value", ""))
                if not normalized:
                    continue
                kind, value = normalized
                confidence = max(0, min(100, int(item.get("confidence", 70))))
                metadata = json.dumps(item.get("metadata", {}), ensure_ascii=False)[:4000]
                cur = self.conn.execute(
                    "INSERT INTO threat_indicators(indicator_type,indicator_value,source_id,threat_type,confidence,first_seen,last_seen,expires_at,reference,metadata_json,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(indicator_type,indicator_value,source_id) DO UPDATE SET "
                    "threat_type=excluded.threat_type,confidence=MAX(threat_indicators.confidence,excluded.confidence),"
                    "last_seen=excluded.last_seen,expires_at=excluded.expires_at,reference=excluded.reference,"
                    "metadata_json=excluded.metadata_json,updated_at=excluded.updated_at",
                    (kind, value, source_id, str(item.get("threat_type", ""))[:120], confidence,
                     str(item.get("first_seen", ""))[:64], str(item.get("last_seen", ""))[:64],
                     now + ttl if ttl else 0, str(item.get("reference", ""))[:500], metadata, now),
                )
                inserted += max(cur.rowcount, 0)
            self.conn.execute("UPDATE intel_sources SET last_success=?,last_attempt=?,last_error='',records_count=? WHERE source_id=?",
                              (now, now, len(records), source_id))
        return inserted


@dataclass
class FeedResult:
    source_id: str
    received: int
    stored: int
    status: str
    detail: str = ""


async def _read_limited(response: aiohttp.ClientResponse) -> bytes:
    if response.status != 200:
        raise RuntimeError(f"HTTP {response.status}")
    if response.content_length and response.content_length > MAX_FEED_BYTES:
        raise RuntimeError("feed_too_large")
    chunks, total = [], 0
    async for chunk in response.content.iter_chunked(65536):
        total += len(chunk)
        if total > MAX_FEED_BYTES:
            raise RuntimeError("feed_too_large")
        chunks.append(chunk)
    return b"".join(chunks)


async def sync_openphish(store: ThreatIntelStore, session: aiohttp.ClientSession) -> FeedResult:
    source = "openphish"
    store.mark_attempt(source)
    try:
        async with session.get("https://openphish.com/feed.txt", headers={"User-Agent": USER_AGENT}) as response:
            raw = await _read_limited(response)
        records = []
        for line in raw.decode("utf-8", "replace").splitlines():
            url = line.strip()
            if url and not url.startswith("#"):
                records.append({"type": "url", "value": url, "threat_type": "phishing", "confidence": 85,
                                "metadata": {"feed": "community"}})
        stored = store.upsert_many(source, records, ttl=48 * 3600)
        return FeedResult(source, len(records), stored, "ok")
    except Exception as exc:
        store.mark_error(source, type(exc).__name__ + ": " + str(exc))
        return FeedResult(source, 0, 0, "error", type(exc).__name__)


async def sync_urlhaus(store: ThreatIntelStore, session: aiohttp.ClientSession, auth_key: str) -> FeedResult:
    source = "urlhaus"
    if not auth_key:
        store.mark_error(source, "URLHAUS_AUTH_KEY not configured")
        return FeedResult(source, 0, 0, "not_configured", "нужен URLHAUS_AUTH_KEY")
    store.mark_attempt(source)
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
    try:
        async with session.get(url, headers={"User-Agent": USER_AGENT}) as response:
            raw = await _read_limited(response)
        records = []
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8", "replace")))
        for row in reader:
            value = row.get("url") or row.get("URL") or ""
            if value:
                records.append({"type": "url", "value": value, "threat_type": row.get("threat", "malware"),
                                "confidence": 95 if str(row.get("url_status", "")).lower() == "online" else 80,
                                "first_seen": row.get("dateadded", ""), "reference": row.get("urlhaus_link", ""),
                                "metadata": {"status": row.get("url_status", ""), "tags": row.get("tags", "")}})
        stored = store.upsert_many(source, records, ttl=7 * 86400)
        return FeedResult(source, len(records), stored, "ok")
    except Exception as exc:
        store.mark_error(source, type(exc).__name__ + ": " + str(exc))
        return FeedResult(source, 0, 0, "error", type(exc).__name__)


async def sync_threatfox(store: ThreatIntelStore, session: aiohttp.ClientSession, auth_key: str) -> FeedResult:
    source = "threatfox"
    if not auth_key:
        store.mark_error(source, "THREATFOX_AUTH_KEY not configured")
        return FeedResult(source, 0, 0, "not_configured", "нужен THREATFOX_AUTH_KEY")
    store.mark_attempt(source)
    try:
        headers = {"Auth-Key": auth_key, "User-Agent": USER_AGENT}
        async with session.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "get_iocs", "days": 3}, headers=headers) as response:
            raw = await _read_limited(response)
        payload = json.loads(raw.decode("utf-8", "replace"))
        if payload.get("query_status") not in {"ok", "no_result"}:
            raise RuntimeError("provider_status_" + str(payload.get("query_status", "unknown"))[:60])
        records = []
        for item in payload.get("data") or []:
            ioc_type = str(item.get("ioc_type", "")).lower()
            kind = "url" if "url" in ioc_type else "domain" if "domain" in ioc_type else "file_hash" if "hash" in ioc_type else "ip" if "ip" in ioc_type else ""
            if not kind:
                continue
            records.append({"type": kind, "value": item.get("ioc", ""), "threat_type": item.get("threat_type", "malicious"),
                            "confidence": item.get("confidence_level", 70), "first_seen": item.get("first_seen", ""),
                            "last_seen": item.get("last_seen", ""), "reference": item.get("reference", ""),
                            "metadata": {"malware": item.get("malware", ""), "tags": item.get("tags", [])}})
        stored = store.upsert_many(source, records, ttl=7 * 86400)
        return FeedResult(source, len(records), stored, "ok")
    except Exception as exc:
        store.mark_error(source, type(exc).__name__ + ": " + str(exc))
        return FeedResult(source, 0, 0, "error", type(exc).__name__)


async def sync_malwarebazaar(store: ThreatIntelStore, session: aiohttp.ClientSession, auth_key: str) -> FeedResult:
    source = "malwarebazaar"
    if not auth_key:
        store.mark_error(source, "MALWAREBAZAAR_AUTH_KEY not configured")
        return FeedResult(source, 0, 0, "not_configured", "нужен MALWAREBAZAAR_AUTH_KEY")
    store.mark_attempt(source)
    try:
        headers = {"Auth-Key": auth_key, "User-Agent": USER_AGENT}
        async with session.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_recent", "selector": "time"}, headers=headers) as response:
            raw = await _read_limited(response)
        payload = json.loads(raw.decode("utf-8", "replace"))
        status = payload.get("query_status")
        if status not in {"ok", "no_results"}:
            raise RuntimeError("provider_status_" + str(status or "unknown")[:60])
        records = []
        for item in payload.get("data") or []:
            meta = {"signature": item.get("signature", ""), "file_type": item.get("file_type", ""),
                    "file_name": item.get("file_name", ""), "reporter": item.get("reporter", "")}
            for field in ("sha256_hash", "sha1_hash", "md5_hash"):
                digest = item.get(field)
                if digest:
                    records.append({"type": "file_hash", "value": digest, "threat_type": "confirmed_malware",
                                    "confidence": 98, "first_seen": item.get("first_seen", ""),
                                    "reference": "https://bazaar.abuse.ch/", "metadata": meta})
        stored = store.upsert_many(source, records, ttl=30 * 86400)
        return FeedResult(source, len(records), stored, "ok")
    except Exception as exc:
        store.mark_error(source, type(exc).__name__ + ": " + str(exc))
        return FeedResult(source, 0, 0, "error", type(exc).__name__)


async def sync_enabled_sources(store: ThreatIntelStore, *, urlhaus_key: str = "", threatfox_key: str = "", malwarebazaar_key: str = "") -> list[FeedResult]:
    """Refresh configured feeds. OpenPhish Community is opt-in because its free tier is not licensed for business operations."""
    timeout = aiohttp.ClientTimeout(total=45, connect=10, sock_read=25)
    connector = aiohttp.TCPConnector(limit=5, ttl_dns_cache=300)
    async with aiohttp.ClientSession(timeout=timeout, connector=connector, trust_env=False) as session:
        openphish_enabled = os.getenv("OPENPHISH_COMMERCIAL_LICENSED", "false").strip().lower() in {"1", "true", "yes", "on"}
        if openphish_enabled:
            openphish_task = sync_openphish(store, session)
        else:
            openphish_task = asyncio.sleep(0, result=FeedResult(
                "openphish", 0, 0, "disabled",
                "OpenPhish Community Feed отключён: требуется подтверждённое разрешение для коммерческого использования."
            ))
        tasks = [openphish_task, sync_urlhaus(store, session, urlhaus_key),
                 sync_threatfox(store, session, threatfox_key),
                 sync_malwarebazaar(store, session, malwarebazaar_key)]
        return await asyncio.gather(*tasks)
