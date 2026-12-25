# -*- coding: utf-8 -*-
"""SQLite layer for SecPulse."""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from common import db_path, iso, load_sources, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS articles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id TEXT NOT NULL,
  source_name TEXT DEFAULT '',
  source_kind TEXT DEFAULT '',
  source_group TEXT DEFAULT '',
  title TEXT NOT NULL,
  title_zh TEXT DEFAULT '',
  url TEXT NOT NULL UNIQUE,
  published_at TEXT NOT NULL,
  fetched_at TEXT NOT NULL,
  summary TEXT DEFAULT '',
  summary_zh TEXT DEFAULT '',
  category TEXT DEFAULT 'news',
  severity TEXT DEFAULT 'info',
  cvss REAL,
  cve_ids TEXT DEFAULT '[]',
  affected TEXT DEFAULT '[]',
  ecosystems TEXT DEFAULT '[]',
  tags TEXT DEFAULT '[]',
  is_kev INTEGER DEFAULT 0,
  is_malicious INTEGER DEFAULT 0,
  weight REAL DEFAULT 20,
  hidden INTEGER DEFAULT 0,
  llm_status TEXT DEFAULT 'pending',
  llm_attempts INTEGER DEFAULT 0,
  llm_model TEXT DEFAULT '',
  llm_at TEXT DEFAULT '',
  llm_json TEXT DEFAULT '',
  raw_json TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_articles_pub ON articles(published_at);
CREATE INDEX IF NOT EXISTS idx_articles_cat ON articles(category);
CREATE INDEX IF NOT EXISTS idx_articles_sev ON articles(severity);
CREATE INDEX IF NOT EXISTS idx_articles_kev ON articles(is_kev);
CREATE INDEX IF NOT EXISTS idx_articles_llm ON articles(llm_status);
CREATE INDEX IF NOT EXISTS idx_articles_src ON articles(source_id);

CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  name TEXT,
  publisher TEXT DEFAULT '',
  group_name TEXT DEFAULT '',
  kind TEXT DEFAULT '',
  lang TEXT DEFAULT 'en',
  zone TEXT DEFAULT '',
  homepage TEXT DEFAULT '',
  url TEXT DEFAULT '',
  prefer TEXT DEFAULT 'proxy',
  refresh_minutes INTEGER DEFAULT 60,
  max_items INTEGER DEFAULT 40,
  enabled INTEGER DEFAULT 1,
  last_fetch_at TEXT DEFAULT '',
  last_ok_at TEXT DEFAULT '',
  last_status TEXT DEFAULT 'idle',
  last_error TEXT DEFAULT '',
  last_items INTEGER DEFAULT 0,
  last_new INTEGER DEFAULT 0,
  last_elapsed_ms INTEGER DEFAULT 0,
  total_items INTEGER DEFAULT 0,
  ok_count INTEGER DEFAULT 0,
  fail_count INTEGER DEFAULT 0,
  updated_at TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ingest_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  source_id TEXT NOT NULL,
  ok INTEGER DEFAULT 0,
  items INTEGER DEFAULT 0,
  new_items INTEGER DEFAULT 0,
  elapsed_ms INTEGER DEFAULT 0,
  error TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ingest_ts ON ingest_log(ts);

CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS translations (
  cache_key TEXT PRIMARY KEY,
  source_text TEXT,
  target TEXT,
  translated TEXT,
  provider TEXT,
  created_at TEXT
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path()), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
        sync_sources(conn)
    finally:
        conn.close()


def sync_sources(conn: sqlite3.Connection) -> None:
    srcs = load_sources()
    for s in srcs:
        conn.execute(
            """INSERT INTO sources(id,name,publisher,group_name,kind,lang,zone,homepage,url,prefer,refresh_minutes,max_items,enabled,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
                 name=excluded.name, publisher=excluded.publisher, group_name=excluded.group_name, kind=excluded.kind,
                 lang=excluded.lang, zone=excluded.zone, homepage=excluded.homepage, url=excluded.url, prefer=excluded.prefer,
                 refresh_minutes=excluded.refresh_minutes, max_items=excluded.max_items, enabled=excluded.enabled, updated_at=excluded.updated_at""",
            (s["id"], s.get("name", s["id"]), s.get("publisher", ""), s.get("group", ""), s.get("kind", "rss"),
             s.get("lang", "en"), s.get("zone", ""), s.get("homepage", ""), s.get("url", ""), s.get("prefer", "proxy"),
             int(s.get("refresh_minutes", 60)), int(s.get("max_items", 40)), 1 if s.get("enabled", True) else 0, iso()),
        )
    # remove sources deleted from config
    ids = [s["id"] for s in srcs]
    if ids:
        ph = ",".join("?" * len(ids))
        conn.execute(f"DELETE FROM sources WHERE id NOT IN ({ph})", ids)
    conn.commit()


def kv_get(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row["value"])
    except Exception:
        return default


def kv_set(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO kv(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, json.dumps(value, ensure_ascii=False), iso(utcnow())),
    )
    conn.commit()
