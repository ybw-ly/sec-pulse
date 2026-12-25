# -*- coding: utf-8 -*-
"""Shared helpers for SecPulse: config, time, text, HTTP (proxy aware)."""
from __future__ import annotations

import gzip
import hashlib
import html
import json
import logging
import re
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
DATA_DIR = ROOT / "data"
WEB_DIR = ROOT / "web"
DATA_DIR.mkdir(parents=True, exist_ok=True)

_SETTINGS_CACHE: dict[str, Any] | None = None
_SETTINGS_MTIME = 0.0
_SOURCES_CACHE: list[dict[str, Any]] | None = None
_SOURCES_MTIME = 0.0


def settings(reload: bool = False) -> dict[str, Any]:
    global _SETTINGS_CACHE, _SETTINGS_MTIME
    p = CONFIG_DIR / "settings.json"
    try:
        mt = p.stat().st_mtime
    except OSError:
        mt = 0.0
    if reload or _SETTINGS_CACHE is None or mt != _SETTINGS_MTIME:
        with open(p, encoding="utf-8") as fh:
            _SETTINGS_CACHE = json.load(fh)
        _SETTINGS_MTIME = mt
    return _SETTINGS_CACHE


def load_sources(reload: bool = False) -> list[dict[str, Any]]:
    global _SOURCES_CACHE, _SOURCES_MTIME
    p = CONFIG_DIR / "sources.json"
    try:
        mt = p.stat().st_mtime
    except OSError:
        mt = 0.0
    if reload or _SOURCES_CACHE is None or mt != _SOURCES_MTIME:
        with open(p, encoding="utf-8") as fh:
            _SOURCES_CACHE = json.load(fh)["sources"]
        _SOURCES_MTIME = mt
    return _SOURCES_CACHE


def db_path() -> Path:
    p = Path(settings().get("db_path", "data/secpulse.db"))
    if not p.is_absolute():
        p = ROOT / p
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def setup_logging(name: str = "secpulse") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fh = logging.FileHandler(DATA_DIR / "server.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(fh)
        sh = logging.StreamHandler()
        sh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(sh)
    return logger


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    dt = dt or utcnow()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_ago(seconds: float = 0, hours: float = 0, days: float = 0) -> str:
    return iso(utcnow() - timedelta(seconds=seconds, hours=hours, days=days))


def parse_date(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except Exception:
            return None
    s = str(value).strip()
    if not s:
        return None
    try:
        d = parsedate_to_datetime(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except Exception:
        pass
    s2 = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        d = datetime.fromisoformat(s2)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M", "%Y%m%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except Exception:
            continue
    m = re.search(r"(\d{4})[-/年](\d{1,2})[-/月](\d{1,2})", s)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
        except Exception:
            return None
    return None


_WS_RE = re.compile(r"\s+")
_TAG_RE = re.compile(r"<[^>]+>")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_html(text: Any) -> str:
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</li>|</tr>|</h\d>", " ", s)
    s = _TAG_RE.sub(" ", s)
    s = html.unescape(s)
    s = s.replace("\u00a0", " ").replace("\u3000", " ")
    s = _CTRL_RE.sub("", s)
    return _WS_RE.sub(" ", s).strip()


def clean_text(value: Any, limit: int = 700) -> str:
    s = strip_html(value)
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    return s


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "ignore")).hexdigest()


def safe_url(url: Any) -> str:
    u = str(url or "").strip()
    if u.startswith("//"):
        u = "https:" + u
    if not re.match(r"^https?://", u, re.I):
        return ""
    return u[:900]


def decode_body(raw: bytes, enc: str = "") -> bytes:
    enc = (enc or "").lower()
    if raw[:2] == b"\x1f\x8b" or "gzip" in enc:
        try:
            return gzip.decompress(raw)
        except Exception:
            pass
    if "deflate" in enc or raw[:1] == b"\x78":
        try:
            return zlib.decompress(raw)
        except Exception:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                pass
    return raw


def http_fetch(url: str, use_proxy: bool = True, timeout: float | None = None,
               method: str = "GET", data: bytes | None = None,
               headers: dict[str, str] | None = None, max_bytes: int = 8_000_000) -> tuple[int, bytes, str]:
    """Fetch a URL. Returns (status, decoded bytes, content-type). Raises on failure."""
    cfg = settings()
    timeout = float(timeout if timeout is not None else cfg.get("fetch_timeout", 25))
    proxy = cfg.get("proxy", "") if use_proxy else ""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))
    h = {
        "User-Agent": cfg.get("user_agent", "Mozilla/5.0 SecPulse/1.0"),
        "Accept": "application/rss+xml, application/atom+xml, application/json, text/xml, application/xml, */*",
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8",
    }
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h, method=method, data=data)
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes)
        status = resp.status
        ctype = resp.headers.get("Content-Type", "")
        raw = decode_body(raw, resp.headers.get("Content-Encoding", ""))
    return status, raw, ctype
