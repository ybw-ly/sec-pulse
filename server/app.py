#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""开源安全脉冲 · OSS Security Pulse — local open-source security intel aggregation site.

Stdlib only: one Python process + SQLite + static frontend + local Ollama small model.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import briefing as briefing_mod  # noqa: E402
import db as db_mod  # noqa: E402
import ingest  # noqa: E402
import queries  # noqa: E402
from common import DATA_DIR, ROOT, WEB_DIR, iso, load_sources, settings, setup_logging, sha1, utcnow  # noqa: E402
from llm import LLMClient, enrich_article, pending_count  # noqa: E402

SERVICE = "sec-pulse"
VERSION = "1.0.0"
START_TIME = time.time()
LOG = setup_logging("server")

STOP = threading.Event()
_LLM_STATE = {"running": False, "last_tick": "", "last_item_id": 0, "last_error": "", "cycle_done": 0}
_LLM_LOCK = threading.Lock()
_LLM_STATUS_CACHE = {"ts": 0.0, "data": None}
_FAST_TR_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")


def _fast_http_get(url: str, timeout: float, use_proxy: bool = True) -> str:
    proxy = str(settings().get("proxy") or "").strip() if use_proxy else ""
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, headers={"User-Agent": _FAST_TR_UA, "Accept": "application/json,text/plain,*/*"})
    with opener.open(req, timeout=timeout) as r:
        raw = r.read(500_000)
        if "gzip" in (r.headers.get("Content-Encoding") or "").lower():
            raw = gzip.decompress(raw)
        return raw.decode("utf-8", "replace")


def _fast_translate(text: str, target: str) -> dict:
    """自动翻译：只走本机 Ollama（qwen3:14b，think=false），不调用任何外网翻译接口。"""
    text = (text or "").strip()[:1200]
    if not text:
        return {"ok": False, "error": "empty"}
    tgt = target or "zh-CN"
    try:
        client = LLMClient()
        res = client.translate_text(text, tgt)
        if res.get("ok") and res.get("translated"):
            return {"ok": True, "translated": res["translated"], "provider": "ollama:" + str(res.get("model") or ""),
                    "model": str(res.get("model") or ""), "elapsed_ms": res.get("elapsed_ms", 0)}
        LOG.warning("local ollama translate failed: %s", str(res.get("error") or "")[:120])
    except Exception as e:  # noqa: BLE001
        LOG.warning("local ollama translate failed: %s", str(e)[:100])
    return {"ok": False, "error": "translate failed"}

MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".map": "application/json",
}

PUBLIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/radar.html": "radar.html",
    "/briefing.html": "briefing.html",
    "/sources.html": "sources.html",
    "/styles.css": "styles.css",
    "/ui.js": "ui.js",
    "/share-card.js": "share-card.js",
    "/app.js": "app.js",
    "/radar.js": "radar.js",
    "/briefing.js": "briefing.js",
    "/sources.js": "sources.js",
    "/favicon.svg": "favicon.svg",
}


# ---------------------------------------------------------------------------
# background loops
# ---------------------------------------------------------------------------
def scheduler_loop():
    cfg = settings()
    interval = int(cfg.get("dispatch_interval_sec", 45))
    LOG.info("scheduler loop started (interval=%ss)", interval)
    while not STOP.is_set():
        try:
            conn = db_mod.connect()
            try:
                due = ingest.due_sources(conn)
            finally:
                conn.close()
            if due and not ingest.refresh_state().get("running"):
                ids = [s["id"] for s in due]
                LOG.info("scheduler: refreshing %d due sources: %s", len(ids), ",".join(ids[:8]))
                ingest.trigger_refresh_async(ids)
        except Exception as e:  # noqa: BLE001
            LOG.warning("scheduler tick error: %s", str(e)[:200])
        STOP.wait(interval)


def _llm_tick(client: LLMClient) -> int:
    cfg = settings().get("llm", {})
    if not client.enabled:
        return 0
    conn = db_mod.connect()
    try:
        rows = conn.execute(
            "SELECT * FROM articles WHERE llm_status IN ('pending','retry') AND llm_attempts < 2 "
            "ORDER BY is_kev DESC, weight DESC, published_at DESC LIMIT ?",
            (int(cfg.get("batch_per_cycle", 48)),),
        ).fetchall()
        if not rows:
            return 0
        done = 0
        interval = float(cfg.get("interval_sec", 2))
        for row in rows:
            if STOP.is_set():
                break
            r = enrich_article(conn, row, client)
            done += 1
            _LLM_STATE["last_item_id"] = int(row["id"])
            _LLM_STATE["last_tick"] = iso()
            if not r.get("ok"):
                _LLM_STATE["last_error"] = str(r.get("error", ""))[:200]
                LOG.warning("llm enrich failed id=%s: %s", row["id"], r.get("error"))
            if done % 8 == 0:
                try:
                    db_mod.kv_set(conn, "llm_state", dict(_LLM_STATE))
                except Exception:
                    pass
            if interval > 0:
                STOP.wait(interval)
        _LLM_STATE["cycle_done"] = _LLM_STATE.get("cycle_done", 0) + done
        try:
            db_mod.kv_set(conn, "llm_state", dict(_LLM_STATE))
        except Exception:
            pass
        return done
    finally:
        conn.close()


def llm_worker_loop():
    client = LLMClient()
    LOG.info("llm worker loop started (enabled=%s model=%s)", client.enabled, client.model)
    while not STOP.is_set():
        try:
            _LLM_STATE["running"] = True
            n = _llm_tick(client)
            _LLM_STATE["running"] = False
            if n == 0:
                STOP.wait(5)
            else:
                STOP.wait(1)
        except Exception as e:  # noqa: BLE001
            _LLM_STATE["running"] = False
            _LLM_STATE["last_error"] = f"{type(e).__name__}: {str(e)[:180]}"
            LOG.warning("llm worker error: %s", _LLM_STATE["last_error"])
            STOP.wait(10)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------
def llm_status_cached(force: bool = False) -> dict:
    now = time.time()
    if not force and _LLM_STATUS_CACHE["data"] is not None and now - _LLM_STATUS_CACHE["ts"] < 10:
        return _LLM_STATUS_CACHE["data"]
    client = LLMClient()
    st = client.status()
    conn = db_mod.connect()
    try:
        q = pending_count(conn)
    finally:
        conn.close()
    st["queue"] = q
    st["worker"] = dict(_LLM_STATE)
    _LLM_STATUS_CACHE["ts"] = now
    _LLM_STATUS_CACHE["data"] = st
    return st


class Handler(BaseHTTPRequestHandler):
    server_version = "SecPulse/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quieter access log
        LOG.info("%s %s", self.address_string(), fmt % args)

    def _send(self, status: int, body: bytes, ctype: str, cache: str = "no-store"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data, status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _read_json_body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0 or n > 1_000_000:
            return {}
        raw = self.rfile.read(n)
        try:
            js = json.loads(raw.decode("utf-8", "replace"))
            return js if isinstance(js, dict) else {}
        except Exception:
            return {}

    def _static(self, rel: str):
        p = (WEB_DIR / rel).resolve()
        if not str(p).startswith(str(WEB_DIR.resolve())) or not p.is_file():
            self._json({"ok": False, "error": "not found"}, 404)
            return
        ext = p.suffix.lower()
        data = p.read_bytes()
        self._send(200, data, MIME.get(ext, "application/octet-stream"))

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def q(name: str, default: str = "") -> str:
            v = qs.get(name)
            return v[0] if v else default

        try:
            if path in PUBLIC_FILES:
                self._static(PUBLIC_FILES[path])
                return
            if path == "/favicon.ico":
                self._static("favicon.svg")
                return
            if path.startswith("/api/"):
                self._handle_api_get(path, q)
                return
            self._json({"ok": False, "error": "not found"}, 404)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass  # client closed connection early (browser navigation/abort) — noise, not a service fault
        except Exception as e:  # noqa: BLE001
            LOG.exception("GET %s failed", self.path)
            try:
                self._json({"ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}, 500)
            except Exception:
                pass

    def _handle_api_get(self, path: str, q):
        conn = db_mod.connect()
        try:
            if path == "/api/health":
                counts = conn.execute("SELECT COUNT(*) c FROM articles").fetchone()["c"]
                self._json({
                    "ok": True, "service": SERVICE, "version": VERSION, "time": iso(),
                    "uptime_sec": round(time.time() - START_TIME, 1), "articles": counts,
                    "sources": conn.execute("SELECT COUNT(*) c FROM sources WHERE enabled=1").fetchone()["c"],
                    "refresh": ingest.refresh_state(),
                })
                return
            if path == "/api/stats":
                self._json(queries.pulse_payload(conn, q("window", "24h")))
                return
            if path == "/api/articles":
                params = {
                    "window": q("window", "24h"), "category": q("category"), "severity": q("severity"),
                    "ecosystem": q("ecosystem"), "source": q("source"), "group": q("group"),
                    "kev": q("kev"), "malicious": q("malicious"), "cve": q("cve"), "q": q("q"),
                    "sort": q("sort", "hot"), "limit": q("limit", "30"), "offset": q("offset", "0"),
                }
                self._json(queries.articles_query(conn, params))
                return
            if path == "/api/article":
                try:
                    aid = int(q("id", "0"))
                except Exception:
                    aid = 0
                d = queries.article_detail(conn, aid)
                if not d:
                    self._json({"ok": False, "error": "article not found"}, 404)
                else:
                    self._json({"ok": True, "article": d})
                return
            if path.startswith("/api/articles/"):
                try:
                    aid = int(path.rsplit("/", 1)[-1])
                except Exception:
                    aid = 0
                d = queries.article_detail(conn, aid)
                if not d:
                    self._json({"ok": False, "error": "article not found"}, 404)
                else:
                    self._json({"ok": True, "article": d})
                return
            if path == "/api/sources":
                self._json(queries.sources_payload(conn))
                return
            if path == "/api/radar":
                self._json(queries.radar_payload(conn))
                return
            if path == "/api/briefing":
                self._json(briefing_mod.build_briefing(conn, q("window", "24h")))
                return
            if path == "/api/briefing/ai":
                res = briefing_mod.ai_briefing(conn, q("window", "24h"), force=False)
                self._json(res, 200 if res.get("ok") else 503)
                return
            if path == "/api/llm/status":
                self._json({"ok": True, **llm_status_cached(force=True)})
                return
            if path == "/api/refresh/status":
                self._json({"ok": True, "state": ingest.refresh_state(), "last": db_mod.kv_get(conn, "last_refresh")})
                return
            if path == "/api/background":
                try:
                    aid = int(q("id", "0"))
                except Exception:
                    aid = 0
                if not aid:
                    self._json({"ok": False, "error": "id is required"}, 400)
                    return
                row = conn.execute(
                    "SELECT id,title,title_zh,summary,summary_zh,source_name,published_at FROM articles WHERE id=?",
                    (aid,),
                ).fetchone()
                if not row:
                    self._json({"ok": False, "error": "article not found"}, 404)
                    return
                import ollama_bg
                material = (
                    f"标题：{(row['title_zh'] or row['title'] or '').strip()}\n来源：{row['source_name'] or ''}\n"
                    f"发布时间：{row['published_at'] or ''}\n摘要：{((row['summary_zh'] or row['summary'] or '').strip())[:1600]}"
                )
                res = ollama_bg.background_for(conn, f"sec:{aid}", material, kind="开源安全情报")
                if res.get("ok"):
                    res["id"] = aid
                self._json(res, 200 if res.get("ok") else 503)
                return
            self._json({"ok": False, "error": "unknown api endpoint"}, 404)
        finally:
            conn.close()

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def q(name: str, default: str = "") -> str:
            v = qs.get(name)
            return v[0] if v else default

        try:
            body = self._read_json_body()
            if path == "/api/refresh":
                ids = body.get("sources") if isinstance(body.get("sources"), list) else None
                started = ingest.trigger_refresh_async(ids)
                self._json({"ok": True, "started": started, "state": ingest.refresh_state()})
                return
            if path == "/api/briefing/ai":
                window = q("window", body.get("window") or "24h")
                force = q("force", "1") not in ("0", "false", "no")
                conn = db_mod.connect()
                try:
                    res = briefing_mod.ai_briefing(conn, window, force=force)
                finally:
                    conn.close()
                self._json(res, 200 if res.get("ok") else 503)
                return
            if path == "/api/translate":
                text = str(body.get("text") or q("text") or "").strip()
                if not text:
                    self._json({"ok": False, "error": "empty text"}, 400)
                    return
                target = str(body.get("target") or "zh-CN")
                conn = db_mod.connect()
                try:
                    key = sha1(target + "|" + text)
                    row = conn.execute("SELECT translated, provider FROM translations WHERE cache_key=?", (key,)).fetchone()
                    if row and row["translated"]:
                        self._json({"ok": True, "translated": row["translated"], "provider": row["provider"], "cached": True})
                        return
                    t0 = time.time()
                    res = _fast_translate(text, target)
                    if res.get("ok"):
                        prov = str(res.get("provider") or "unknown")
                        conn.execute(
                            "INSERT OR REPLACE INTO translations(cache_key,source_text,target,translated,provider,created_at) VALUES(?,?,?,?,?,?)",
                            (key, text[:600], target, res["translated"], prov, iso()),
                        )
                        conn.commit()
                        self._json({"ok": True, "translated": res["translated"], "provider": prov,
                                    "cached": False, "elapsed_ms": res.get("elapsed_ms") or int((time.time() - t0) * 1000)})
                    else:
                        self._json({"ok": False, "error": res.get("error", "translate failed")}, 503)
                finally:
                    conn.close()
                return
            self._json({"ok": False, "error": "unknown api endpoint"}, 404)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass  # client closed connection early — noise, not a service fault
        except Exception as e:  # noqa: BLE001
            LOG.exception("POST %s failed", self.path)
            try:
                self._json({"ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}, 500)
            except Exception:
                pass

    def do_HEAD(self):  # noqa: N802
        self.do_GET()


def main():
    db_mod.init_db()
    cfg = settings()
    host = os.environ.get("SECPULSE_HOST", cfg.get("host", "127.0.0.1"))
    port = int(os.environ.get("SECPULSE_PORT", cfg.get("port", 8779)))
    if cfg.get("scheduler", True):
        threading.Thread(target=scheduler_loop, daemon=True, name="scheduler").start()
        threading.Thread(target=llm_worker_loop, daemon=True, name="llm-worker").start()
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    LOG.info("%s v%s listening on http://%s:%d", SERVICE, VERSION, host, port)
    print(f"{SERVICE} v{VERSION} listening on http://{host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        STOP.set()
        httpd.server_close()


if __name__ == "__main__":
    main()
