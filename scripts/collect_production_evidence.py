# -*- coding: utf-8 -*-
"""Collect reproducible production evidence for SecPulse into docs/PRODUCTION-EVIDENCE.json."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "secpulse.db"


def http_json(url: str):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=8) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def main():
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    total = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
    kev_total = conn.execute("SELECT COUNT(*) FROM articles WHERE is_kev=1").fetchone()[0]
    llm = dict(conn.execute("SELECT llm_status, COUNT(*) FROM articles GROUP BY llm_status").fetchall())
    by_source = [{"source_id": r["source_id"], "source_name": r["source_name"], "count": r["c"],
                  "latest": r["latest"]} for r in conn.execute(
        "SELECT source_id, source_name, COUNT(*) c, MAX(published_at) latest FROM articles GROUP BY source_id ORDER BY c DESC").fetchall()]
    cat = dict(conn.execute("SELECT category, COUNT(*) FROM articles GROUP BY category").fetchall())
    last_refresh = conn.execute("SELECT value FROM kv WHERE key='last_refresh'").fetchone()
    db_size = DB.stat().st_size
    conn.close()
    try:
        health = http_json("http://127.0.0.1:8779/api/health")
        stats7 = http_json("http://127.0.0.1:8779/api/stats?window=7d")
        sources = http_json("http://127.0.0.1:8779/api/sources")
        llm_status = http_json("http://127.0.0.1:8779/api/llm/status")
    except Exception as e:  # noqa: BLE001
        health = {"error": str(e)}
        stats7 = sources = llm_status = {}
    probe = json.loads((ROOT / "docs" / "probe_final.json").read_text(encoding="utf-8")) if (ROOT / "docs" / "probe_final.json").exists() else {}
    e2e = json.loads((ROOT / "docs" / "browser_test_results.json").read_text(encoding="utf-8")) if (ROOT / "docs" / "browser_test_results.json").exists() else {}
    s4 = json.loads((ROOT / "docs" / "s4_eval.json").read_text(encoding="utf-8")) if (ROOT / "docs" / "s4_eval.json").exists() else {}

    settings = json.loads((ROOT / "config" / "settings.json").read_text(encoding="utf-8"))
    sources_cfg = json.loads((ROOT / "config" / "sources.json").read_text(encoding="utf-8"))["sources"]
    doc = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "service": "sec-pulse",
        "version": "1.0.0",
        "host": settings.get("host"), "port": settings.get("port"),
        "pid": (health or {}).get("pid"),
        "health": health,
        "axes": {
            "T1-T6_情报采集与展示": {
                "incumbent": "无现役同题材站（新建项目；相邻基线 global-news-timeline:8765 为全球新闻时间线）",
                "production_workflows": ["config/sources.json: %d enabled / %d total" % (sum(1 for s in sources_cfg if s.get("enabled", True)), len(sources_cfg)),
                                          "config/settings.json: port=%s scheduler=%s dispatch_interval_sec=%s" % (settings.get("port"), settings.get("scheduler"), settings.get("dispatch_interval_sec"))],
                "production_scripts": ["server/app.py", "server/ingest.py", "server/classify.py", "server/queries.py", "server/briefing.py", "server/llm.py", "run.bat"],
                "running_processes": ["pythonw.exe -X utf8 <WORKSPACE>\\agentworkplace3\\sec-pulse\\server\\app.py (port %s)" % settings.get("port")],
                "output_dirs": {"<WORKSPACE>\\agentworkplace3\\sec-pulse\\data\\secpulse.db": "size=%d bytes, articles=%d" % (db_size, total)},
                "candidate_refs_in_prod": len(sources_cfg),
                "candidate_output_count": total,
            },
            "T7_本地小模型": {
                "incumbent": "Ollama qwen3:14b（本地）",
                "production_workflows": ["server/llm.py: model=%s, think=%s, format=json, num_predict=%s" % (settings["llm"]["model"], settings["llm"].get("think"), settings["llm"].get("num_predict"))],
                "production_scripts": ["server/llm.py", "server/briefing.py"],
                "running_processes": ["Ollama http://127.0.0.1:11434"],
                "output_dirs": {"articles.llm_json": "done=%d pending/retry=%d failed=%d skipped=%d" % (llm.get("done", 0), llm.get("pending", 0) + llm.get("retry", 0), llm.get("failed", 0), llm.get("skipped", 0))},
                "candidate_refs_in_prod": 1,
                "candidate_output_count": llm.get("done", 0),
            },
        },
        "db_counts": {
            "total_articles": total, "kev_total": kev_total, "llm_status": llm, "categories": cat,
            "window_24h": (stats7 or {}).get("total"), "window_7d": (stats7 or {}).get("total"),
            "by_source": by_source,
        },
        "probe": {"total": probe.get("total"), "ok": probe.get("ok"), "elapsed_sec": probe.get("elapsed_sec")},
        "browser_e2e": {"passed": e2e.get("passed"), "total": e2e.get("total"), "elapsed_sec": e2e.get("elapsed_sec"), "time": e2e.get("time")},
        "s4_eval": {k: v for k, v in (s4.get("enriched_sample") or {}).items() if k in ("n", "valid_schema_rate", "category_changed_rate", "severity_changed_rate", "en_title_rate", "en_summary_rate")},
        "llm": {k: llm_status.get(k) for k in ("ok", "enabled", "provider", "model", "available", "online", "queue")} if isinstance(llm_status, dict) else {},
        "sources_summary": (sources or {}).get("summary"),
        "last_refresh": last_refresh["value"][:600] if last_refresh else "",
    }
    out = ROOT / "docs" / "PRODUCTION-EVIDENCE.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"out": str(out), "total": total, "kev": kev_total, "llm": llm, "probe": doc["probe"], "e2e": doc["browser_e2e"], "s4": doc["s4_eval"], "sources": doc["sources_summary"]}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
