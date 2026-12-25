# -*- coding: utf-8 -*-
"""Daily briefing builder + local small-model executive summary (cached in SQLite kv)."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from common import iso, iso_ago, settings, utcnow
from db import kv_get, kv_set
from lexicon import CATEGORIES, CATEGORY_ORDER
from llm import LLMClient, BRIEF_SCHEMA, BRIEF_SYSTEM
from queries import WINDOW_HOURS, article_dict, parse_window, pulse_payload

LOCAL_TZ = timezone(timedelta(hours=8))


def _rows(conn, hours: float):
    now = utcnow()
    start = now - timedelta(hours=hours)
    return conn.execute(
        "SELECT * FROM articles WHERE hidden=0 AND published_at >= ? AND published_at <= ?",
        (iso(start), iso(now + timedelta(hours=2))),
    ).fetchall()


def build_briefing(conn, window: str = "24h") -> dict:
    window = parse_window(window)
    hours = WINDOW_HOURS[window]
    now = utcnow()
    local_now = now.astimezone(LOCAL_TZ)
    pulse = pulse_payload(conn, window)
    rows = _rows(conn, hours)

    by_cat: dict[str, list] = {c: [] for c in CATEGORY_ORDER}
    for r in rows:
        by_cat.setdefault(r["category"], []).append(r)

    def _rank_key(r):
        return ((r["weight"] or 0.0), r["published_at"])

    sections = []
    for cid in CATEGORY_ORDER:
        items = sorted(by_cat.get(cid, []), key=_rank_key, reverse=True)
        picked = []
        per_src: Counter = Counter()
        for r in items:
            sid = r["source_id"]
            if per_src[sid] >= 2:
                continue
            picked.append(article_dict(r))
            per_src[sid] += 1
            if len(picked) >= 7:
                break
        sections.append({"id": cid, "label": CATEGORIES[cid]["label"], "color": CATEGORIES[cid]["color"],
                         "desc": CATEGORIES[cid]["desc"], "count": len(items), "items": picked})

    top_all = sorted(rows, key=_rank_key, reverse=True)
    top_items = []
    per_src = Counter()
    for r in top_all:
        if per_src[r["source_id"]] >= 2:
            continue
        top_items.append(article_dict(r))
        per_src[r["source_id"]] += 1
        if len(top_items) >= 14:
            break
    kev_all = conn.execute("SELECT * FROM articles WHERE is_kev=1 ORDER BY published_at DESC LIMIT 10").fetchall()
    mal_all = conn.execute(
        "SELECT * FROM articles WHERE hidden=0 AND (is_malicious=1 OR category='malicious') ORDER BY weight DESC, published_at DESC LIMIT 8"
    ).fetchall()

    return {
        "ok": True,
        "window": window,
        "hours": hours,
        "date": local_now.strftime("%Y-%m-%d"),
        "date_cn": local_now.strftime("%Y年%m月%d日"),
        "weekday_cn": "一二三四五六日"[local_now.isoweekday() - 1],
        "generated_at": iso(now),
        "total": pulse["total"],
        "prev_total": pulse["prev_total"],
        "delta_pct": pulse["delta_pct"],
        "stats": {
            "total": pulse["total"], "delta_pct": pulse["delta_pct"],
            "critical_high": pulse["stats"]["critical_high"],
            "kev_in_window": pulse["stats"]["kev_in_window"],
            "malicious": pulse["stats"]["malicious"],
            "categories": pulse["categories"],
            "coverage": pulse["coverage"],
            "ecosystems": pulse["ecosystems"][:8],
            "entities": pulse["entities"][:10],
            "rising": pulse["rising"][:8],
        },
        "sections": sections,
        "top_items": top_items,
        "kev_latest": [article_dict(r) for r in kev_all],
        "malicious": [article_dict(r) for r in mal_all],
        "ai_key": local_now.strftime("%Y-%m-%d") + "|" + window,
    }


def _build_ai_prompt(briefing: dict) -> str:
    lines = []
    for cat in briefing["sections"]:
        if not cat["items"]:
            continue
        lines.append(f"【{cat['label']}】{cat['count']} 条")
        for it in cat["items"][:5]:
            t = it["title_zh"] or it["title"]
            extra = []
            if it["is_kev"]:
                extra.append("KEV在野利用")
            if it["cvss"]:
                extra.append(f"CVSS {it['cvss']}")
            if it["affected"]:
                extra.append("影响:" + "/".join(it["affected"][:3]))
            lines.append(f"- [{it['severity_label']}{'·' + '/'.join(extra) if extra else ''}] {t}（{it['source_name']}）")
    eco = "、".join(f"{e['name']}×{e['count']}" for e in briefing["stats"]["ecosystems"][:6])
    kev = "；".join((k["title_zh"] or k["title"])[:70] for k in briefing["kev_latest"][:5])
    prompt = (
        f"/no_think 日期：{briefing['date_cn']}（星期{briefing['weekday_cn']}），统计窗口：过去 {briefing['hours']} 小时，"
        f"共收录 {briefing['total']} 条开源安全情报（较上一时段 {briefing['delta_pct']:+.1f}%），"
        f"其中高危/严重 {briefing['stats']['critical_high']} 条，在野利用(KEV) {briefing['stats']['kev_in_window']} 条，"
        f"恶意包/供应链 {briefing['stats']['malicious']} 条。\n"
        f"热门生态：{eco or '无'}。\n"
        f"最新 KEV 条目：{kev or '无'}。\n\n"
        "以下是按类别整理的候选条目：\n" + "\n".join(lines) + "\n\n"
        f"请输出严格 JSON，结构：{BRIEF_SCHEMA}"
    )
    return prompt


def _parse_ai(data) -> dict:
    if not isinstance(data, dict):
        return {"lead": "", "bullets": [], "watch": [], "focus": []}
    return {
        "lead": str(data.get("lead") or "")[:160],
        "bullets": [str(x)[:320] for x in (data.get("bullets") or [])][:8],
        "watch": [str(x)[:220] for x in (data.get("watch") or [])][:4],
        "focus": [str(x)[:60] for x in (data.get("focus") or [])][:6],
    }


def ai_briefing(conn, window: str = "24h", force: bool = False) -> dict:
    briefing = build_briefing(conn, window)
    key = briefing["ai_key"]
    store = kv_get(conn, "briefing_ai", {}) or {}
    cached = store.get(key)
    if cached and not force:
        return {"ok": True, "cached": True, "key": key, **cached}
    client = LLMClient()
    prompt = _build_ai_prompt(briefing)
    res = client.generate_json(prompt, system=BRIEF_SYSTEM, num_predict=900, timeout=180)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error") or "local model failed", "key": key}
    parsed = _parse_ai(res.get("data"))
    if not parsed["lead"] and not parsed["bullets"]:
        return {"ok": False, "error": "local model returned empty briefing", "key": key}
    entry = {"text": parsed, "model": res.get("model", ""), "created_at": iso(), "elapsed_ms": res.get("elapsed_ms", 0),
             "briefing_at": briefing["generated_at"]}
    store[key] = entry
    if len(store) > 60:
        for k in sorted(store.keys())[:-40]:
            store.pop(k, None)
    kv_set(conn, "briefing_ai", store)
    return {"ok": True, "cached": False, "key": key, **entry}
