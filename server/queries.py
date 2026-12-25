# -*- coding: utf-8 -*-
"""Read queries & payload builders for the API."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from common import iso, iso_ago, utcnow
from lexicon import CATEGORIES, CATEGORY_ORDER, SEVERITIES, SEVERITY_ORDER

WINDOW_HOURS = {"24h": 24, "48h": 48, "3d": 72, "7d": 168, "30d": 720}
DEFAULT_WINDOW = "24h"

GROUP_LABELS = {
    "advisory": "漏洞公告",
    "supply": "供应链/生态",
    "research": "研究分析",
    "media": "安全媒体",
    "cn": "中文社区",
}


def parse_window(value: Any) -> str:
    v = str(value or "").strip().lower()
    return v if v in WINDOW_HOURS else DEFAULT_WINDOW


def _loads(raw: Any) -> list:
    try:
        v = json.loads(raw or "[]")
        return v if isinstance(v, list) else []
    except Exception:
        return []


def article_dict(row: sqlite3.Row) -> dict[str, Any]:
    cat = row["category"] or "news"
    sev = row["severity"] or "info"
    return {
        "id": row["id"],
        "source_id": row["source_id"],
        "source_name": row["source_name"],
        "source_kind": row["source_kind"],
        "source_group": row["source_group"],
        "title": row["title"],
        "title_zh": row["title_zh"] or "",
        "url": row["url"],
        "published_at": row["published_at"],
        "fetched_at": row["fetched_at"],
        "summary": row["summary"] or "",
        "summary_zh": row["summary_zh"] or "",
        "category": cat,
        "category_label": CATEGORIES.get(cat, {}).get("label", cat),
        "category_color": CATEGORIES.get(cat, {}).get("color", "#94a3b8"),
        "severity": sev,
        "severity_label": SEVERITIES.get(sev, {}).get("label", sev),
        "severity_color": SEVERITIES.get(sev, {}).get("color", "#94a3b8"),
        "cvss": row["cvss"],
        "cve_ids": _loads(row["cve_ids"]),
        "affected": _loads(row["affected"]),
        "ecosystems": _loads(row["ecosystems"]),
        "tags": _loads(row["tags"]),
        "is_kev": bool(row["is_kev"]),
        "is_malicious": bool(row["is_malicious"]),
        "weight": row["weight"],
        "llm_status": row["llm_status"],
        "llm_model": row["llm_model"] or "",
        "llm_at": row["llm_at"] or "",
    }


def _window_rows(conn, hours: float, end_offset_hours: float = 0) -> list[sqlite3.Row]:
    end = utcnow() - timedelta(hours=end_offset_hours) + timedelta(hours=2)
    start = end - timedelta(hours=hours)
    return conn.execute(
        "SELECT * FROM articles WHERE hidden=0 AND published_at >= ? AND published_at <= ?",
        (iso(start), iso(end)),
    ).fetchall()


def pulse_payload(conn, window: str = "24h") -> dict[str, Any]:
    window = parse_window(window)
    hours = WINDOW_HOURS[window]
    cur = _window_rows(conn, hours)
    prev = _window_rows(conn, hours, end_offset_hours=hours)

    def count(rows, key):
        c = Counter(r[key] for r in rows)
        return c

    cat_counts = count(cur, "category")
    sev_counts = count(cur, "severity")
    total = len(cur)
    prev_total = len(prev)
    if prev_total > 0:
        delta_pct = round((total - prev_total) / prev_total * 100.0, 1)
    else:
        delta_pct = 100.0 if total > 0 else 0.0

    categories = []
    for cid in CATEGORY_ORDER:
        meta = CATEGORIES[cid]
        categories.append({"id": cid, "label": meta["label"], "color": meta["color"], "count": cat_counts.get(cid, 0)})
    severities = [{"id": s, "label": SEVERITIES[s]["label"], "color": SEVERITIES[s]["color"], "count": sev_counts.get(s, 0)}
                  for s in SEVERITY_ORDER]

    eco_counter: Counter = Counter()
    tag_counter: Counter = Counter()
    tag_prev: Counter = Counter()
    ent_counter: Counter = Counter()
    ent_prev: Counter = Counter()
    source_counter: Counter = Counter()
    for r in cur:
        for e in _loads(r["ecosystems"]):
            eco_counter[e] += 1
        for t in _loads(r["tags"]):
            if len(str(t)) <= 24:
                tag_counter[t] += 1
        for a in _loads(r["affected"]):
            ent_counter[a] += 1
        source_counter[r["source_name"]] += 1
    for r in prev:
        for t in _loads(r["tags"]):
            tag_prev[t] += 1
        for a in _loads(r["affected"]):
            ent_prev[a] += 1

    rising = []
    for name, n in tag_counter.most_common(60):
        d = n - tag_prev.get(name, 0)
        if d > 0 and n >= 2:
            rising.append({"name": name, "count": n, "delta": d})
        if len(rising) >= 8:
            break
    entities = [{"name": k, "count": v} for k, v in ent_counter.most_common(10)]
    source_rank = [{"name": k, "count": v} for k, v in source_counter.most_common(8)]

    # source health
    src_rows = conn.execute("SELECT enabled,last_status FROM sources").fetchall()
    enabled = sum(1 for r in src_rows if r["enabled"])
    ok = sum(1 for r in src_rows if r["enabled"] and r["last_status"] == "ok")
    err = sum(1 for r in src_rows if r["enabled"] and r["last_status"] == "error")
    idle = enabled - ok - err
    llm_row = conn.execute("SELECT SUM(CASE WHEN llm_status='done' THEN 1 ELSE 0 END) d, "
                           "SUM(CASE WHEN llm_status IN ('pending','retry') THEN 1 ELSE 0 END) p, "
                           "SUM(CASE WHEN llm_status='failed' THEN 1 ELSE 0 END) f FROM articles").fetchone()

    # 7-day daily series (severe vs other)
    series = []
    now_local = utcnow().astimezone(timezone(timedelta(hours=8)))
    all7 = _window_rows(conn, 24 * 7)
    buckets: dict[str, dict[str, int]] = {}
    for i in range(6, -1, -1):
        d = (now_local - timedelta(days=i)).strftime("%Y-%m-%d")
        buckets[d] = {"date": d, "severe": 0, "other": 0}
    for r in all7:
        p = str(r["published_at"])
        try:
            dt = datetime.strptime(p[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=8)))
            key = dt.strftime("%Y-%m-%d")
        except Exception:
            continue
        if key in buckets:
            if r["severity"] in ("critical", "high"):
                buckets[key]["severe"] += 1
            else:
                buckets[key]["other"] += 1
    series = [buckets[k] for k in buckets]

    kev_in_window = sum(1 for r in cur if r["is_kev"])
    total_kev = conn.execute("SELECT COUNT(*) c FROM articles WHERE is_kev=1").fetchone()["c"]
    malicious_in_window = sum(1 for r in cur if r["is_malicious"] or r["category"] == "malicious")
    crit_high = sum(1 for r in cur if r["severity"] in ("critical", "high"))

    return {
        "ok": True,
        "window": window,
        "hours": hours,
        "generated_at": iso(),
        "total": total,
        "prev_total": prev_total,
        "delta_pct": delta_pct,
        "stats": {
            "critical_high": crit_high,
            "critical": sev_counts.get("critical", 0),
            "high": sev_counts.get("high", 0),
            "kev_in_window": kev_in_window,
            "total_kev": total_kev,
            "malicious": malicious_in_window,
            "llm_done": int(llm_row["d"] or 0),
            "llm_pending": int(llm_row["p"] or 0),
            "llm_failed": int(llm_row["f"] or 0),
        },
        "categories": categories,
        "severities": severities,
        "ecosystems": [{"name": k, "count": v} for k, v in eco_counter.most_common(12)],
        "tags": [{"name": k, "count": v} for k, v in tag_counter.most_common(18)],
        "rising": rising,
        "entities": entities,
        "source_rank": source_rank,
        "coverage": {"enabled": enabled, "ok": ok, "error": err, "idle": idle},
        "series": series,
    }


def _build_where(params: dict[str, Any]) -> tuple[str, list[Any]]:
    clauses = ["hidden=0"]
    args: list[Any] = []
    window = parse_window(params.get("window"))
    hours = WINDOW_HOURS[window]
    end = utcnow() + timedelta(hours=2)
    start = end - timedelta(hours=hours)
    clauses.append("published_at >= ? AND published_at <= ?")
    args += [iso(start), iso(end)]
    category = (params.get("category") or "").strip()
    if category and category != "all":
        cats = [c.strip() for c in category.split(",") if c.strip()]
        if cats:
            clauses.append("category IN (" + ",".join("?" * len(cats)) + ")")
            args += cats
    severity = (params.get("severity") or "").strip()
    if severity and severity != "all":
        sevs = [s.strip() for s in severity.split(",") if s.strip()]
        if sevs:
            clauses.append("severity IN (" + ",".join("?" * len(sevs)) + ")")
            args += sevs
    eco = (params.get("ecosystem") or "").strip()
    if eco and eco != "all":
        clauses.append("ecosystems LIKE ?")
        args.append('%"' + eco.replace('"', "") + '"%')
    source = (params.get("source") or "").strip()
    if source and source != "all":
        clauses.append("source_id = ?")
        args.append(source)
    group = (params.get("group") or "").strip()
    if group and group != "all":
        clauses.append("source_group = ?")
        args.append(group)
    if str(params.get("kev") or "") in ("1", "true", "yes"):
        clauses.append("is_kev = 1")
    if str(params.get("malicious") or "") in ("1", "true", "yes"):
        clauses.append("(is_malicious = 1 OR category = 'malicious')")
    if str(params.get("cve") or "") in ("1", "true", "yes"):
        clauses.append("cve_ids != '[]' AND cve_ids != ''")
    q = (params.get("q") or "").strip()
    if q:
        tokens = [t for t in q.replace("%", " ").replace("_", " ").split() if t][:5]
        for tok in tokens:
            like = f"%{tok}%"
            clauses.append("(title LIKE ? OR title_zh LIKE ? OR summary LIKE ? OR summary_zh LIKE ? OR tags LIKE ? OR affected LIKE ? OR cve_ids LIKE ?)")
            args += [like] * 7
    return " AND ".join(clauses), args


def articles_query(conn, params: dict[str, Any]) -> dict[str, Any]:
    where, args = _build_where(params)
    total = conn.execute(f"SELECT COUNT(*) c FROM articles WHERE {where}", args).fetchone()["c"]
    sort = (params.get("sort") or "hot").strip()
    if sort == "latest":
        order = "published_at DESC, id DESC"
    elif sort == "severity":
        order = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, weight DESC, published_at DESC"
    else:
        order = "weight DESC, published_at DESC, id DESC"
    try:
        limit = max(1, min(60, int(params.get("limit", 30))))
    except Exception:
        limit = 30
    try:
        offset = max(0, int(params.get("offset", 0)))
    except Exception:
        offset = 0
    rows = conn.execute(f"SELECT * FROM articles WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?", args + [limit, offset]).fetchall()
    return {"ok": True, "total": total, "limit": limit, "offset": offset, "sort": sort,
            "window": parse_window(params.get("window")), "items": [article_dict(r) for r in rows]}


def article_detail(conn, article_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM articles WHERE id=?", (article_id,)).fetchone()
    if not row:
        return None
    d = article_dict(row)
    try:
        d["llm_json"] = json.loads(row["llm_json"]) if row["llm_json"] else None
    except Exception:
        d["llm_json"] = None
    # related by shared CVE
    rel = []
    cves = d["cve_ids"]
    if cves:
        rows = conn.execute("SELECT * FROM articles WHERE id != ? AND hidden=0 ORDER BY published_at DESC LIMIT 400", (article_id,)).fetchall()
        for r in rows:
            if set(_loads(r["cve_ids"])) & set(cves):
                rel.append(article_dict(r))
            if len(rel) >= 5:
                break
    d["related"] = rel
    return d


def radar_payload(conn) -> dict[str, Any]:
    since = iso_ago(days=30)
    now = iso(utcnow() + timedelta(days=1))
    kev_rows = conn.execute("SELECT * FROM articles WHERE is_kev=1 ORDER BY published_at DESC LIMIT 14").fetchall()
    top_rows = conn.execute(
        """SELECT * FROM articles WHERE hidden=0 AND is_kev=0 AND published_at >= ? AND published_at <= ?
           AND (severity IN ('critical','high') OR cvss >= 7.0 OR category IN ('vuln','exploited'))
           ORDER BY weight DESC, COALESCE(cvss,0) DESC, published_at DESC LIMIT 16""", (since, now)).fetchall()
    mal_rows = conn.execute(
        """SELECT * FROM articles WHERE hidden=0 AND published_at >= ? AND published_at <= ?
           AND (is_malicious=1 OR category IN ('malicious','supply')) ORDER BY weight DESC, published_at DESC LIMIT 12""",
        (since, now)).fetchall()
    rows30 = conn.execute("SELECT * FROM articles WHERE hidden=0 AND published_at >= ?", (since,)).fetchall()
    eco_counter: Counter = Counter()
    proj_counter: Counter = Counter()
    for r in rows30:
        for e in _loads(r["ecosystems"]):
            eco_counter[e] += 1
        for a in _loads(r["affected"]):
            proj_counter[a] += 1
    ecos = [{"name": k, "count": v} for k, v in eco_counter.most_common(14)]
    max_eco = ecos[0]["count"] if ecos else 1
    for e in ecos:
        e["pct"] = round(e["count"] / max_eco * 100.0, 1)
    projects = [{"name": k, "count": v} for k, v in proj_counter.most_common(16)]
    return {
        "ok": True,
        "generated_at": iso(),
        "kev_latest": [article_dict(r) for r in kev_rows],
        "top_vulns": [article_dict(r) for r in top_rows],
        "malicious": [article_dict(r) for r in mal_rows],
        "ecosystems": ecos,
        "projects": projects,
        "totals": {"kev_total": conn.execute("SELECT COUNT(*) c FROM articles WHERE is_kev=1").fetchone()["c"],
                   "articles_30d": len(rows30)},
    }


def sources_payload(conn) -> dict[str, Any]:
    rows = conn.execute("SELECT * FROM sources ORDER BY CASE group_name WHEN 'advisory' THEN 1 WHEN 'supply' THEN 2 WHEN 'research' THEN 3 WHEN 'media' THEN 4 WHEN 'cn' THEN 5 ELSE 6 END, name").fetchall()
    items = []
    for r in rows:
        items.append({
            "id": r["id"], "name": r["name"], "publisher": r["publisher"], "group": r["group_name"],
            "group_label": GROUP_LABELS.get(r["group_name"], r["group_name"]), "kind": r["kind"], "lang": r["lang"],
            "zone": r["zone"], "homepage": r["homepage"], "url": r["url"], "enabled": bool(r["enabled"]),
            "refresh_minutes": r["refresh_minutes"], "last_fetch_at": r["last_fetch_at"], "last_ok_at": r["last_ok_at"],
            "last_status": r["last_status"], "last_error": r["last_error"], "last_items": r["last_items"],
            "last_new": r["last_new"], "last_elapsed_ms": r["last_elapsed_ms"], "total_items": r["total_items"],
            "ok_count": r["ok_count"], "fail_count": r["fail_count"],
        })
    enabled = [x for x in items if x["enabled"]]
    last_refresh = None
    row = conn.execute("SELECT value FROM kv WHERE key='last_refresh'").fetchone()
    if row:
        try:
            last_refresh = json.loads(row["value"])
        except Exception:
            last_refresh = None
    return {
        "ok": True,
        "summary": {"total": len(items), "enabled": len(enabled),
                    "ok": sum(1 for x in enabled if x["last_status"] == "ok"),
                    "error": sum(1 for x in enabled if x["last_status"] == "error"),
                    "idle": sum(1 for x in enabled if x["last_status"] == "idle"),
                    "total_articles": sum(x["total_items"] for x in items)},
        "last_refresh": last_refresh,
        "sources": items,
    }
