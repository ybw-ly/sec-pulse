# -*- coding: utf-8 -*-
"""S4 evaluation: schema validity, rule-vs-LLM agreement, negative controls, failure archive."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))

from llm import LLMClient, SYSTEM_ENRICH, ENRICH_SCHEMA  # noqa: E402

DB = ROOT / "data" / "secpulse.db"
OUT = ROOT / "docs" / "s4_eval.json"


def main():
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM articles WHERE llm_status='done' ORDER BY id").fetchall()
    status_counts = dict(conn.execute("SELECT llm_status, COUNT(*) FROM articles GROUP BY llm_status").fetchall())
    n = len(rows)
    valid_schema = 0
    cat_changed = 0
    sev_changed = 0
    title_zh_ok = 0
    summary_zh_ok = 0
    en_total = 0
    cat_counts = Counter()
    sev_counts = Counter()
    examples = []
    for r in rows:
        try:
            j = json.loads(r["llm_json"] or "{}")
        except Exception:
            continue
        applied = j.get("applied") or {}
        if j.get("title_zh") is not None and j.get("summary_zh") is not None and applied.get("category") and applied.get("severity"):
            valid_schema += 1
        # rule classification recompute for comparison
        from classify import classify_rules
        from common import load_sources
        src = next((s for s in load_sources() if s["id"] == r["source_id"]), {"kind": r["source_kind"], "group": r["source_group"]})
        rule = classify_rules(r["title"], r["summary"], src, is_kev=bool(r["is_kev"]), is_malicious=bool(r["is_malicious"]),
                              cvss=r["cvss"], cve_hint=json.loads(r["cve_ids"] or "[]"))
        if applied.get("category") != rule["category"]:
            cat_changed += 1
            if len(examples) < 12:
                examples.append({"id": r["id"], "title": r["title"][:110], "rule_category": rule["category"],
                                 "llm_category": applied.get("category"), "rule_severity": rule["severity"],
                                 "llm_severity": applied.get("severity"), "source": r["source_name"]})
        if applied.get("severity") != rule["severity"]:
            sev_changed += 1
        cat_counts[applied.get("category")] += 1
        sev_counts[applied.get("severity")] += 1
        if not re.search(r"[\u4e00-\u9fff]", r["title"] or ""):
            en_total += 1
            if r["title_zh"] and re.search(r"[\u4e00-\u9fff]", r["title_zh"] or ""):
                title_zh_ok += 1
            if r["summary_zh"] and re.search(r"[\u4e00-\u9fff]", r["summary_zh"] or ""):
                summary_zh_ok += 1

    # negative controls (items unrelated to security; expect non-critical, no invented CVE, valid JSON)
    client = LLMClient()
    controls = [
        {"name": "benign_recipe", "text": "How to bake sourdough bread at home: mix flour and water, wait 24 hours, bake at 230C."},
        {"name": "benign_sports", "text": "Local football team wins regional championship after penalty shootout."},
        {"name": "benign_release", "text": "Version 2.3 of a drawing application adds dark mode and new brush presets."},
    ]
    control_results = []
    for c in controls:
        prompt = (
            "/no_think 请分析下面这条开源安全情报，输出严格 JSON。\n"
            f"来源：人工负对照；规则初判类别：安全资讯；规则初判等级：info；CVE：无；KEV在野利用：否。\n"
            f"标题：{c['text']}\n摘要：（无）\n\n输出结构：{ENRICH_SCHEMA}"
        )
        res = client.generate_json(prompt, system=SYSTEM_ENRICH, num_predict=300)
        data = res.get("data") if res.get("ok") else None
        item = {"name": c["name"], "ok": bool(res.get("ok")), "elapsed_ms": res.get("elapsed_ms", 0), "model": res.get("model", ""),
                "category": (data or {}).get("category"), "severity": (data or {}).get("severity"),
                "summary_zh": (data or {}).get("summary_zh"), "cve_invented": bool(re.search(r"CVE-\d{4}-\d+", json.dumps(data or {}, ensure_ascii=False)))}
        control_results.append(item)

    # failure archive: sources that failed probing + LLM failures
    probe = json.loads((ROOT / "scripts" / "probe_results.json").read_text(encoding="utf-8"))
    failed_probe = [{"id": x["id"], "name": x["name"], "result": x.get("result", x.get("error"))} for x in probe if x.get("result") != "ok"]
    llm_failed = [dict(r) for r in conn.execute("SELECT id,title,source_name,llm_json FROM articles WHERE llm_status='failed' LIMIT 10").fetchall()]

    out = {
        "total_articles": conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0],
        "llm_status_counts": status_counts,
        "enriched_sample": {
            "n": n,
            "valid_schema": valid_schema,
            "valid_schema_rate": round(valid_schema / n * 100, 1) if n else 0,
            "category_changed_vs_rules": cat_changed,
            "category_changed_rate": round(cat_changed / n * 100, 1) if n else 0,
            "severity_changed_vs_rules": sev_changed,
            "severity_changed_rate": round(sev_changed / n * 100, 1) if n else 0,
            "en_items": en_total,
            "en_title_zh_ok": title_zh_ok,
            "en_summary_zh_ok": summary_zh_ok,
            "en_title_rate": round(title_zh_ok / en_total * 100, 1) if en_total else 0,
            "en_summary_rate": round(summary_zh_ok / en_total * 100, 1) if en_total else 0,
            "applied_categories": dict(cat_counts),
            "applied_severities": dict(sev_counts),
            "disagreement_examples": examples,
        },
        "negative_controls": control_results,
        "failed_probe_sources": failed_probe,
        "llm_failed_count": status_counts.get("failed", 0),
        "llm_failed_examples": [{"id": x["id"], "title": x["title"][:100], "source": x["source_name"], "detail": (x["llm_json"] or "")[:200]} for x in llm_failed],
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k not in ("enriched_sample",)}, ensure_ascii=False, indent=1))
    es = out["enriched_sample"]
    print("ENRICHED:", {k: es[k] for k in es if k != "disagreement_examples"})
    print("disagreements:", len(es["disagreement_examples"]))


if __name__ == "__main__":
    main()
