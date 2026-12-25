# -*- coding: utf-8 -*-
"""Probe all enabled sources in config/sources.json using production ingest parsers (no DB writes)."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))

from common import load_sources  # noqa: E402
from ingest import fetch_source_items  # noqa: E402


def main():
    out = []
    srcs = [s for s in load_sources(reload=True) if s.get("enabled", True)]
    t_all = time.time()
    for s in srcs:
        t0 = time.time()
        try:
            items = fetch_source_items(s)
            out.append({"id": s["id"], "name": s["name"], "kind": s["kind"], "group": s["group"], "url": s["url"],
                        "ok": True, "items": len(items), "sec": round(time.time() - t0, 2),
                        "sample_title": (items[0]["title"][:90] if items else "")})
        except Exception as e:  # noqa: BLE001
            out.append({"id": s["id"], "name": s["name"], "kind": s["kind"], "group": s["group"], "url": s["url"],
                        "ok": False, "items": 0, "sec": round(time.time() - t0, 2), "error": f"{type(e).__name__}: {str(e)[:160]}"})
        r = out[-1]
        print(("OK " if r["ok"] else "ERR"), f"{r['id']:<18} items={r['items']:<5} {r['sec']}s", r.get("sample_title", r.get("error", ""))[:70])
    doc = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "total": len(out), "ok": sum(1 for x in out if x["ok"]),
           "elapsed_sec": round(time.time() - t_all, 1), "results": out}
    (ROOT / "docs" / "probe_final.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nSUMMARY {doc['ok']}/{doc['total']} OK in {doc['elapsed_sec']}s")


if __name__ == "__main__":
    main()
