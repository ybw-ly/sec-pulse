# -*- coding: utf-8 -*-
"""Feed ingest for SecPulse: RSS/Atom/RDF, CISA KEV JSON, GitHub Advisories, NVD API, oss-security."""
from __future__ import annotations

import html
import json
import logging
import re
import sqlite3
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

from classify import classify_rules, extract_cves
from common import clean_text, http_fetch, iso, load_sources, parse_date, safe_url, settings, sha1, utcnow
from db import connect, kv_set

LOG = logging.getLogger("ingest")
_FETCH_LOCK = threading.Lock()
_RUN_LOCK = threading.Lock()
_REFRESH = {"running": False, "started_at": "", "finished_at": "", "done": 0, "total": 0, "current": [], "last_new": 0}

ECO_MAP = {
    "npm": "npm", "pip": "PyPI", "pypi": "PyPI", "maven": "Maven", "go": "Go", "rust": "Rust", "crates.io": "Rust",
    "nuget": "NuGet", "rubygems": "RubyGems", "composer": "PHP", "erlang": "Erlang", "actions": "GitHub Actions",
    "pub": "Dart", "swift": "Swift", "other": "其他",
}


def refresh_state() -> dict[str, Any]:
    return dict(_REFRESH)


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def _xml_root(raw: bytes):
    t = raw.lstrip()
    try:
        return ET.fromstring(t)
    except Exception:
        txt = t.decode("utf-8", "replace")
        txt = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", txt)
        txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", txt)
        return ET.fromstring(txt.encode("utf-8"))


def parse_feed(raw: bytes, base_url: str) -> list[dict[str, Any]]:
    root = _xml_root(raw)
    items: list[dict[str, Any]] = []
    root_name = _local(root.tag)
    if root_name == "feed":
        for ent in root:
            if _local(ent.tag) != "entry":
                continue
            title = link = pub = summ = ""
            for ch in ent:
                n = _local(ch.tag)
                if n == "title":
                    title = "".join(ch.itertext()).strip()
                elif n == "link":
                    href = ch.attrib.get("href") or (ch.text or "").strip()
                    rel = ch.attrib.get("rel", "alternate")
                    if href and (rel == "alternate" or not link):
                        link = href
                elif n in ("published", "updated", "created") and not pub:
                    pub = (ch.text or "").strip()
                elif n in ("summary", "content") and not summ:
                    summ = "".join(ch.itertext()).strip()
            if title or link:
                items.append({"title": title, "url": urllib.parse.urljoin(base_url, link.strip()), "published_at": pub, "summary": summ})
    else:  # RSS 2.0 / RDF
        for it in root.iter():
            if _local(it.tag) != "item":
                continue
            title = link = pub = summ = guid = ""
            for ch in it:
                n = _local(ch.tag)
                if n == "title":
                    title = "".join(ch.itertext()).strip()
                elif n == "link":
                    link = (ch.text or "").strip() or ch.attrib.get("href", "")
                elif n == "guid" and not guid:
                    guid = (ch.text or "").strip()
                elif n in ("pubdate", "published", "updated", "date", "created") and not pub:
                    pub = "".join(ch.itertext()).strip()
                elif n in ("description", "encoded", "summary", "content") and not summ:
                    summ = "".join(ch.itertext()).strip()
            if not link and guid.startswith("http"):
                link = guid
            if title or link:
                items.append({"title": title, "url": urllib.parse.urljoin(base_url, link.strip()), "published_at": pub, "summary": summ})
    return items


def parse_cisa_kev(raw: bytes) -> list[dict[str, Any]]:
    js = json.loads(raw.decode("utf-8", "replace"))
    vulns = js.get("vulnerabilities") or []
    items = []
    for v in sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True):
        cve = v.get("cveID") or ""
        vendor = v.get("vendorProject") or ""
        product = v.get("product") or ""
        rans = (v.get("knownRansomwareCampaignUse") or "").strip()
        title = f"{cve} {vendor} {product}: {v.get('vulnerabilityName','')}".strip()
        summary_bits = [v.get("shortDescription", "").strip(), "处置要求: " + v.get("requiredAction", "").strip()]
        if rans and rans.lower() != "unknown":
            summary_bits.append("勒索软件利用: " + rans)
        if v.get("notes"):
            summary_bits.append("备注: " + str(v.get("notes"))[:200])
        items.append({
            "title": title, "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "published_at": (v.get("dateAdded") or "") + "T12:00:00Z",
            "summary": " ".join(x for x in summary_bits if x),
            "is_kev": True, "category_hint": "exploited",
            "severity_hint": "critical" if rans.lower() == "known" else "high",
            "cve_hint": [cve] if cve else [],
            "affected_hint": [x for x in [vendor, product] if x],
            "tags_hint": ["勒索软件"] if rans.lower() == "known" else [],
            "raw": {"vendor": vendor, "product": product, "dateAdded": v.get("dateAdded"), "dueDate": v.get("dueDate"),
                    "knownRansomwareCampaignUse": rans, "cwes": v.get("cwes")},
        })
    return items


def parse_github_advisories(raw: bytes) -> list[dict[str, Any]]:
    js = json.loads(raw.decode("utf-8", "replace"))
    if not isinstance(js, list):
        raise ValueError("github advisories: not a list")
    items = []
    sev_map = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}
    for a in js:
        ghsa = a.get("ghsa_id") or ""
        cve = a.get("cve_id") or ""
        title = f"{ghsa}{' / ' + cve if cve else ''}: {a.get('summary','')}".strip(": ")
        pkgs, ecos = [], []
        for v in (a.get("vulnerabilities") or []):
            p = v.get("package") or {}
            name = p.get("name") or ""
            eco_raw = (p.get("ecosystem") or "").lower()
            eco = ECO_MAP.get(eco_raw, eco_raw.title() if eco_raw else "")
            if name and name not in pkgs:
                pkgs.append(name)
            if eco and eco not in ecos:
                ecos.append(eco)
        cvss_obj = a.get("cvss") or {}
        cvss_score = cvss_obj.get("score")
        try:
            cvss_score = float(cvss_score) if cvss_score is not None else None
        except Exception:
            cvss_score = None
        items.append({
            "title": title, "url": a.get("html_url") or f"https://github.com/advisories/{ghsa}",
            "published_at": a.get("published_at") or "", "summary": a.get("description") or "",
            "severity_hint": sev_map.get((a.get("severity") or "").lower()),
            "cvss": cvss_score, "cve_hint": [cve] if cve else [],
            "affected_hint": pkgs[:5], "ecosystems_hint": ecos[:5],
            "raw": {"ghsa_id": ghsa, "cve_id": cve, "severity": a.get("severity"), "cvss": cvss_obj,
                    "cwes": a.get("cwes"), "published_at": a.get("published_at"), "updated_at": a.get("updated_at")},
        })
    return items


def parse_nvd_api(raw: bytes, base_url: str) -> list[dict[str, Any]]:
    js = json.loads(raw.decode("utf-8", "replace"))
    items = []
    for entry in (js.get("vulnerabilities") or []):
        cve = entry.get("cve") or {}
        cid = cve.get("id") or ""
        descs = cve.get("descriptions") or []
        desc = next((d.get("value") for d in descs if (d.get("lang") or "").startswith("en")), "") or (descs[0].get("value") if descs else "")
        desc = (desc or "").strip()
        metrics = cve.get("metrics") or {}
        score = None
        sev = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key) or []
            if arr:
                data = (arr[0] or {}).get("cvssData") or {}
                try:
                    score = float(data.get("baseScore")) if data.get("baseScore") is not None else score
                except Exception:
                    pass
                sev = (data.get("baseSeverity") or (arr[0].get("baseSeverity") if isinstance(arr[0], dict) else None) or sev)
                if score is not None:
                    break
        sev_map = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
        # affected product hints from configurations CPE
        prods = []
        for conf in (cve.get("configurations") or []):
            for node in (conf.get("nodes") or []):
                for cm in (node.get("cpeMatch") or []):
                    crit = cm.get("criteria") or ""
                    parts = crit.split(":")
                    if len(parts) > 5:
                        prod = parts[4].replace("_", " ").strip()
                        if prod and prod not in ("*", "-") and prod not in prods:
                            prods.append(prod)
                    if len(prods) >= 4:
                        break
                if len(prods) >= 4:
                    break
            if len(prods) >= 4:
                break
        short = re.sub(r"\s+", " ", desc)[:110]
        title = f"{cid}: {short}" if short else cid
        items.append({
            "title": title, "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "published_at": cve.get("published") or cve.get("lastModified") or "",
            "summary": desc, "cvss": score, "severity_hint": sev_map.get((sev or "").lower()),
            "cve_hint": [cid] if cid else [], "affected_hint": prods[:4],
            "raw": {"id": cid, "published": cve.get("published"), "lastModified": cve.get("lastModified"),
                    "vulnStatus": cve.get("vulnStatus"), "score": score, "severity": sev, "products": prods[:6]},
        })
    return items


OPENWALL_ITEM_RE = re.compile(r'<li><a href="(\d{1,2})/(\d+)">(.*?)</a>', re.S)
OPENWALL_DAY_RE = re.compile(r"<b>([A-Z][a-z]+) (\d{1,2})</b>")


def parse_openwall(raw: bytes, base_url: str) -> list[dict[str, Any]]:
    txt = raw.decode("utf-8", "replace")
    # month header tells us the year/month: oss-security mailing list - 2026/12
    m = re.search(r"oss-security mailing list\s*-\s*(\d{4})/(\d{2})", txt)
    now = utcnow().astimezone(timezone(timedelta(hours=8)))
    year = int(m.group(1)) if m else now.year
    month = int(m.group(2)) if m else now.month
    # split by day headers
    segments = list(OPENWALL_DAY_RE.finditer(txt))
    items: list[dict[str, Any]] = []
    for i, dm in enumerate(segments):
        start = dm.end()
        end = segments[i + 1].start() if i + 1 < len(segments) else len(txt)
        seg = txt[start:end]
        day = int(dm.group(2))
        for mm in OPENWALL_ITEM_RE.finditer(seg):
            url = f"https://www.openwall.com/lists/oss-security/{year}/{month:02d}/{day:02d}/{mm.group(2)}"
            title = re.sub(r"\s+", " ", html.unescape(mm.group(3))).strip()
            try:
                pub = datetime(year, month, day, 12, 0, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception:
                pub = iso()
            items.append({"title": title, "url": url, "published_at": pub, "summary": "oss-security mailing list thread"})
    return items


def build_source_url(src: dict[str, Any]) -> str:
    kind = src.get("kind")
    url = src["url"]
    if kind == "nvd_api":
        now = utcnow()
        hours = float(src.get("window_hours", 36))
        start = now - timedelta(hours=hours)
        q = urllib.parse.urlencode({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": int(src.get("max_items", 100)),
        })
        return url + "?" + q
    if kind == "openwall":
        now = utcnow().astimezone(timezone(timedelta(hours=8)))
        return url.rstrip("/") + f"/{now.year}/{now.month:02d}/"
    return url


def fetch_source_items(src: dict[str, Any]) -> list[dict[str, Any]]:
    kind = src.get("kind", "rss")
    target = build_source_url(src)
    prefer_proxy = src.get("prefer", "proxy") != "direct"
    modes = [prefer_proxy, not prefer_proxy]
    last_err: Exception | None = None
    raw = None
    for use_proxy in modes:
        try:
            headers = None
            if kind == "github_advisories":
                headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            _st, raw, _ct = http_fetch(target, use_proxy=use_proxy, headers=headers)
            break
        except Exception as e:  # noqa: BLE001
            last_err = e
            raw = None
    if raw is None:
        raise last_err or RuntimeError("fetch failed")
    if kind == "rss":
        base = src.get("homepage") or src.get("url") or ""
        return parse_feed(raw, base)
    if kind == "cisa_kev":
        return parse_cisa_kev(raw)
    if kind == "github_advisories":
        return parse_github_advisories(raw)
    if kind == "nvd_api":
        return parse_nvd_api(raw, target)
    if kind == "openwall":
        return parse_openwall(raw, src.get("url") or "")
    raise ValueError(f"unknown source kind: {kind}")


def _merge_hint(rule_list: list, extra: list | None, limit: int = 6) -> list[str]:
    out = list(rule_list or [])
    seen = {str(x).lower() for x in out}
    for x in (extra or []):
        s = str(x).strip()
        if s and s.lower() not in seen:
            out.append(s)
            seen.add(s.lower())
        if len(out) >= limit:
            break
    return out[:limit]


def ingest_source(src: dict[str, Any]) -> dict[str, Any]:
    """Fetch one source and store new articles. Returns stats dict."""
    conn = connect()
    t0 = time.time()
    now = iso()
    try:
        items = fetch_source_items(src)
        cfg = settings()
        max_items = int(src.get("max_items", cfg.get("max_items_default", 40)))
        max_age = datetime.now(timezone.utc) - timedelta(days=int(cfg.get("max_age_days", 120)))
        # sort newest first
        items.sort(key=lambda x: parse_date(x.get("published_at")) or now_dt(), reverse=True)
        if src.get("kind") != "cisa_kev":
            items = items[:max_items]
        new_count = 0
        skipped_old = 0
        for it in items:
            title = clean_text(it.get("title"), 240).strip() or "(无标题)"
            url = safe_url(it.get("url"))
            if not url:
                url = (src.get("homepage") or "https://local.invalid") + "/#item-" + sha1(title)
            pub_dt = parse_date(it.get("published_at")) or utcnow()
            if src.get("kind") != "cisa_kev" and pub_dt < max_age:
                skipped_old += 1
                continue
            published_at = iso(pub_dt)
            summary = clean_text(it.get("summary"), 700)
            rule = classify_rules(
                title, summary, src, is_kev=bool(it.get("is_kev")), is_malicious=bool(it.get("is_malicious")),
                cvss=it.get("cvss"), severity_hint=it.get("severity_hint"), cve_hint=it.get("cve_hint"),
                category_hint=it.get("category_hint"),
            )
            affected = _merge_hint(it.get("affected_hint") or [], rule["affected"], 5)
            ecosystems = _merge_hint(it.get("ecosystems_hint") or [], rule["ecosystems"], 6)
            tags = _merge_hint(it.get("tags_hint") or [], rule["tags"], 6)
            is_kev = int(rule["is_kev"])
            # LLM queue policy: skip very old KEV entries and zh-source? zh items still benefit from summary/tags but cost time; keep pending for recent only
            age_days = (utcnow() - pub_dt).total_seconds() / 86400.0
            llm_status = "pending" if age_days <= float(cfg.get("llm_old_days", 30)) else "skipped"
            raw_json = json.dumps(it.get("raw") or {}, ensure_ascii=False)[:4000]
            cur = conn.execute(
                """INSERT OR IGNORE INTO articles(source_id,source_name,source_kind,source_group,title,url,published_at,fetched_at,
                   summary,category,severity,cvss,cve_ids,affected,ecosystems,tags,is_kev,is_malicious,weight,llm_status,raw_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (src["id"], src.get("name", src["id"]), src.get("kind", "rss"), src.get("group", ""), title, url,
                 published_at, now, summary, rule["category"], rule["severity"], rule["cvss"],
                 json.dumps(rule["cve_ids"], ensure_ascii=False), json.dumps(affected, ensure_ascii=False),
                 json.dumps(ecosystems, ensure_ascii=False), json.dumps(tags, ensure_ascii=False),
                 is_kev, int(rule["is_malicious"]), rule["weight"], llm_status, raw_json),
            )
            if cur.rowcount > 0:
                new_count += 1
        conn.commit()
        elapsed_ms = int((time.time() - t0) * 1000)
        conn.execute(
            """UPDATE sources SET last_fetch_at=?, last_ok_at=?, last_status='ok', last_error='', last_items=?, last_new=?,
               last_elapsed_ms=?, total_items=total_items+?, ok_count=ok_count+1, updated_at=? WHERE id=?""",
            (now, now, len(items), new_count, elapsed_ms, new_count, now, src["id"]),
        )
        conn.execute("INSERT INTO ingest_log(ts,source_id,ok,items,new_items,elapsed_ms,error) VALUES(?,?,?,?,?,?,?)",
                     (now, src["id"], 1, len(items), new_count, elapsed_ms, ""))
        conn.commit()
        return {"id": src["id"], "ok": True, "items": len(items), "new": new_count, "skipped_old": skipped_old,
                "elapsed_ms": elapsed_ms, "error": ""}
    except Exception as e:  # noqa: BLE001
        elapsed_ms = int((time.time() - t0) * 1000)
        err = f"{type(e).__name__}: {str(e)[:220]}"
        try:
            conn.execute(
                """UPDATE sources SET last_fetch_at=?, last_status='error', last_error=?, last_elapsed_ms=?,
                   fail_count=fail_count+1, updated_at=? WHERE id=?""",
                (now, err, elapsed_ms, now, src["id"]),
            )
            conn.execute("INSERT INTO ingest_log(ts,source_id,ok,items,new_items,elapsed_ms,error) VALUES(?,?,?,?,?,?,?)",
                         (now, src["id"], 0, 0, 0, elapsed_ms, err))
            conn.commit()
        except Exception:
            pass
        return {"id": src["id"], "ok": False, "items": 0, "new": 0, "elapsed_ms": elapsed_ms, "error": err}
    finally:
        conn.close()


def now_dt() -> datetime:
    return utcnow()


def ingest_many(sources: list[dict[str, Any]], workers: int | None = None) -> list[dict[str, Any]]:
    cfg = settings()
    workers = int(workers or cfg.get("fetch_workers", 8))
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(sources) or 1))) as ex:
        futs = {ex.submit(ingest_source, s): s["id"] for s in sources}
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as e:  # noqa: BLE001
                results.append({"id": futs[fut], "ok": False, "items": 0, "new": 0, "error": str(e)[:200]})
    return results


def refresh_all(source_ids: list[str] | None = None, workers: int | None = None) -> dict[str, Any]:
    global _REFRESH
    if not _RUN_LOCK.acquire(blocking=False):
        return {"busy": True, "ts": iso(), "ok": 0, "errors": 0, "new": 0, "total": 0, "results": []}
    with _FETCH_LOCK:
        _REFRESH = {"running": True, "started_at": iso(), "finished_at": "", "done": 0, "total": 0, "current": [], "last_new": 0}
    try:
        cfg = settings()
        all_srcs = [s for s in load_sources(reload=True) if s.get("enabled", True)]
        if source_ids:
            wanted = set(source_ids)
            srcs = [s for s in all_srcs if s["id"] in wanted]
        else:
            srcs = all_srcs
        _REFRESH["total"] = len(srcs)
        _REFRESH["current"] = [s["id"] for s in srcs]
        results = []
        # run in batches so progress updates
        batch = max(1, int(workers or cfg.get("fetch_workers", 8)))
        for i in range(0, len(srcs), batch):
            chunk = srcs[i:i + batch]
            res = ingest_many(chunk, workers=len(chunk))
            results.extend(res)
            _REFRESH["done"] = len(results)
            _REFRESH["last_new"] = sum(r.get("new", 0) for r in results)
        ok = sum(1 for r in results if r.get("ok"))
        news = sum(r.get("new", 0) for r in results)
        summary = {"ts": iso(), "ok": ok, "errors": len(results) - ok, "new": news, "total": len(results),
                   "results": results}
        conn = connect()
        try:
            kv_set(conn, "last_refresh", summary)
        finally:
            conn.close()
        return summary
    finally:
        with _FETCH_LOCK:
            _REFRESH["running"] = False
            _REFRESH["finished_at"] = iso()
            _REFRESH["current"] = []
        try:
            _RUN_LOCK.release()
        except RuntimeError:
            pass


def trigger_refresh_async(source_ids: list[str] | None = None) -> bool:
    if _REFRESH.get("running"):
        return False
    t = threading.Thread(target=refresh_all, args=(source_ids,), daemon=True, name="refresh-all")
    t.start()
    return True


def due_sources(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM sources WHERE enabled=1").fetchall()
    now = utcnow()
    due = []
    by_id = {s["id"]: s for s in load_sources()}
    for r in rows:
        s = by_id.get(r["id"])
        if not s:
            continue
        last = parse_date(r["last_fetch_at"]) if r["last_fetch_at"] else None
        interval = int(r["refresh_minutes"] or 60)
        if last is None or (now - last).total_seconds() >= interval * 60 - 10:
            due.append(s)
    return due
