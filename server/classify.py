# -*- coding: utf-8 -*-
"""Rule-based classification, severity scoring, entity/ecosystem extraction."""
from __future__ import annotations

import re
from typing import Any

from lexicon import (
    CATEGORY_LABELS, CATEGORY_ORDER, ECOSYSTEM_PATTERNS, EXPLOIT_RE, KNOWN_PROJECTS, MALICIOUS_RE,
    POLICY_RE, SEVERITIES, SEVERITY_BASE, SEVERITY_CRITICAL_RE, SEVERITY_HIGH_RE,
    CATEGORY_KEYWORDS, STRONG_SUPPLY,
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
GHSA_RE = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.I)
CVSS_RE = re.compile(r"cvss(?:\s*v?[234](?:\.\d)?)?(?:\s*(?:base)?\s*score)?[^0-9]{0,16}(\d(?:\.\d)?|10(?:\.0)?)", re.I)


def _hit(patterns: list[str], text: str) -> bool:
    return any(re.search(p, text, re.I) for p in patterns)


def extract_cves(text: str) -> list[str]:
    out: list[str] = []
    for m in CVE_RE.findall(text or ""):
        u = m.upper()
        if u not in out:
            out.append(u)
    for m in GHSA_RE.findall(text or ""):
        u = m.upper()
        if u not in out:
            out.append(u)
    return out[:12]


def extract_cvss(text: str) -> float | None:
    m = CVSS_RE.search(text or "")
    if not m:
        return None
    try:
        v = float(m.group(1))
        if 0.0 <= v <= 10.0:
            return round(v, 1)
    except Exception:
        pass
    return None


def extract_ecosystems(text: str) -> list[str]:
    t = " " + (text or "").lower() + " "
    out = []
    for eco, pats in ECOSYSTEM_PATTERNS:
        if any(p in t for p in pats):
            out.append(eco)
    return out[:6]


def extract_projects(text: str) -> list[str]:
    t = (text or "").lower()
    out: list[str] = []
    # prefer longer keys first
    for k in sorted(KNOWN_PROJECTS.keys(), key=len, reverse=True):
        disp = KNOWN_PROJECTS[k]
        if not disp:
            continue
        if len(k) <= 3:
            if re.search(r"\b" + re.escape(k) + r"\b", t) and disp.lower() not in [x.lower() for x in out]:
                out.append(disp)
        elif k in t and disp.lower() not in [x.lower() for x in out]:
            out.append(disp)
        if len(out) >= 5:
            break
    return out


def classify_rules(title: str, summary: str, source: dict[str, Any], *, is_kev: bool = False,
                   is_malicious: bool = False, cvss: float | None = None,
                   severity_hint: str | None = None, cve_hint: list[str] | None = None,
                   category_hint: str | None = None) -> dict[str, Any]:
    title = title or ""
    summary = summary or ""
    text = (title + " " + summary).strip()
    low = text.lower()
    cve_ids = extract_cves(text)
    for c in (cve_hint or []):
        if c and c.upper() not in cve_ids:
            cve_ids.append(c.upper())
    cve_ids = cve_ids[:12]
    if cvss is None:
        cvss = extract_cvss(text)

    kind = source.get("kind", "")
    group = source.get("group", "")
    if kind == "cisa_kev":
        is_kev = True

    exploited = bool(is_kev) or _hit(EXPLOIT_RE, low)
    malicious = bool(is_malicious) or _hit(MALICIOUS_RE, low)

    # category determination (priority order)
    if category_hint in CATEGORY_LABELS:
        category = category_hint
    elif exploited:
        category = "exploited"
    elif malicious:
        category = "malicious"
    elif any(k in low for k in STRONG_SUPPLY) and (not cve_ids or any(k in low for k in ["supply chain", "supply-chain", "供应链", "compromised maintainer", "包投毒", "malicious package"])):
        category = "supply"
    elif cve_ids or any(k in low for k in CATEGORY_KEYWORDS["vuln"]):
        category = "vuln"
    elif any(k in low for k in STRONG_SUPPLY):
        category = "supply"
    elif _hit(POLICY_RE, low) or any(k in low for k in CATEGORY_KEYWORDS["policy"]):
        category = "policy"
    elif any(k in low for k in CATEGORY_KEYWORDS["tooling"]) and not any(k in low for k in ["exploit", "attack", "breach", "hacker"]):
        category = "tooling"
    elif any(k in low for k in CATEGORY_KEYWORDS["research"]):
        category = "research"
    elif group == "supply":
        category = "supply"
    else:
        category = "news"

    # severity determination
    sev = "info"
    if cvss is not None:
        if cvss >= 9.0:
            sev = "critical"
        elif cvss >= 7.0:
            sev = "high"
        elif cvss >= 4.0:
            sev = "medium"
        elif cvss > 0:
            sev = "low"
    if severity_hint in SEVERITIES:
        if SEVERITIES[severity_hint]["rank"] > SEVERITIES[sev]["rank"]:
            sev = severity_hint
    if is_kev and SEVERITIES[sev]["rank"] < SEVERITIES["high"]["rank"]:
        sev = "high"
    if malicious and SEVERITIES[sev]["rank"] < SEVERITIES["medium"]["rank"]:
        sev = "medium"
    if _hit(SEVERITY_CRITICAL_RE, low) and (cve_ids or "rce" in low or "remote code" in low or "exploit" in low or "漏洞" in low or "严重" in low):
        if SEVERITIES["critical"]["rank"] > SEVERITIES[sev]["rank"]:
            sev = "critical"
    if _hit(SEVERITY_HIGH_RE, low) and SEVERITIES["high"]["rank"] > SEVERITIES[sev]["rank"]:
        sev = "high"
    if category == "exploited" and SEVERITIES[sev]["rank"] < SEVERITIES["high"]["rank"]:
        sev = "high"
    if category in ("policy", "tooling") and sev == "info":
        sev = "info"

    ecosystems = extract_ecosystems(text)
    affected = extract_projects(title)
    if len(affected) < 3:
        for p in extract_projects(summary):
            if p.lower() not in [x.lower() for x in affected]:
                affected.append(p)
    affected = affected[:5]

    tags: list[str] = []
    for e in ecosystems:
        tags.append(e)
    for c in cve_ids[:3]:
        tags.append(c)
    if is_kev:
        tags.append("KEV")
    if malicious:
        tags.append("恶意包")
    if "ransomware" in low or "勒索" in low:
        tags.append("勒索软件")
    if category in ("supply", "malicious"):
        tags.append("开源供应链")
    tags = list(dict.fromkeys(tags))[:6]

    weight = SEVERITY_BASE.get(sev, 20.0) + (40.0 if is_kev else 0.0) + (28.0 if malicious else 0.0)
    if category == "exploited":
        weight += 8.0
    if group in ("advisory", "supply"):
        weight += 4.0
    if cve_ids:
        weight += 3.0

    return {
        "category": category,
        "severity": sev,
        "cvss": cvss,
        "cve_ids": cve_ids,
        "affected": affected,
        "ecosystems": ecosystems,
        "tags": tags,
        "is_kev": 1 if is_kev else 0,
        "is_malicious": 1 if malicious else 0,
        "weight": round(weight, 1),
    }


def compute_weight(severity: str, *, is_kev: bool, is_malicious: bool, category: str, source_group: str, has_cve: bool) -> float:
    w = SEVERITY_BASE.get(severity, 20.0) + (40.0 if is_kev else 0.0) + (28.0 if is_malicious else 0.0)
    if category == "exploited":
        w += 8.0
    if source_group in ("advisory", "supply"):
        w += 4.0
    if has_cve:
        w += 3.0
    return round(w, 1)
