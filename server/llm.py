# -*- coding: utf-8 -*-
"""Local small-model client (Ollama) for enrichment, translation and daily briefing."""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from typing import Any

from classify import compute_weight, extract_ecosystems
from common import iso, settings, utcnow
from lexicon import CATEGORIES, CATEGORY_BY_LABEL, SEVERITIES, SEVERITY_BASE

LOG = logging.getLogger("llm")

CATEGORY_HINT = "漏洞公告|供应链安全|恶意软件包|在野利用|研究分析|工具与生态|政策合规|安全资讯"
SEVERITY_HINT = "critical|high|medium|low|info"

SYSTEM_ENRICH = (
    "你是开源安全情报分析助手，专注开源软件漏洞、开源生态供应链与恶意包情报。"
    "只输出严格 JSON，不要 markdown 代码块，不要输出推理过程或额外解释。"
)

ENRICH_SCHEMA = (
    '{"title_zh":"中文标题(<=42字，保留专有名词/CVE/包名/项目名原文，不要日文假名)",'
    '"summary_zh":"一句话中文摘要(35-75字，只基于给定内容，不编造)",'
    '"category":"' + CATEGORY_HINT + '",'
    '"severity":"' + SEVERITY_HINT + '",'
    '"affected":["受影响开源项目/组件/包名(<=4个，用通用显示名)"],'
    '"ecosystem":["适用的开源生态，如 npm|PyPI|Maven|Go|Rust|NuGet|RubyGems|PHP|Linux|Kubernetes|Docker|WordPress|Apache|OpenSSL|Chrome|Windows|Android|macOS|Git|SSH|cURL|PostgreSQL|MySQL|Redis|nginx|AI/ML，可空"],'
    '"tags":["最多5个短标签"]}'
)

BRIEF_SYSTEM = (
    "你是一位严谨的开源安全情报编辑，专注开源软件生态安全：漏洞披露、在野利用、开源供应链与恶意包。"
    "只根据用户给出的新闻条目写每日开源安全简报，不得编造未提供的事实、数字、引文或 CVE 编号。"
    "语言为简体中文，简洁、信息密度高，不使用夸张形容词。只输出严格 JSON，不要 markdown 代码块。"
)

BRIEF_SCHEMA = (
    '{"lead":"一句话今日主线(<=50字)",'
    '"bullets":["看点1(55-100字，标注类别，含相关项目/生态/CVE)", "...4到6条"],'
    '"watch":["接下来值得关注的1-3件事(只写标题中已有暗示的补丁/披露/到期/生态风险)"],'
    '"focus":["最值得关注的开源项目/生态 3-6个"]}'
)


class LLMClient:
    def __init__(self) -> None:
        cfg = settings().get("llm", {})
        self.enabled = bool(cfg.get("enabled", True))
        self.base_url = str(cfg.get("base_url", "http://127.0.0.1:11434")).rstrip("/")
        self.model = str(cfg.get("model", "qwen3:14b"))
        self.fallback_models = list(cfg.get("fallback_models") or [])
        self.timeout = float(cfg.get("timeout", 90))
        self.num_predict = int(cfg.get("num_predict", 420))
        self.temperature = float(cfg.get("temperature", 0.1))
        self.think = bool(cfg.get("think", False))

    def _open(self, path: str, payload: dict[str, Any] | None = None, timeout: float | None = None,
              method: str | None = None) -> dict[str, Any]:
        url = self.base_url + path
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
            method = method or "POST"
        else:
            method = method or "GET"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with opener.open(req, timeout=timeout or self.timeout) as resp:
            raw = resp.read(4_000_000)
        return json.loads(raw.decode("utf-8", "replace"))

    def list_models(self, timeout: float = 4.0) -> list[str]:
        try:
            js = self._open("/api/tags", timeout=timeout)
            return [m.get("name", "") for m in (js.get("models") or []) if m.get("name")]
        except Exception:
            return []

    def status(self) -> dict[str, Any]:
        models = self.list_models()
        target = self.model
        if models and target not in models:
            base = target.split(":")[0]
            alt = next((m for m in models if m.split(":")[0] == base), None)
            if alt:
                target = alt
        return {
            "enabled": self.enabled,
            "provider": "ollama",
            "base_url": self.base_url,
            "model": target,
            "configured_model": self.model,
            "available": (target in models) if models else False,
            "online": bool(models),
            "models": models,
            "checked_at": iso(),
        }

    @staticmethod
    def _extract_json(text: str) -> Any:
        s = (text or "").strip()
        if not s:
            return None
        if s.startswith("```"):
            s = re.sub(r"^```[a-zA-Z]*\s*", "", s)
            s = re.sub(r"\s*```$", "", s)
        try:
            return json.loads(s)
        except Exception:
            pass
        i = s.find("{")
        j = s.rfind("}")
        if i >= 0 and j > i:
            try:
                return json.loads(s[i:j + 1])
            except Exception:
                pass
        return None

    def generate_json(self, prompt: str, system: str = "", *, num_predict: int | None = None,
                      temperature: float | None = None, timeout: float | None = None,
                      models: list[str] | None = None) -> dict[str, Any]:
        """Call Ollama /api/generate with format=json. Returns {ok, data, model, elapsed_ms, error, raw}."""
        if not self.enabled:
            return {"ok": False, "error": "llm disabled", "model": ""}
        cand = models or [self.model] + [m for m in self.fallback_models if m != self.model]
        last_err = ""
        for model in cand:
            payload: dict[str, Any] = {
                "model": model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {
                    "temperature": self.temperature if temperature is None else temperature,
                    "num_predict": int(num_predict or self.num_predict),
                },
            }
            if system:
                payload["system"] = system
            if self.think is False:
                payload["think"] = False
            t0 = time.time()
            try:
                js = self._open("/api/generate", payload, timeout=timeout)
                elapsed_ms = int((time.time() - t0) * 1000)
                text = js.get("response") or ""
                data = self._extract_json(text)
                if data is None:
                    last_err = f"{model}: empty/non-JSON response (eval={js.get('eval_count')}, done={js.get('done_reason')})"
                    continue
                return {"ok": True, "data": data, "model": model, "elapsed_ms": elapsed_ms, "raw": text[:2000]}
            except Exception as e:  # noqa: BLE001
                last_err = f"{model}: {type(e).__name__}: {str(e)[:160]}"
        return {"ok": False, "error": last_err or "no model", "model": ""}

    def translate_text(self, text: str, target: str = "zh-CN") -> dict[str, Any]:
        prompt = (
            "/no_think 把下面文本翻译成简体中文" + ("（保留 CVE/GHSA/包名/项目名等专有名词原文）" if target.startswith("zh") else f"（目标语言 {target}）") +
            "，只输出严格 JSON：{\"translated\":\"译文\"}。\n文本：" + (text or "")[:1500]
        )
        res = self.generate_json(prompt, system="你是开源安全情报翻译器，只输出 JSON。", num_predict=320, timeout=60)
        if res.get("ok") and isinstance(res.get("data"), dict):
            out = str(res["data"].get("translated") or "").strip()
            if out:
                return {"ok": True, "translated": out, "model": res["model"], "elapsed_ms": res.get("elapsed_ms", 0)}
        return {"ok": False, "error": res.get("error", "translate failed"), "translated": ""}


def _norm_severity(value: Any) -> str | None:
    s = str(value or "").strip().lower()
    m = {"严重": "critical", "高危": "high", "中危": "medium", "低危": "low", "信息": "info",
         "critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info", "moderate": "medium"}
    return m.get(s)


def _norm_category(value: Any) -> str | None:
    s = str(value or "").strip()
    if s in CATEGORIES:
        return s
    if s in CATEGORY_BY_LABEL:
        return CATEGORY_BY_LABEL[s]
    for k, v in CATEGORIES.items():
        if v["label"] in s or s in v["label"]:
            return k
    return None


def _norm_ecosystems(values: Any) -> list[str]:
    if not isinstance(values, list):
        values = [values] if values else []
    canon = {e.lower(): e for e in ["npm", "PyPI", "Maven", "Go", "Rust", "NuGet", "RubyGems", "PHP", "Linux", "Kubernetes",
                                    "Docker", "WordPress", "Apache", "OpenSSL", "Chrome", "Windows", "Android", "macOS", "Git",
                                    "SSH", "cURL", "PostgreSQL", "MySQL", "Redis", "nginx", "AI/ML"]}
    alias = {"pip": "PyPI", "python": "PyPI", "crates": "Rust", "cargo": "Rust", "golang": "Go", "kubernetes": "Kubernetes",
             "k8s": "Kubernetes", "wordpress": "WordPress", "apache": "Apache", "openssl": "OpenSSL", "chrome": "Chrome",
             "chromium": "Chrome", "microsoft": "Windows", "curl": "cURL", "postgres": "PostgreSQL", "postgresql": "PostgreSQL",
             "ai": "AI/ML", "ml": "AI/ML", "pytorch": "AI/ML", "huggingface": "AI/ML"}
    out = []
    for v in values:
        s = str(v or "").strip().lower()
        if not s:
            continue
        c = canon.get(s) or alias.get(s)
        if c is None:
            # substring match
            for k, disp in list(canon.items()) + list(alias.items()):
                if k and k in s:
                    c = disp
                    break
        if c and c not in out:
            out.append(c)
    return out[:6]


def enrich_article(conn, row, client: LLMClient) -> dict[str, Any]:
    """Enrich one article with the local small model; updates DB row."""
    cfg = settings().get("llm", {})
    max_chars = int(cfg.get("max_summary_chars", 480))
    title = row["title"] or ""
    summary = (row["summary"] or "")[:max_chars]
    cve_ids = []
    try:
        cve_ids = json.loads(row["cve_ids"] or "[]")
    except Exception:
        pass
    prompt = (
        "/no_think 请分析下面这条开源安全情报，输出严格 JSON。\n"
        f"来源：{row['source_name']}；发布时间：{row['published_at']}；规则初判类别：{CATEGORIES.get(row['category'], {}).get('label', row['category'])}；"
        f"规则初判等级：{row['severity']}；CVE：{', '.join(cve_ids) or '无'}；KEV在野利用：{'是' if row['is_kev'] else '否'}。\n"
        f"标题：{title}\n摘要：{summary or '（无）'}\n\n"
        f"输出结构：{ENRICH_SCHEMA}"
    )
    res = client.generate_json(prompt, system=SYSTEM_ENRICH, num_predict=int(cfg.get("num_predict", 420)))
    now = iso()
    if not res.get("ok") or not isinstance(res.get("data"), dict):
        attempts = int(row["llm_attempts"] or 0) + 1
        status = "failed" if attempts >= 2 else "retry"
        err = str(res.get("error") or "invalid response")[:300]
        conn.execute("UPDATE articles SET llm_status=?, llm_attempts=?, llm_json=? WHERE id=?",
                     (status, attempts, json.dumps({"error": err}, ensure_ascii=False), row["id"]))
        conn.commit()
        return {"ok": False, "id": row["id"], "status": status, "error": err}

    data = res["data"]
    rule_sev = row["severity"] if row["severity"] in SEVERITIES else "info"
    llm_sev = _norm_severity(data.get("severity"))
    final_sev = rule_sev
    if llm_sev and SEVERITIES[llm_sev]["rank"] > SEVERITIES[rule_sev]["rank"]:
        final_sev = llm_sev
    if row["is_kev"] and SEVERITIES[final_sev]["rank"] < SEVERITIES["high"]["rank"]:
        final_sev = "high"

    llm_cat = _norm_category(data.get("category"))
    cat = llm_cat or row["category"] or "news"
    if row["is_kev"]:
        cat = "exploited"
    if row["is_malicious"] and cat in ("vuln", "news", "supply"):
        cat = "malicious"

    title = row["title"] or ""
    source_lang = "zh" if re.search(r"[\u4e00-\u9fff]", title) else "en"
    title_zh = str(data.get("title_zh") or "").strip()[:120]
    if source_lang == "zh":
        title_zh = title
    summary_zh = str(data.get("summary_zh") or "").strip()[:260]

    def _load_list(col: str) -> list[str]:
        try:
            v = json.loads(row[col] or "[]")
            return v if isinstance(v, list) else []
        except Exception:
            return []

    old_affected = _load_list("affected")
    new_affected = [str(x).strip()[:60] for x in (data.get("affected") or []) if str(x).strip()]
    affected = []
    for x in new_affected + old_affected:
        if x and x.lower() not in [a.lower() for a in affected]:
            affected.append(x)
    affected = affected[:5]

    old_eco = _load_list("ecosystems")
    new_eco = _norm_ecosystems(data.get("ecosystem"))
    # only accept LLM-guessed ecosystems that have textual evidence in title/summary (limits hallucinated tags)
    evidenced = set(extract_ecosystems(title + " " + summary))
    new_eco = [e for e in new_eco if e in evidenced]
    eco = []
    for x in new_eco + old_eco:
        if x and x not in eco:
            eco.append(x)
    eco = eco[:6]

    old_tags = _load_list("tags")
    new_tags = [str(x).strip()[:24] for x in (data.get("tags") or []) if str(x).strip()]
    tags = []
    for x in old_tags + new_tags:
        if x and x.lower() not in [t.lower() for t in tags]:
            tags.append(x)
    tags = tags[:8]

    weight = compute_weight(final_sev, is_kev=bool(row["is_kev"]), is_malicious=bool(row["is_malicious"]),
                            category=cat, source_group=row["source_group"] or "", has_cve=bool(cve_ids))
    llm_doc = {
        "title_zh": title_zh, "summary_zh": summary_zh, "category": data.get("category"), "severity": data.get("severity"),
        "affected": new_affected, "ecosystem": data.get("ecosystem"), "tags": new_tags,
        "applied": {"category": cat, "severity": final_sev},
    }
    conn.execute(
        """UPDATE articles SET title_zh=?, summary_zh=?, category=?, severity=?, affected=?, ecosystems=?, tags=?, weight=?,
           llm_status='done', llm_attempts=?, llm_model=?, llm_at=?, llm_json=? WHERE id=?""",
        (title_zh, summary_zh, cat, final_sev, json.dumps(affected, ensure_ascii=False), json.dumps(eco, ensure_ascii=False),
         json.dumps(tags, ensure_ascii=False), weight, int(row["llm_attempts"] or 0) + 1, res["model"], now,
         json.dumps(llm_doc, ensure_ascii=False)[:4000], row["id"]),
    )
    conn.commit()
    return {"ok": True, "id": row["id"], "status": "done", "model": res["model"], "elapsed_ms": res.get("elapsed_ms", 0),
            "category": cat, "severity": final_sev}


def pending_count(conn) -> dict[str, int]:
    row = conn.execute(
        "SELECT SUM(CASE WHEN llm_status='pending' THEN 1 ELSE 0 END) AS pending, "
        "SUM(CASE WHEN llm_status='retry' THEN 1 ELSE 0 END) AS retry, "
        "SUM(CASE WHEN llm_status='done' THEN 1 ELSE 0 END) AS done, "
        "SUM(CASE WHEN llm_status='failed' THEN 1 ELSE 0 END) AS failed, "
        "SUM(CASE WHEN llm_status='skipped' THEN 1 ELSE 0 END) AS skipped FROM articles"
    ).fetchone()
    return {k: int(row[k] or 0) for k in ("pending", "retry", "done", "failed", "skipped")}
