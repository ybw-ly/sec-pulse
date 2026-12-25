# -*- coding: utf-8 -*-
"""End-to-end browser test with Playwright (system Chrome) for SecPulse.

Usage: python browser_test.py [base_url]
Writes screenshots to docs/shots/final-*.png and results to docs/browser_test_results.json
"""
from __future__ import annotations

import json
import sys
import time
import urllib.parse
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8779"
ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "shots"
SHOTS.mkdir(parents=True, exist_ok=True)
RESULTS: list[dict] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    RESULTS.append({"name": name, "pass": bool(cond), "detail": detail})
    print(("PASS " if cond else "FAIL ") + name + ((" | " + detail) if detail else ""), flush=True)
    return bool(cond)


def run() -> int:
    t0 = time.time()
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True, args=["--no-proxy-server"])
        ctx = browser.new_context(viewport={"width": 1600, "height": 1100}, locale="zh-CN")
        page = ctx.new_page()
        errors: list[str] = []

        def on_console(m):
            if m.type == "error" and "Failed to load resource" not in m.text:
                errors.append("console: " + m.text[:200])

        page.on("pageerror", lambda e: errors.append("pageerror: " + str(e)[:200]))
        page.on("console", on_console)

        # ============================ INDEX ============================
        page.goto(BASE + "/", wait_until="domcontentloaded")
        page.wait_for_selector(".card", timeout=25000)
        page.wait_for_function("() => document.querySelector('#pNum').textContent.trim() !== '—'", timeout=15000)
        check("index title", "开源安全脉冲" in page.title(), page.title())
        check("index loads cards", page.locator("#timeline .card").count() >= 5, f"cards={page.locator('#timeline .card').count()}")
        check("index pulse number", page.locator("#pNum").inner_text().strip() not in ("—", "0"), page.locator("#pNum").inner_text())
        check("index hero stats populated", page.locator("#hsCrit").inner_text().strip() != "—" and page.locator("#hsLlm").inner_text().strip() != "—")
        check("index spark 7 cols", page.locator("#spark .spark-col").count() == 7)
        check("index category bars", page.locator("#catBars .cat-bar").count() >= 1, str(page.locator("#catBars .cat-bar").count()))
        check("index llm pill on", "on" in (page.locator("#llmPill").get_attribute("class") or ""), page.locator("#llmText").inner_text())

        # switch to 7d for richer data
        def go_7d():
            with page.expect_response(lambda r: "/api/articles?" in r.url and "window=7d" in r.url, timeout=15000):
                page.click('#winGrid [data-win="7d"]')
            page.wait_for_timeout(700)

        go_7d()
        total_7d = page.locator("#resTotal").inner_text().strip()
        check("window 7d", "active" in (page.locator('#winGrid [data-win="7d"]').get_attribute("class") or "") and int(total_7d) > 50, f"total={total_7d}")
        check("llm enriched tags present", page.locator(".llm-tag").count() >= 1, f"tags={page.locator('.llm-tag').count()}")

        # category filter
        with page.expect_response(lambda r: "/api/articles?" in r.url and "category=vuln" in r.url, timeout=15000):
            page.click('#catList [data-cat="vuln"]')
        page.wait_for_timeout(600)
        pills = page.locator("#timeline .card .card-top .pill.cat-vuln").count()
        total_vuln = page.locator("#resTotal").inner_text().strip()
        check("filter category=vuln", pills > 0 and pills == page.locator("#timeline .card").count(), f"total={total_vuln}, cards={pills}")
        check("active chip category", "漏洞公告" in page.locator("#activeChips").inner_text())

        # combined ecosystem filter (ecosystem chips come from stats)
        eco_btn = page.locator("#ecoList [data-eco]").first
        eco_name = (eco_btn.get_attribute("data-eco") or "").strip() if eco_btn.count() else ""
        if eco_name:
            with page.expect_response(lambda r: "/api/articles?" in r.url and "ecosystem=" in r.url, timeout=15000):
                eco_btn.click()
            page.wait_for_timeout(500)
            check("filter ecosystem combined", page.locator("#resetBtn").count() == 1 and page.locator(".achip").count() >= 2, f"eco={eco_name}, total={page.locator('#resTotal').inner_text()}")
        else:
            check("filter ecosystem combined", False, "no ecosystem chip")

        # reset
        with page.expect_response(lambda r: "/api/articles?" in r.url and "category=" not in r.url and "ecosystem=" not in r.url, timeout=15000):
            page.click("#resetBtn")
        page.wait_for_timeout(600)
        check("reset filters", page.locator(".achip").count() == 0 and page.locator("#timeline .card").count() >= 10)
        go_7d()

        # quick KEV filter
        with page.expect_response(lambda r: "/api/articles?" in r.url and "kev=1" in r.url, timeout=15000):
            page.click('[data-quick="kev"]')
        page.wait_for_timeout(600)
        kev_pills = page.locator("#timeline .card .pill.kev").count()
        kev_cards = page.locator("#timeline .card").count()
        check("quick filter KEV", kev_cards > 0 and kev_pills == kev_cards, f"cards={kev_cards}, pills={kev_pills}")
        with page.expect_response(lambda r: "/api/articles?" in r.url and "kev=1" not in r.url, timeout=15000):
            page.click('[data-quick="kev"]')
        page.wait_for_timeout(500)

        # search
        with page.expect_response(lambda r: "/api/articles?" in r.url and "q=" in r.url, timeout=15000):
            page.fill("#q", "CVE-2026")
            page.press("#q", "Enter")
        page.wait_for_timeout(600)
        body_txt = page.locator("#timeline").inner_text()
        check("search CVE-2026", "CVE-2026" in body_txt and page.locator("#timeline .card").count() >= 1, f"total={page.locator('#resTotal').inner_text()}")
        with page.expect_response(lambda r: "/api/articles?" in r.url and "q=" not in r.url, timeout=15000):
            page.click("#resetBtn")
        page.wait_for_timeout(500)
        go_7d()

        # sort latest & severity
        with page.expect_response(lambda r: "/api/articles?" in r.url and "sort=latest" in r.url, timeout=15000):
            page.click('#sortSeg [data-sort="latest"]')
        page.wait_for_timeout(400)
        check("sort latest", "active" in (page.locator('#sortSeg [data-sort="latest"]').get_attribute("class") or ""))
        with page.expect_response(lambda r: "/api/articles?" in r.url and "sort=severity" in r.url, timeout=15000):
            page.click('#sortSeg [data-sort="severity"]')
        page.wait_for_timeout(400)
        check("sort severity", "active" in (page.locator('#sortSeg [data-sort="severity"]').get_attribute("class") or ""))

        # load more
        before = page.locator("#timeline .card").count()
        with page.expect_response(lambda r: "/api/articles?" in r.url and "offset=30" in r.url, timeout=15000):
            page.click("#moreBtn")
        page.wait_for_timeout(600)
        after = page.locator("#timeline .card").count()
        check("load more", after > before, f"{before} -> {after}")

        # detail modal
        page.locator(".js-detail").first.click()
        page.wait_for_selector("#modal:not(.hidden) .m-article-title", timeout=15000)
        mtitle = page.locator("#modal .m-article-title").inner_text().strip()
        check("article detail modal", len(mtitle) > 3, mtitle[:40])
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)

        # back to 24h and refresh sources
        with page.expect_response(lambda r: "/api/articles?" in r.url and "window=24h" in r.url, timeout=15000):
            page.click('#activeChips [data-clear="window"]')
        page.wait_for_timeout(600)
        check("clear window chip -> 24h", "active" in (page.locator('#winGrid [data-win="24h"]').get_attribute("class") or ""), page.locator("#resTotal").inner_text())
        page.screenshot(path=str(SHOTS / "final-index.png"), full_page=False)

        page.click("#refreshBtn")
        page.wait_for_selector(".toast.show", timeout=8000)
        toast1 = page.locator("#toast").inner_text()
        check("refresh button toast", len(toast1) > 0, toast1[:40])
        page.wait_for_function("() => !document.querySelector('#refreshBtn').disabled && document.querySelector('#refreshBtn').textContent.includes('刷新源')", timeout=90000)
        page.wait_for_timeout(800)
        check("refresh button finishes", True, page.locator("#toast").inner_text()[:60])

        # ============================ RADAR ============================
        page.goto(BASE + "/radar.html", wait_until="domcontentloaded")
        page.wait_for_selector("#kevList .kev-item", timeout=20000)
        page.wait_for_selector("#topList .rank-row", timeout=15000)
        page.wait_for_timeout(600)
        check("radar kev items", page.locator("#kevList .kev-item").count() >= 5, str(page.locator("#kevList .kev-item").count()))
        check("radar top vulns", page.locator("#topList .rank-row").count() >= 5, str(page.locator("#topList .rank-row").count()))
        check("radar ecosystems bars", page.locator("#ecoBars .bar-row").count() >= 3, str(page.locator("#ecoBars .bar-row").count()))
        check("radar project cloud", page.locator("#projCloud .chip").count() >= 5, str(page.locator("#projCloud .chip").count()))
        check("radar mal list", page.locator("#malList .rank-row").count() >= 1, str(page.locator("#malList .rank-row").count()))
        page.screenshot(path=str(SHOTS / "final-radar.png"), full_page=False)
        proj = page.locator("#projCloud .chip").first
        proj_name = (proj.inner_text() or "").split("×")[0].strip()
        proj.click()
        page.wait_for_url("**/?q=*", timeout=10000)
        page.wait_for_selector(".card", timeout=15000)
        check("radar project click -> search", "q=" in page.url and page.input_value("#q") == proj_name, proj_name)

        # ============================ BRIEFING ============================
        page.goto(BASE + "/briefing.html", wait_until="domcontentloaded")
        page.wait_for_selector(".lead-item", timeout=20000)
        page.wait_for_selector("#briefStats .stat-card, .brief-stats .stat-card", timeout=10000)
        check("briefing stats cards", page.locator(".brief-stats .stat-card").count() == 4)
        check("briefing sections", page.locator("#briefSections .brief-section").count() >= 5, str(page.locator("#briefSections .brief-section").count()))
        check("briefing lead items", page.locator("#briefSections .lead-item").count() >= 4, str(page.locator("#briefSections .lead-item").count()))
        try:
            page.wait_for_selector("#aiBody .ai-lead", timeout=40000)
            ai_ok = True
        except Exception:
            ai_ok = False
        check("briefing local model cached render", ai_ok and page.locator(".ai-bullets li").count() >= 3,
              f"bullets={page.locator('.ai-bullets li').count()}")
        n_before = page.locator(".ai-bullets li").count()
        page.click("#aiBtn")
        page.wait_for_function("() => !document.querySelector('#aiBtn').disabled && document.querySelector('#aiBtn').textContent.trim() === '重新生成'", timeout=120000)
        page.wait_for_timeout(400)
        n_after = page.locator(".ai-bullets li").count()
        check("briefing local model regenerate", n_after >= 3, f"bullets={n_before} -> {n_after}, model={page.locator('#aiModel').inner_text()[:60]}")
        check("briefing side panels", page.locator("#briefKev .kev-item").count() >= 1 and page.locator("#briefMal .rank-row").count() >= 1 and page.locator("#briefCov .bar-row").count() >= 3)
        with page.expect_response(lambda r: "/api/briefing?window=48h" in r.url, timeout=15000):
            page.click('#briefWinSeg [data-win="48h"]')
        page.wait_for_timeout(700)
        check("briefing window 48h", "48" in page.locator("#briefDate").inner_text(), page.locator("#briefDate").inner_text())
        page.screenshot(path=str(SHOTS / "final-briefing.png"), full_page=False)

        # ============================ SOURCES ============================
        page.goto(BASE + "/sources.html", wait_until="domcontentloaded")
        page.wait_for_selector("#srcBody tr", timeout=15000)
        page.wait_for_timeout(700)
        n_rows = page.locator("#srcBody tr").count()
        check("sources rows", n_rows >= 30, str(n_rows))
        check("sources summary cards", page.locator("#sumCards .stat-card").count() == 5)
        page.click('#groupTabs [data-group="supply"]')
        page.wait_for_timeout(300)
        n_sup = page.locator("#srcBody tr").count()
        sup_ok = page.evaluate("() => Array.from(document.querySelectorAll('#srcBody tr')).every(tr => tr.textContent.includes('供应链/生态'))")
        check("sources group filter supply", 0 < n_sup < n_rows and sup_ok, f"{n_rows} -> {n_sup}")
        page.click('#groupTabs [data-group=""]')
        page.wait_for_timeout(300)
        check("sources no error rows", page.locator("#srcBody .status-pill.err").count() == 0)
        page.screenshot(path=str(SHOTS / "final-sources.png"), full_page=False)

        check("no JS errors (desktop)", not errors, "; ".join(errors[:3]))
        ctx.close()

        # ============================ MOBILE ============================
        mctx = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True, locale="zh-CN")
        m = mctx.new_page()
        merrors: list[str] = []
        m.on("pageerror", lambda e: merrors.append(str(e)[:160]))
        m.goto(BASE + "/", wait_until="domcontentloaded")
        m.wait_for_selector(".card", timeout=25000)
        m.wait_for_timeout(900)
        sw = m.evaluate("() => document.documentElement.scrollWidth")
        iw = m.evaluate("() => window.innerWidth")
        check("mobile no horizontal overflow", sw <= iw + 1, f"scrollWidth={sw} innerWidth={iw}")
        check("mobile filters collapsed", not m.locator("#fgroups").is_visible())
        m.tap("#sideToggle")
        m.wait_for_timeout(300)
        check("mobile filters expand", m.locator("#fgroups").is_visible())
        with m.expect_response(lambda r: "/api/articles?" in r.url and "window=" in r.url, timeout=15000):
            m.tap('#winGrid [data-win="7d"]')
        m.wait_for_timeout(700)
        with m.expect_response(lambda r: "/api/articles?" in r.url and "category=vuln" in r.url, timeout=15000):
            m.tap('#catList [data-cat="vuln"]')
        m.wait_for_timeout(700)
        pills_m = m.locator("#timeline .card .card-top .pill.cat-vuln").count()
        check("mobile filter works", pills_m > 0 and pills_m == m.locator("#timeline .card").count(), f"cards={pills_m}")
        m.screenshot(path=str(SHOTS / "final-mobile.png"), full_page=False)
        check("no JS errors (mobile)", not merrors, "; ".join(merrors[:2]))
        mctx.close()
        browser.close()

    passed = sum(1 for r in RESULTS if r["pass"])
    out = {"base": BASE, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "elapsed_sec": round(time.time() - t0, 1),
           "passed": passed, "total": len(RESULTS), "results": RESULTS}
    (ROOT / "docs" / "browser_test_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nSUMMARY {passed}/{len(RESULTS)} PASS in {out['elapsed_sec']}s", flush=True)
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(run())
