# -*- coding: utf-8 -*-
"""Probe candidate open-source-security intel sources (RSS/Atom/JSON/HTML).

Outputs scripts/probe_results.json. Stdlib only.
"""
from __future__ import annotations

import gzip
import json
import re
import time
import urllib.error
import urllib.request
import zlib
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROXY = "http://127.0.0.1:7897"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/<IP> Safari/537.36 SecPulse/1.0")

CANDIDATES = [
    # --- advisories / CVE ---
    {"id": "cisa-kev", "name": "CISA KEV", "group": "advisory", "kind": "cisa_kev", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
    {"id": "cisa-adv", "name": "CISA Cybersecurity Advisories", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"},
    {"id": "gh-advisories", "name": "GitHub Security Advisories", "group": "advisory", "kind": "github_advisories", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://api.github.com/advisories?per_page=50&sort=published&direction=desc"},
    {"id": "gh-adb-commits", "name": "GitHub Advisory Database (commits)", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://github.com/github/advisory-database/commits/main.atom"},
    {"id": "cvelistv5-commits", "name": "CVE List V5 (commits)", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://github.com/CVEProject/cvelistV5/commits/main.atom"},
    {"id": "nvd-rss", "name": "NVD Analyzed RSS", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss-analyzed.xml"},
    {"id": "nvd-api", "name": "NVD CVE API 2.0", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=5"},
    {"id": "ubuntu-usn", "name": "Ubuntu Security Notices", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://ubuntu.com/security/notices/rss.xml"},
    {"id": "rustsec-commits", "name": "RustSec Advisory DB (commits)", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://github.com/rustsec/advisory-db/commits/main.atom"},
    {"id": "govulndb-commits", "name": "Go vulndb (commits)", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://github.com/golang/vulndb/commits/master.atom"},
    {"id": "oss-security", "name": "oss-security mailing list", "group": "advisory", "kind": "openwall", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.openwall.com/lists/oss-security/"},
    {"id": "msrc-cvrf", "name": "MSRC Security Updates (CVRF API)", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://api.msrc.microsoft.com/cvrf/v3.0/updates"},
    {"id": "exploitdb", "name": "Exploit-DB", "group": "advisory", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.exploit-db.com/rss.xml"},
    # --- supply chain / malicious packages / OSS security orgs ---
    {"id": "ossf-malicious", "name": "OpenSSF Malicious Packages", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://github.com/ossf/malicious-packages/commits/main.atom"},
    {"id": "openssf-blog", "name": "OpenSSF Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://openssf.org/blog/feed/"},
    {"id": "socket-blog", "name": "Socket Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://socket.dev/blog/rss.xml"},
    {"id": "snyk-blog", "name": "Snyk Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://snyk.io/blog/feed/"},
    {"id": "sonatype-blog", "name": "Sonatype Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://blog.sonatype.com/rss.xml"},
    {"id": "endorlabs-blog", "name": "Endor Labs Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.endorlabs.com/blog/rss.xml"},
    {"id": "semgrep-blog", "name": "Semgrep Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://semgrep.dev/blog/rss.xml"},
    {"id": "jfrog-blog", "name": "JFrog Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://jfrog.com/blog/feed/"},
    {"id": "checkmarx-blog", "name": "Checkmarx Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://checkmarx.com/blog/feed/"},
    {"id": "reversinglabs-blog", "name": "ReversingLabs Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.reversinglabs.com/blog/rss.xml"},
    {"id": "phylum-blog", "name": "Phylum Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://blog.phylum.io/rss/"},
    {"id": "trailofbits-blog", "name": "Trail of Bits Blog", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://blog.trailofbits.com/feed/"},
    {"id": "github-security-blog", "name": "GitHub Blog · Security", "group": "supply", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://github.blog/tag/security/feed/"},
    # --- research / vendor / media ---
    {"id": "thehackernews", "name": "The Hacker News", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "direct", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"id": "bleepingcomputer", "name": "BleepingComputer", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.bleepingcomputer.com/feed/"},
    {"id": "krebs", "name": "Krebs on Security", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://krebsonsecurity.com/feed/"},
    {"id": "sans-isc", "name": "SANS ISC", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://isc.sans.edu/rssfeed_full.xml"},
    {"id": "talos", "name": "Cisco Talos", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://blog.talosintelligence.com/rss/"},
    {"id": "unit42", "name": "Unit 42", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://unit42.paloaltonetworks.com/feed/"},
    {"id": "therecord", "name": "The Record", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://therecord.media/feed"},
    {"id": "securityweek", "name": "SecurityWeek", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.securityweek.com/feed/"},
    {"id": "helpnetsecurity", "name": "Help Net Security", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.helpnetsecurity.com/feed/"},
    {"id": "googlesec-blog", "name": "Google Online Security Blog", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://security.googleblog.com/feeds/posts/default"},
    {"id": "projectzero", "name": "Google Project Zero", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://googleprojectzero.blogspot.com/feeds/posts/default"},
    {"id": "mozilla-security", "name": "Mozilla Security Blog", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://blog.mozilla.org/security/feed/"},
    {"id": "msrc-blog", "name": "Microsoft Security Response Center", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://msrc.microsoft.com/blog/feed/"},
    {"id": "lwn", "name": "LWN.net Headlines", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://lwn.net/headlines/rss"},
    {"id": "darkreading", "name": "Dark Reading", "group": "media", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://www.darkreading.com/rss.xml"},
    {"id": "citizenlab", "name": "Citizen Lab", "group": "research", "kind": "rss", "lang": "en", "zone": "global", "prefer": "proxy", "url": "https://citizenlab.ca/feed/"},
    # --- Chinese ---
    {"id": "freebuf", "name": "FreeBuf", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://www.freebuf.com/feed"},
    {"id": "seebug-paper", "name": "Seebug Paper", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://paper.seebug.org/rss/"},
    {"id": "anquanke", "name": "安全客", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://www.anquanke.com/feed"},
    {"id": "anquanke-rss", "name": "安全客 RSS", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://www.anquanke.com/rss"},
    {"id": "xz-aliyun", "name": "先知社区", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://xz.aliyun.com/feed"},
    {"id": "secrss", "name": "安全内参", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://www.secrss.com/feed"},
    {"id": "chaitin-blog", "name": "长亭科技 Blog", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://blog.chaitin.cn/feed.xml"},
    {"id": "oscs", "name": "OSCS 开源安全", "group": "cn", "kind": "rss", "lang": "zh", "zone": "cn", "prefer": "direct", "url": "https://www.oscs1024.com/feed"},
]


def decode_body(raw: bytes, enc: str = "") -> bytes:
    enc = (enc or "").lower()
    if raw[:2] == b"\x1f\x8b" or "gzip" in enc:
        try:
            return gzip.decompress(raw)
        except Exception:
            pass
    if "deflate" in enc or raw[:1] == b"\x78":
        try:
            return zlib.decompress(raw)
        except Exception:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                pass
    return raw


def fetch(url: str, use_proxy: bool, timeout: float = 20.0, method: str = "GET", data: bytes | None = None, headers: dict | None = None):
    handlers = []
    if use_proxy:
        handlers.append(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    h = {"User-Agent": UA, "Accept": "application/rss+xml, application/atom+xml, application/json, text/xml, */*",
         "Accept-Encoding": "gzip, deflate", "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h, method=method, data=data)
    t0 = time.time()
    with opener.open(req, timeout=timeout) as r:
        raw = r.read(8_000_000)
        ctype = r.headers.get("Content-Type", "")
        status = r.status
        enc = r.headers.get("Content-Encoding", "")
    raw = decode_body(raw, enc)
    return status, raw, ctype, time.time() - t0


def local(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def parse_feed(raw: bytes):
    try:
        root = ET.fromstring(raw)
    except Exception as e:
        return None, f"xml-fail: {str(e)[:80]}"
    items = []
    root_name = local(root.tag)
    if root_name == "feed":  # Atom
        for ent in root:
            if local(ent.tag) != "entry":
                continue
            title = link = pub = ""
            for ch in ent:
                n = local(ch.tag)
                if n == "title":
                    title = "".join(ch.itertext()).strip()
                elif n == "link":
                    href = ch.attrib.get("href") or (ch.text or "").strip()
                    rel = ch.attrib.get("rel", "alternate")
                    if href and (rel == "alternate" or not link):
                        link = href
                elif n in ("published", "updated") and not pub:
                    pub = (ch.text or "").strip()
            items.append({"title": title[:200], "link": link[:300], "pub": pub[:40]})
    else:  # RSS / RDF
        for it in root.iter():
            if local(it.tag) != "item":
                continue
            title = link = pub = ""
            for ch in it:
                n = local(ch.tag)
                if n == "title":
                    title = "".join(ch.itertext()).strip()
                elif n == "link":
                    link = (ch.text or "").strip() or ch.attrib.get("href", "")
                elif n in ("pubdate", "published", "updated", "date") and not pub:
                    pub = "".join(ch.itertext()).strip()
            items.append({"title": title[:200], "link": link[:300], "pub": pub[:40]})
    return items, "ok"


def parse_cisa_kev(raw: bytes):
    js = json.loads(raw.decode("utf-8", "replace"))
    vulns = js.get("vulnerabilities") or []
    items = []
    for v in sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:5]:
        items.append({"title": f"{v.get('cveID')} {v.get('vendorProject','')} {v.get('product','')} {v.get('vulnerabilityName','')}"[:180],
                      "link": "https://nvd.nist.gov/vuln/detail/" + str(v.get("cveID")), "pub": v.get("dateAdded", "")})
    return items, "ok", len(vulns)


def parse_github_advisories(raw: bytes):
    js = json.loads(raw.decode("utf-8", "replace"))
    items = []
    for a in js[:5]:
        items.append({"title": f"{a.get('ghsa_id','')} {a.get('summary','')}"[:180],
                      "link": a.get("html_url", ""), "pub": a.get("published_at", "")})
    return items, "ok", len(js)


def parse_openwall(raw: bytes):
    txt = raw.decode("utf-8", "replace")
    rows = re.findall(r'<a href="(/lists/oss-security/\d{4}/\d{2}/\d{2}/[^"]+)">([^<]+)</a>', txt)
    items = [{"title": re.sub(r"\s+", " ", t).strip()[:200], "link": "https://www.openwall.com" + h, "pub": ""} for h, t in rows[:5]]
    return items, "ok", len(rows)


def probe(c: dict) -> dict:
    prefer = c.get("prefer", "proxy")
    order = [True, False] if prefer == "proxy" else [False, True]
    last_err = ""
    for use_proxy in order:
        try:
            method = "GET"
            data = None
            headers = None
            if c["kind"] == "github_advisories":
                headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            st, raw, ctype, sec = fetch(c["url"], use_proxy, method=method, data=data, headers=headers)
            mode = "proxy" if use_proxy else "direct"
            if c["kind"] == "cisa_kev":
                items, res, total = parse_cisa_kev(raw)
            elif c["kind"] == "github_advisories":
                items, res, total = parse_github_advisories(raw)
            elif c["kind"] == "openwall":
                items, res, total = parse_openwall(raw)
            elif c["kind"] == "rss":
                items, res = parse_feed(raw)
                total = len(items) if items is not None else 0
                if items is None:
                    return {"id": c["id"], "name": c["name"], "group": c["group"], "url": c["url"], "status": st,
                            "mode": mode, "ctype": ctype[:50], "bytes": len(raw), "sec": round(sec, 2),
                            "items": 0, "total": 0, "result": res, "first": "", "last": ""}
            else:
                return {"id": c["id"], "error": "unknown kind"}
            return {"id": c["id"], "name": c["name"], "group": c["group"], "url": c["url"], "status": st,
                    "mode": mode, "ctype": ctype[:50], "bytes": len(raw), "sec": round(sec, 2),
                    "items": len(items or []), "total": total, "result": "ok" if items else "empty",
                    "first": (items[0]["title"] if items else ""), "last": (items[-1]["pub"] if items else ""),
                    "sample_pub": (items[0]["pub"] if items else "")}
        except urllib.error.HTTPError as e:
            last_err = f"http-{e.code}"
            if e.code in (401, 403, 404, 410):
                # try other mode once, then stop
                continue
        except Exception as e:  # noqa: BLE001
            msg = str(e).replace("\n", " ")[:100]
            last_err = f"{type(e).__name__}: {msg}"
    return {"id": c["id"], "name": c["name"], "group": c["group"], "url": c["url"], "status": 0,
            "mode": "", "items": 0, "total": 0, "result": "FAIL " + last_err}


def main():
    out = []
    for c in CANDIDATES:
        r = probe(c)
        out.append(r)
        flag = "OK " if r.get("result") == "ok" else "ERR"
        print(f"{flag} {r['id']:<20} items={r.get('items', 0):<4} total={r.get('total', 0):<5} "
              f"{r.get('sec', '-')}s {r.get('mode', '')} {r.get('result', '')} | {str(r.get('first', ''))[:60]}")
    Path(__file__).with_name("probe_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    ok = sum(1 for r in out if r.get("result") == "ok")
    print(f"\nSUMMARY ok={ok}/{len(out)}")


if __name__ == "__main__":
    main()
