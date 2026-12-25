# -*- coding: utf-8 -*-
"""Lexicon for open-source security intel: categories, severities, ecosystems, keywords."""
from __future__ import annotations

LEXICON_VERSION = "sec-lex-1.0"

CATEGORY_ORDER = ["exploited", "vuln", "supply", "malicious", "research", "tooling", "policy", "news"]
CATEGORIES = {
    "exploited": {"id": "exploited", "label": "在野利用", "color": "#ef4444", "desc": "已遭在野利用/KEV/0day"},
    "vuln": {"id": "vuln", "label": "漏洞公告", "color": "#fb923c", "desc": "CVE/GHSA/补丁与漏洞披露"},
    "supply": {"id": "supply", "label": "供应链安全", "color": "#c084fc", "desc": "开源生态/依赖/构建发布链"},
    "malicious": {"id": "malicious", "label": "恶意软件包", "color": "#f472b6", "desc": "投毒包/仿冒包/后门"},
    "research": {"id": "research", "label": "研究分析", "color": "#38bdf8", "desc": "攻防研究/威胁组织/技术分析"},
    "tooling": {"id": "tooling", "label": "工具与生态", "color": "#34d399", "desc": "开源安全工具/标准/社区"},
    "policy": {"id": "policy", "label": "政策合规", "color": "#facc15", "desc": "法规/监管/合规"},
    "news": {"id": "news", "label": "安全资讯", "color": "#94a3b8", "desc": "综合安全新闻"},
}
CATEGORY_LABELS = {k: v["label"] for k, v in CATEGORIES.items()}
CATEGORY_BY_LABEL = {v["label"]: k for k, v in CATEGORIES.items()}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITIES = {
    "critical": {"id": "critical", "label": "严重", "rank": 4, "color": "#ef4444"},
    "high": {"id": "high", "label": "高危", "rank": 3, "color": "#f97316"},
    "medium": {"id": "medium", "label": "中危", "rank": 2, "color": "#eab308"},
    "low": {"id": "low", "label": "低危", "rank": 1, "color": "#38bdf8"},
    "info": {"id": "info", "label": "信息", "rank": 0, "color": "#94a3b8"},
}
SEVERITY_LABELS = {k: v["label"] for k, v in SEVERITIES.items()}
SEVERITY_BASE = {"critical": 92.0, "high": 74.0, "medium": 54.0, "low": 34.0, "info": 20.0}

# ecosystem -> keyword patterns (lowercase)
ECOSYSTEM_PATTERNS: list[tuple[str, list[str]]] = [
    ("npm", ["npm", "node.js", "nodejs", "javascript package", "typescript package", " yarn", "pnpm"]),
    ("PyPI", ["pypi", "python package", "pip install", "django", "flask", "fastapi", "urllib3", "requests library", "python"]),
    ("Maven", ["maven", "java package", "spring boot", "spring framework", "log4j", "apache struts", "gradle", "java"]),
    ("Go", ["golang", " go module", "go package", "crypto/tls", "net/http"]),
    ("Rust", ["crates.io", "rust crate", "rustsec", "cargo ", "rust "]),
    ("NuGet", ["nuget", ".net package", "dotnet", "asp.net"]),
    ("RubyGems", ["rubygems", "ruby gem", "rails", "ruby on rails"]),
    ("PHP", ["composer", "php package", "packagist", "wordpress plugin", "drupal", "joomla", "laravel"]),
    ("Linux", ["linux kernel", "kernel", "ubuntu", "debian", "fedora", "systemd", "glibc", "netfilter", "bpf"]),
    ("Kubernetes", ["kubernetes", "k8s", "container escape", "helm chart", "openshift"]),
    ("Docker", ["docker", "container image", "containerd", "runc", "podman", "docker hub"]),
    ("WordPress", ["wordpress"]),
    ("Apache", ["apache httpd", "apache", "tomcat", "struts", "kafka", "spark", "druid", "pinot"]),
    ("OpenSSL", ["openssl", "tls certificate", "x.509"]),
    ("Chrome", ["chrome", "chromium", "v8 engine", "blink"]),
    ("Windows", ["windows", "microsoft", "msrc", "win32", "active directory"]),
    ("Android", ["android", "mediatek", "qualcomm"]),
    ("macOS", ["macos", "apple", "ios ", "webkit"]),
    ("Git", ["git ", "github", "gitlab", "gitea"]),
    ("SSH", ["openssh", " ssh ", "sshd"]),
    ("cURL", ["curl", "libcurl"]),
    ("PostgreSQL", ["postgresql", "postgres"]),
    ("MySQL", ["mysql", "mariadb"]),
    ("Redis", ["redis"]),
    ("nginx", ["nginx", "ingress-nginx"]),
    ("AI/ML", ["pytorch", "tensorflow", "hugging face", "huggingface", "llm", "model context protocol", " mcp ", "langchain", "ollama", "transformers"]),
]

# known open-source project names for rule-based extraction (lowercase -> display)
KNOWN_PROJECTS = {
    "linux kernel": "Linux Kernel", "kernel": "Linux Kernel", "openssl": "OpenSSL", "libssl": "OpenSSL", "curl": "curl", "libcurl": "curl",
    "log4j": "Apache Log4j", "log4j2": "Apache Log4j", "apache": "Apache", "tomcat": "Apache Tomcat", "struts": "Apache Struts",
    "nginx": "nginx", "ingress-nginx": "ingress-nginx", "openssh": "OpenSSH", "sudo": "sudo", "glibc": "glibc", "systemd": "systemd",
    "kubernetes": "Kubernetes", "k8s": "Kubernetes", "docker": "Docker", "containerd": "containerd", "runc": "runc", "podman": "Podman",
    "wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla", "laravel": "Laravel", "django": "Django", "flask": "Flask",
    "fastapi": "FastAPI", "rails": "Ruby on Rails", "node.js": "Node.js", "nodejs": "Node.js", "npm": "npm", "pypi": "PyPI",
    "react": "React", "next.js": "Next.js", "vite": "Vite", "webpack": "webpack", "lodash": "lodash", "axios": "axios",
    "urllib3": "urllib3", "requests": "requests", "jinja2": "Jinja2", "pandas": "pandas", "numpy": "NumPy", "pytorch": "PyTorch",
    "tensorflow": "TensorFlow", "huggingface": "Hugging Face", "hugging face": "Hugging Face", "langchain": "LangChain", "ollama": "Ollama",
    "git": "Git", "gitlab": "GitLab", "github": "GitHub", "gitea": "Gitea", "jenkins": "Jenkins", "grafana": "Grafana",
    "postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB", "redis": "Redis", "mongodb": "MongoDB", "sqlite": "SQLite",
    "chrome": "Chrome", "chromium": "Chromium", "v8": "V8", "firefox": "Firefox", "mozilla": "Mozilla", "webkit": "WebKit",
    "android": "Android", "windows": "Windows", "wireshark": "Wireshark", "vim": "Vim", "emacs": "Emacs", "php": "PHP",
    "python": "Python", "rust": "Rust", "golang": "Go", "java": "Java", "spring": "Spring", "tomcat": "Apache Tomcat",
    "kafka": "Apache Kafka", "spark": "Apache Spark", "hadoop": "Hadoop", "elasticsearch": "Elasticsearch", "kibana": "Kibana",
    "redis": "Redis", "electron": "Electron", "openssl": "OpenSSL", "putty": "PuTTY", "7-zip": "7-Zip", "7zip": "7-Zip",
    "ffmpeg": "FFmpeg", "libwebp": "libwebp", "libxml2": "libxml2", "libtiff": "libtiff", "sqlite3": "SQLite", "exim": "Exim",
    "postfix": "Postfix", "bind": "BIND", "dnsmasq": "dnsmasq", "samba": "Samba", "rsync": "rsync", "openssl": "OpenSSL",
    "chromium": "Chromium", "firmware": "", "toolkit": "",
}

CATEGORY_KEYWORDS = {
    "exploited": [
        "exploited in the wild", "actively exploited", "active exploitation", "in-the-wild exploitation", "in the wild",
        "known exploited", "cisa kev", "added to kev", "zero-day", "0-day", "0day", "exploitation attempts",
        "在野利用", "已遭利用", "遭到利用", "野外利用", "零日", "0day", "在野攻击", "被黑客利用", "已在实际环境中被利用",
    ],
    "malicious": [
        "malicious package", "malicious npm", "malicious pypi", "malicious crate", "malicious nuget", "malicious vs code",
        "typosquat", "typosquatting", "dependency confusion", "slopsquatting", "fake package", "rogue package", "malicious software package",
        "malicious python package", "malicious package campaign", "malicious packages", "compromised package", "package typosquatting",
        "恶意包", "恶意软件包", "投毒", "仿冒包", "恶意 npm", "恶意 pypi", "依赖混淆",
    ],
    "supply": [
        "supply chain", "supply-chain", "openssf", "slsa", "sbom", "sigstore", "package registry", "package ecosystem",
        "compromised maintainer", "maintainer account", "backdoored", "build system", "build pipeline", "ci/cd",
        "npm ecosystem", "pypi ecosystem", "crates.io", "rubygems", "packagist", "nuget", "maven central",
        "protestware", "source code compromise", "开源供应链", "开源软件供应链", "供应链", "组件安全", "依赖安全", "开源生态",
    ],
    "vuln": [
        "vulnerability", "vulnerabilities", "advisory", "advisories", "cve-", "ghsa-", "security flaw", "security issue",
        "remote code execution", "rce", "privilege escalation", "sql injection", "cross-site scripting", " xss", "csrf", "ssrf",
        "buffer overflow", "use-after-free", "out-of-bounds", "path traversal", "authentication bypass", "authorization bypass",
        "deserialization", "memory corruption", "denial of service", "does not properly", "improper", "uri validation", "bypass",
        "漏洞", "安全公告", "补丁", "修复", "远程代码执行", "命令执行", "提权", "权限提升", "注入", "越权", "跨站", "缓冲区溢出",
        "反序列化", "拒绝服务", "任意文件", "未授权访问", "安全更新",
    ],
    "policy": [
        "regulation", "regulatory", "compliance", "legislation", "lawmakers", "law ", "act ", "executive order", "sanction",
        "cyber resilience act", "cra", "nis2", "dora", "sec rule", "policy", "government", "ban ", "export control",
        "法规", "监管", "合规", "法案", "政策", "制裁", "国家标准", "网信办", "工信部", "漏洞管理",
    ],
    "tooling": [
        "open source tool", "launches", "released", "release ", "introducing", "introduces", "open-sources", "open sources",
        "scanner", "framework", "static analysis", "fuzzing", "oss-fuzz", "scorecard", "dependency review", "code scanning",
        "model context protocol", "plugin", "extension", "sdk", "cli", "benchmark", "security tool",
        "开源工具", "安全工具", "发布", "上线", "框架", "扫描器", "检测工具", "开源项目",
    ],
    "research": [
        "research", "analysis", "deep dive", "threat actor", "threat group", "apt", "campaign", "attack chain",
        "root cause", "exploit technique", "reverse engineering", "malware analysis", "telemetry", "report",
        "研究", "分析", "报告", "威胁组织", "攻击组织", "攻击链", "红队", "攻防", "样本分析", "溯源", "漏洞分析",
    ],
}

POLICY_RE = [r"\bregulation\b", r"\bcompliance\b", r"\blegislation\b", r"\blawmakers\b", r"\bsanction", r"\bexecutive order\b",
             r"\bcyber resilience act\b", r"\bnis2\b", r"法规", r"监管", r"合规", r"法案", r"政策", r"制裁"]
EXPLOIT_RE = [r"exploit(ed|ation|ing)? in the wild", r"actively exploit", r"active exploitation", r"known exploited",
              r"added to (the )?kev", r"zero[- ]day", r"\b0[- ]?day\b", r"在野利用", r"已遭利用", r"遭到利用", r"野外利用", r"零日", r"已在实际环境中被利用"]
MALICIOUS_RE = [r"malicious (npm |pypi |python |crate |nuget |vs ?code )?(package|packages|library)", r"typosquat", r"dependency confusion",
                r"slopsquat", r"fake package", r"rogue package", r"compromised package", r"malicious package", r"恶意包", r"投毒", r"仿冒包", r"依赖混淆"]

STRONG_SUPPLY = [
    "supply chain", "supply-chain", "供应链", "openssf", "slsa", "sbom", "sigstore", "package ecosystem",
    "compromised maintainer", "maintainer account", "build pipeline", "ci/cd", "protestware", "source code compromise",
    "package registry", "npm ecosystem", "pypi ecosystem", "开源生态", "malicious package", "typosquat", "dependency confusion",
    "slopsquatting", "fake package", "compromised package",
]

SEVERITY_CRITICAL_RE = [r"\bcritical\b(?!\s*(?:thinking|role|infrastructure|services?|data|assets?))", r"严重", r"\bpre-auth\b", r"unauthenticated remote", r"wormable"]
SEVERITY_HIGH_RE = [r"\bhigh[- ]severity\b", r"高危", r"\bremote code execution\b", r"\brce\b", r"privilege escalation", r"authentication bypass", r"auth bypass", r"actively exploited", r"exploited in the wild", r"use-after-free", r"远程代码执行", r"提权", r"越权"]
