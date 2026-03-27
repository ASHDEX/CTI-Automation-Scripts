"""
CTI Summarizer
==============
Architecture:
  URL  ──► scrape ──► Groq initial summary ─────────────────────► Groq final summary ──► JSON
                          │                                              ▲
                          └── extract CVEs ──► NVD / CISA KEV / CWE ───┘

No pip installs required — pure Python standard library.

Usage:
    python cti_summarizer.py "https://example.com/article"
    python cti_summarizer.py          # prompts for URL
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

MODEL_PRIORITY = [
    "llama-3.3-70b-versatile",
    "llama3-70b-8192",
    "mixtral-8x7b-32768",
    "llama3-8b-8192",
]

NVD_API      = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_API = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Article:
    url:   str
    title: str
    text:  str


# ---------------------------------------------------------------------------
# Minimal HTML parser (stdlib only — no bs4)
# ---------------------------------------------------------------------------

class _Node:
    """Lightweight DOM node."""
    __slots__ = ("tag", "attrs", "children", "text_chunks", "_dead")

    def __init__(self, tag: str, attrs: dict[str, str]) -> None:
        self.tag         = tag
        self.attrs       = attrs
        self.children:   list[_Node] = []
        self.text_chunks: list[str]  = []
        self._dead       = False

    def get(self, attr: str, default: str = "") -> str:
        return self.attrs.get(attr, default)

    def get_text(self, sep: str = "", strip: bool = False) -> str:
        parts: list[str] = []
        for chunk in self.text_chunks:
            parts.append(chunk.strip() if strip else chunk)
        for child in self.children:
            parts.append(child.get_text(sep, strip))
        return sep.join(p for p in parts if p)

    def decompose(self) -> None:
        self._dead = True
        self.children.clear()
        self.text_chunks.clear()

    def find(self, tag: str) -> "_Node | None":
        for child in self.children:
            if not child._dead and child.tag == tag:
                return child
            found = child.find(tag)
            if found:
                return found
        return None

    def find_all(self, tags: list[str] | str) -> list["_Node"]:
        if isinstance(tags, str):
            tags = [tags]
        result: list[_Node] = []
        for child in self.children:
            if child._dead:
                continue
            if child.tag in tags:
                result.append(child)
            result.extend(child.find_all(tags))
        return result


class MiniSoup(HTMLParser):
    VOID = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self._root   = _Node("__root__", {})
        self._stack  = [self._root]
        self.title   = None
        self.feed(html)

    # HTMLParser callbacks
    def handle_starttag(self, tag: str, attrs: list[tuple]) -> None:
        node = _Node(tag, dict(attrs))
        self._stack[-1].children.append(node)
        if tag not in self.VOID:
            self._stack.append(node)
        if tag == "title" and self.title is None:
            self.title = node

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID:
            return
        for i in range(len(self._stack) - 1, 0, -1):
            if self._stack[i].tag == tag:
                self._stack = self._stack[: i + 1]
                self._stack.pop()
                return

    def handle_data(self, data: str) -> None:
        if self._stack:
            self._stack[-1].text_chunks.append(data)

    # Convenience
    def __call__(self, tags: list[str]) -> list[_Node]:
        return self._root.find_all(tags)

    def find(self, tag: str) -> _Node | None:
        return self._root.find(tag)

    def get_text(self, separator: str = " ", strip: bool = False) -> str:
        return self._root.get_text(separator, strip)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    return ctx


def fetch_text(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
                return r.read().decode("utf-8", errors="replace")
        except Exception as exc:
            if attempt == 2:
                raise RuntimeError(f"GET {url} failed: {exc}") from exc
            time.sleep(2 ** attempt)
    return ""


def fetch_json(
    url: str,
    *,
    method: str = "GET",
    payload: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> Any:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    if payload:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=payload, headers=headers, method=method)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
                return json.loads(r.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            if attempt == 2:
                raise RuntimeError(f"{method} {url} failed: {exc}") from exc
            time.sleep(2 ** attempt)
    return {}


# ---------------------------------------------------------------------------
# Article scraping
# ---------------------------------------------------------------------------

def scrape_article(url: str) -> Article:
    html = fetch_text(url)
    soup = MiniSoup(html)

    title = ""
    if soup.title:
        title = soup.title.get_text(strip=True)
    if not title:
        h1 = soup.find("h1")
        title = h1.get_text(strip=True) if h1 else url

    for node in soup(["script", "style", "nav", "footer", "header",
                      "aside", "form", "noscript", "iframe", "svg"]):
        node.decompose()

    text = soup.get_text(separator=" ", strip=True)
    text = re.sub(r"\s{2,}", " ", text)

    # Truncate at "related / more articles" noise
    cutoff = re.compile(
        r"(?<!\w)(?:related\s+posts?|related\s+articles?|you\s+may\s+also\s+like|"
        r"more\s+cves?|more\s+articles?|similar\s+posts?|recommended\s+for\s+you|"
        r"also\s+read|keep\s+reading|trending\s+now|popular\s+posts?)(?!\w)",
        re.IGNORECASE,
    )
    m = cutoff.search(text)
    if m:
        text = text[: m.start()].strip()

    return Article(url=url, title=title, text=text)


# ---------------------------------------------------------------------------
# CVE extraction
# ---------------------------------------------------------------------------

def extract_cves(text: str) -> list[str]:
    found = re.findall(r"\bCVE-\d{4}-\d{4,7}\b", text, flags=re.IGNORECASE)
    seen:  set[str]  = set()
    out:   list[str] = []
    for c in found:
        up = c.upper()
        if up not in seen:
            seen.add(up)
            out.append(up)
    return out


# ---------------------------------------------------------------------------
# NVD + CWE enrichment
# ---------------------------------------------------------------------------

def fetch_nvd(cve_id: str) -> dict[str, Any]:
    """Return CVSS score/severity, description, and CWE IDs from NVD."""
    try:
        data = fetch_json(f"{NVD_API}?cveId={cve_id.upper()}", timeout=25)
        vuln = data.get("vulnerabilities", [{}])[0].get("cve", {})

        # CVSS
        score, sev = "N/A", "N/A"
        metrics = vuln.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                m     = metrics[key][0]["cvssData"]
                score = str(m.get("baseScore", "N/A"))
                sev   = str(m.get("baseSeverity", "N/A"))
                break

        # Description
        desc = ""
        for d in vuln.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        # CWE IDs
        cwes: list[str] = []
        for w in vuln.get("weaknesses", []):
            for d in w.get("description", []):
                val = d.get("value", "")
                if val.startswith("CWE-"):
                    if val not in cwes:
                        cwes.append(val)

        return {
            "cvss_score": score,
            "severity":   sev,
            "description": desc[:600],
            "cwes":        cwes,
        }
    except Exception:
        return {"cvss_score": "N/A", "severity": "N/A", "description": "", "cwes": []}


def fetch_cisa_kev() -> set[str]:
    """Return the set of CVE IDs in the CISA KEV catalog."""
    try:
        data = fetch_json(CISA_KEV_API, timeout=25)
        return {v["cveID"].upper() for v in data.get("vulnerabilities", []) if v.get("cveID")}
    except Exception:
        return set()


def enrich_cves(cves: list[str], kev_set: set[str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for cve in cves:
        print(f"    Enriching {cve}...")
        nvd = fetch_nvd(cve)
        out[cve] = {
            **nvd,
            "in_cisa_kev": cve in kev_set,
        }
        time.sleep(6)          # NVD public rate-limit: 5 req / 30 s
    return out


# ---------------------------------------------------------------------------
# Groq LLM
# ---------------------------------------------------------------------------

def pick_model(api_key: str) -> str:
    try:
        data = fetch_json(
            "https://api.groq.com/openai/v1/models",
            extra_headers={"Authorization": f"Bearer {api_key}"},
            timeout=10,
        )
        available = {m["id"] for m in data.get("data", [])}
        for m in MODEL_PRIORITY:
            if m in available:
                return m
    except Exception:
        pass
    return MODEL_PRIORITY[0]


def groq_complete(api_key: str, model: str, prompt: str) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type":  "application/json",
        "User-Agent":    USER_AGENT,
    }
    payload = json.dumps({
        "model":           model,
        "messages":        [{"role": "user", "content": prompt}],
        "temperature":     0.2,
        "response_format": {"type": "json_object"},
    }).encode()

    for attempt in range(5):
        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions",
            data=payload, headers=headers, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=80, context=_ctx()) as r:
                body = json.loads(r.read().decode())
                return json.loads(body["choices"][0]["message"]["content"])
        except urllib.error.HTTPError as e:
            if e.code == 429:
                wait = int(e.headers.get("retry-after", "30"))
                print(f"    [rate-limit] waiting {wait}s...")
                time.sleep(wait)
                continue
            if attempt == 4:
                raise RuntimeError(f"Groq HTTP {e.code}") from e
            time.sleep(5 * (attempt + 1))
        except json.JSONDecodeError:
            return {}
        except Exception as exc:
            if attempt == 4:
                raise RuntimeError(f"Groq error: {exc}") from exc
            time.sleep(5 * (attempt + 1))
    return {}


# ---------------------------------------------------------------------------
# Analysis — two-pass
# ---------------------------------------------------------------------------

INITIAL_SCHEMA = {
    "summary":           "4-6 sentence executive narrative",
    "key_points":        ["key point 1", "key point 2"],
    "affected_products": ["product or version"],
    "threat_actor":      ["actor name or 'Unknown'"],
    "attack_method":     "concise attack sequence",
    "recommended_actions": ["action 1"],
    "confidence":        "low|medium|high",
}

FINAL_SCHEMA = {
    **INITIAL_SCHEMA,
    "exploitation_status": {
        "CVE-XXXX-YYYY": {
            "cvss_score":   "score or N/A",
            "severity":     "severity or N/A",
            "in_cisa_kev":  True,
            "cwes":         ["CWE-XX"],
            "exploited":    "yes|no|unknown",
        }
    },
    "overall_risk":    "low|medium|high|critical",
    "analyst_notes":   "short analyst commentary",
}


def initial_summary(
    api_key: str,
    model:   str,
    article: Article,
) -> dict[str, Any]:
    prompt = (
        "You are a senior cyber threat intelligence analyst.\n"
        "Analyse the article and return a JSON object matching the schema exactly.\n"
        "Base analysis ONLY on provided evidence. No speculation.\n\n"
        f"SCHEMA:\n{json.dumps(INITIAL_SCHEMA, indent=2)}\n\n"
        f"ARTICLE TITLE: {article.title}\n\n"
        f"ARTICLE TEXT:\n{article.text[:5000]}"
    )
    return groq_complete(api_key, model, prompt)


def final_summary(
    api_key:       str,
    model:         str,
    article:       Article,
    initial:       dict[str, Any],
    enrichments:   dict[str, dict[str, Any]],
) -> dict[str, Any]:
    # Build a compact enrichment snapshot for the prompt
    snap = {
        cve: {
            "cvss_score":   d.get("cvss_score"),
            "severity":     d.get("severity"),
            "in_cisa_kev":  d.get("in_cisa_kev"),
            "cwes":         d.get("cwes"),
            "description":  d.get("description", "")[:300],
        }
        for cve, d in enrichments.items()
    }

    prompt = (
        "You are a senior CTI analyst performing a final advisory review.\n"
        "Refine the initial assessment using the CVE enrichment data below.\n"
        "Rules:\n"
        "1. Resolve any contradictions between the initial summary and enrichment.\n"
        "2. Mark in_cisa_kev=true CVEs as 'exploited: yes' in exploitation_status.\n"
        "3. Incorporate CWE weaknesses into the attack_method where relevant.\n"
        "4. Keep unknown as unknown — never invent facts.\n"
        "5. Return JSON matching the FINAL SCHEMA exactly.\n\n"
        f"FINAL SCHEMA:\n{json.dumps(FINAL_SCHEMA, indent=2)}\n\n"
        f"ARTICLE TITLE: {article.title}\n\n"
        f"INITIAL ANALYSIS:\n{json.dumps(initial, indent=2)}\n\n"
        f"CVE ENRICHMENT (NVD + CISA KEV + CWE):\n{json.dumps(snap, indent=2)}"
    )
    result = groq_complete(api_key, model, prompt)
    return result if result else initial


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def build_report(
    article:     Article,
    cves:        list[str],
    enrichments: dict[str, dict[str, Any]],
    initial:     dict[str, Any],
    final:       dict[str, Any],
) -> dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return {
        "report_meta": {
            "generated_at": now,
            "report_id":    f"CTI-{uuid.uuid4().hex[:8].upper()}",
            "source_url":   article.url,
            "source_title": article.title,
            "cve_count":    len(cves),
        },
        "cves":            cves,
        "enrichment":      enrichments,
        "initial_summary": initial,
        "final_summary":   final,
        "api_sources": {
            "nvd":      NVD_API,
            "cisa_kev": CISA_KEV_API,
            "cwe":      "Embedded in NVD CVE response (weaknesses field)",
        },
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run(url: str, output_dir: Path, cve_limit: int = 10) -> Path:
    api_key = GROQ_API_KEY
    if not api_key:
        raise RuntimeError(
            "No GROQ_API_KEY set. Export it: set GROQ_API_KEY=<your-key>"
        )

    print("[+] Selecting Groq model...")
    model = pick_model(api_key)
    print(f"    Model: {model}")

    print("[+] Scraping article...")
    article = scrape_article(url)
    print(f"    Title : {article.title}")
    print(f"    Length: {len(article.text)} chars")

    print("[+] Initial Groq summary...")
    initial = initial_summary(api_key, model, article)

    print("[+] Extracting CVEs...")
    cves = extract_cves(article.text)[:cve_limit]
    print(f"    Found: {cves or 'none'}")

    print("[+] Fetching CISA KEV catalog...")
    kev_set = fetch_cisa_kev()
    print(f"    KEV entries: {len(kev_set)}")

    enrichments: dict[str, dict[str, Any]] = {}
    if cves:
        print("[+] Enriching CVEs from NVD / CISA KEV / CWE...")
        enrichments = enrich_cves(cves, kev_set)

    print("[+] Final Groq summary...")
    final = final_summary(api_key, model, article, initial, enrichments)

    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / "cti_report.json"
    report   = build_report(article, cves, enrichments, initial, final)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return out_path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CTI Summarizer — NVD + CISA KEV + CWE")
    p.add_argument("url",          nargs="?", default=None,  help="Article URL")
    p.add_argument("--output-dir", default="output",         help="Output directory")
    p.add_argument("--cve-limit",  type=int,  default=10,    help="Max CVEs to enrich")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    url  = args.url or input("Enter article URL: ").strip()
    if not url:
        print("Error: no URL provided.")
        raise SystemExit(1)

    out = run(
        url        = url,
        output_dir = Path(args.output_dir),
        cve_limit  = max(1, args.cve_limit),
    )
    print(f"\n[+] Done.  Report: {out}")


if __name__ == "__main__":
    main()
