#!/usr/bin/env python3
"""
CVE advisory generator using Groq API — agentic web-search loop.

Architecture:
  find → Groq API → write/create CVE advisory
                          ↓
              Search the web (rounds 1, 2, 3)
              get CVE details / CVSS / patches
                          ↓
              loop back → refine & write advisory

Usage examples:
  python Summary.py
  python Summary.py --url "https://example.com/cve-report"
  python Summary.py --file cve_article.txt
  python Summary.py --text "CVE-2024-1234 affects..."
  python Summary.py --url "..." --rounds 2

Environment variable:
  GROQ_API_KEY
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import textwrap
from dataclasses import dataclass
from html import unescape
from html.parser import HTMLParser
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


# ── defaults ──────────────────────────────────────────────────────────────────
SCRIPT_GROQ_API_KEY = ""
DEFAULT_MODEL = "groq/compound-mini"
DEFAULT_TIMEOUT = 60
DEFAULT_MAX_FETCH_CHARS = 20_000
DEFAULT_OUTPUT_PDF = "cve_advisory.pdf"
DEFAULT_SEARCH_ROUNDS = 3          # how many web-search refinement rounds


# ── data types ────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Indicator:
    value: str
    kind: str


# ── HTML scraper ──────────────────────────────────────────────────────────────
class ArticleHTMLParser(HTMLParser):
    """Lightweight HTML parser that captures likely article text."""

    _capture_tags = {"p", "li", "h1", "h2", "h3", "h4", "article", "section"}
    _ignore_tags  = {"script", "style", "noscript", "svg"}

    def __init__(self) -> None:
        super().__init__()
        self._ignore_depth = 0
        self._capture_depth = 0
        self._chunks: list[str] = []
        self._current: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self._ignore_tags:
            self._ignore_depth += 1
            return
        if self._ignore_depth > 0:
            return
        if tag in self._capture_tags:
            self._capture_depth += 1

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._ignore_tags and self._ignore_depth > 0:
            self._ignore_depth -= 1
            return
        if self._ignore_depth > 0:
            return
        if tag in self._capture_tags and self._capture_depth > 0:
            self._flush_chunk()
            self._capture_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._ignore_depth > 0 or self._capture_depth == 0:
            return
        text = re.sub(r"\s+", " ", unescape(data)).strip()
        if text:
            self._current.append(text)

    def _flush_chunk(self) -> None:
        if not self._current:
            return
        chunk = re.sub(r"\s+", " ", " ".join(self._current)).strip()
        self._current = []
        if len(chunk) >= 20:
            self._chunks.append(chunk)

    @property
    def text(self) -> str:
        self._flush_chunk()
        return "\n".join(dict.fromkeys(self._chunks))


# ── helpers ───────────────────────────────────────────────────────────────────
def get_api_key(override: str | None) -> str:
    key = (override or os.getenv("GROQ_API_KEY") or SCRIPT_GROQ_API_KEY).strip()
    if not key:
        raise RuntimeError(
            "Missing API key. Set --api-key, GROQ_API_KEY, or SCRIPT_GROQ_API_KEY in script."
        )
    return key


def fetch_article_text_from_url(url: str, timeout: int, max_chars: int) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise RuntimeError("Invalid URL. Provide a full http(s) URL.")

    request = Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0 Safari/537.36"
            )
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            content_type = (response.headers.get("Content-Type") or "").lower()
            if "pdf" in content_type:
                raise RuntimeError("URL points to a PDF. Provide text or non-PDF URL.")
            raw = response.read()
            charset = response.headers.get_content_charset() or "utf-8"
    except HTTPError as exc:
        raise RuntimeError(f"HTTP error while fetching URL: {exc.code} {exc.reason}") from exc
    except URLError as exc:
        raise RuntimeError(f"Network error while fetching URL: {exc.reason}") from exc

    html = raw.decode(charset, errors="replace")
    parser = ArticleHTMLParser()
    parser.feed(html)
    parser.close()

    article_text = parser.text
    if not article_text:
        fallback = re.sub(r"<[^>]+>", " ", html)
        article_text = re.sub(r"\s+", " ", unescape(fallback)).strip()

    return article_text[:max_chars].strip()


def load_article_text(
    text_arg: str | None,
    file_arg: str | None,
    url_arg: str | None,
    timeout: int,
    max_fetch_chars: int,
) -> str:
    if text_arg:
        return text_arg.strip()
    if file_arg:
        try:
            with open(file_arg, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError as exc:
            raise RuntimeError(f"Could not read file '{file_arg}': {exc}") from exc
    if url_arg:
        return fetch_article_text_from_url(url_arg, timeout=timeout, max_chars=max_fetch_chars)
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()
    raise RuntimeError("Provide article text using --url, --text, --file, or stdin.")


# ── indicator extraction ───────────────────────────────────────────────────────

def extract_indicators(article_text: str) -> list[Indicator]:
    cve_hits = set(re.findall(r"\bCVE-\d{4}-\d{4,}\b", article_text, re.IGNORECASE))
    cvss_hits = set(re.findall(r"\bCVSS[v: ]*[\d.]+\b", article_text, re.IGNORECASE))
    cwe_hits = set(re.findall(r"\bCWE-\d+\b", article_text, re.IGNORECASE))

    indicators: list[Indicator] = []
    indicators.extend(Indicator(value=v.upper(), kind="CVE-ID")    for v in sorted(cve_hits))
    indicators.extend(Indicator(value=v,         kind="CVSS-Score") for v in sorted(cvss_hits))
    indicators.extend(Indicator(value=v.upper(), kind="CWE-ID")    for v in sorted(cwe_hits))
    return indicators


# ── Groq API call ─────────────────────────────────────────────────────────────
def call_groq_chat(
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    timeout: int,
    enable_web_search: bool = False,
) -> str:
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": 0.2,
    }
    if enable_web_search:
        payload["compound_custom"] = {"tools": {"enabled_tools": ["web_search"]}}

    request = Request(
        "https://api.groq.com/openai/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "cti-groq-script/1.0",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Groq API error {exc.code}: {body}") from exc
    except URLError as exc:
        raise RuntimeError(f"Network error while calling Groq API: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("Failed to parse JSON response from Groq API.") from exc

    try:
        content = result["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"Unexpected Groq API response: {result}") from exc

    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("Groq API returned empty content.")
    return content.strip()


def parse_json_from_text(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end   = cleaned.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise RuntimeError(f"Model output was not valid JSON:\n{text}")
        parsed = json.loads(cleaned[start : end + 1])
    if not isinstance(parsed, dict):
        raise RuntimeError("Expected JSON object from model.")
    return parsed


# ── agentic loop steps ────────────────────────────────────────────────────────
def generate_initial_advisory(
    api_key: str,
    model: str,
    article_text: str,
    indicators: list[Indicator],
    timeout: int,
) -> dict[str, Any]:
    """Step 1 — build first-pass advisory from article text only (no web search)."""
    indicators_text = (
        "\n".join(f"- {i.value} [{i.kind}]" for i in indicators[:50]) or "- None"
    )
    system_prompt = (
        "You are a senior vulnerability analyst specialising in CVE advisories. "
        "Create a concise CVE advisory in JSON with the exact schema provided. "
        "Use 'Unknown' when data is not present. "
        "Never fabricate CVE IDs, CVSS scores, or patch details not found in the source."
    )
    user_prompt = (
        "Return valid JSON only with this exact schema:\n"
        "{\n"
        '  "cve_id": "string (e.g. CVE-2024-1234, or Unknown)",\n'
        '  "summary": "string",\n'
        '  "severity": "string (Critical/High/Medium/Low/Unknown)",\n'
        '  "cvss_score": "string (e.g. 9.8, or Unknown)",\n'
        '  "cvss_vector": "string (e.g. CVSS:3.1/AV:N/..., or Unknown)",\n'
        '  "cwe_id": "string (e.g. CWE-79, or Unknown)",\n'
        '  "vulnerability_type": "string (e.g. RCE, SQLi, XSS, LPE, etc.)",\n'
        '  "affected_products": ["string"],\n'
        '  "affected_versions": ["string"],\n'
        '  "exploit_status": "string (e.g. PoC public / actively exploited / no known exploit)",\n'
        '  "patch": "string (patch/update details or Unknown)",\n'
        '  "recommended_mitigations": ["string"]\n'
        "}\n\n"
        f"Article text:\n{article_text[:12000]}\n\n"
        f"Extracted CVE indicators:\n{indicators_text}\n"
    )
    raw = call_groq_chat(
        api_key=api_key,
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user",   "content": user_prompt},
        ],
        timeout=timeout,
        enable_web_search=False,
    )
    return parse_json_from_text(raw)


def build_search_queries(
    api_key: str,
    model: str,
    advisory: dict[str, Any],
    round_num: int,
    timeout: int,
) -> list[str]:
    """Ask Groq to generate targeted web-search queries to improve the advisory."""
    advisory_snippet = json.dumps(advisory, indent=2)[:3000]
    user_prompt = (
        f"You are refining a CVE advisory (round {round_num}). "
        "Based on the current advisory below, generate up to 3 concise web-search queries "
        "that would surface missing or unverified details (CVSS score, CWE, affected versions, "
        "official patch, vendor advisory, or exploit status). "
        "Prefer queries targeting NVD, MITRE, vendor security bulletins, or GitHub advisories. "
        "Return a JSON array of query strings only, e.g.: "
        '["query 1", "query 2", "query 3"]\n\n'
        f"Current advisory:\n{advisory_snippet}"
    )
    raw = call_groq_chat(
        api_key=api_key,
        model=model,
        messages=[{"role": "user", "content": user_prompt}],
        timeout=timeout,
        enable_web_search=False,
    )
    # parse the list
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        queries = json.loads(cleaned)
        if isinstance(queries, list):
            return [str(q).strip() for q in queries if str(q).strip()][:3]
    except json.JSONDecodeError:
        pass
    # fallback: extract quoted strings
    return re.findall(r'"([^"]{5,})"', cleaned)[:3]


def search_web_for_queries(
    api_key: str,
    model: str,
    queries: list[str],
    article_excerpt: str,
    timeout: int,
) -> str:
    """Use Groq web search to find relevant info for the given queries."""
    queries_text = "\n".join(f"- {q}" for q in queries)
    user_prompt = (
        "Search the web for the following CVE-related queries and summarise "
        "the most relevant findings (CVSS score, affected versions, official patches, "
        "vendor advisories, exploit availability). "
        "Be concise and factual. Return plain text.\n\n"
        f"Queries:\n{queries_text}\n\n"
        f"Original article excerpt (for context):\n{article_excerpt[:2000]}"
    )
    return call_groq_chat(
        api_key=api_key,
        model=model,
        messages=[{"role": "user", "content": user_prompt}],
        timeout=timeout,
        enable_web_search=True,
    )


def refine_advisory(
    api_key: str,
    model: str,
    advisory: dict[str, Any],
    web_findings: str,
    round_num: int,
    timeout: int,
) -> dict[str, Any]:
    """Merge web findings into the advisory JSON (loop body)."""
    advisory_snippet = json.dumps(advisory, indent=2)
    system_prompt = (
        "You are a senior vulnerability analyst specialising in CVE advisories. "
        "Update the CVE advisory JSON using the new web findings. "
        "Keep the exact same JSON schema. Use 'Unknown' for missing data. "
        "Never fabricate CVE IDs, CVSS scores, or patch details not found in the sources."
    )
    user_prompt = (
        f"This is refinement round {round_num}. "
        "Incorporate the web findings below into the CVE advisory and return "
        "updated JSON with the same schema.\n\n"
        f"Current advisory:\n{advisory_snippet}\n\n"
        f"New web findings:\n{web_findings[:4000]}"
    )
    raw = call_groq_chat(
        api_key=api_key,
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user",   "content": user_prompt},
        ],
        timeout=timeout,
        enable_web_search=False,
    )
    try:
        return parse_json_from_text(raw)
    except RuntimeError:
        # if parsing fails, keep existing advisory unchanged
        return advisory


# ── rendering & PDF ───────────────────────────────────────────────────────────
def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if value is None:
        return []
    text = str(value).strip()
    return [text] if text else []


def _as_text(value: Any, default: str = "Unknown") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _join_lines(items: list[str], default: str = "Unknown") -> str:
    return "\n".join(items) if items else default


def render_advisory_text(advisory: dict[str, Any]) -> str:
    return (
        "CVE Advisory\n"
        f"CVE ID: {_as_text(advisory.get('cve_id'))}\n"
        f"Severity: {_as_text(advisory.get('severity'))}\n"
        f"CVSS Score: {_as_text(advisory.get('cvss_score'))}\n"
        f"CVSS Vector: {_as_text(advisory.get('cvss_vector'))}\n"
        f"CWE: {_as_text(advisory.get('cwe_id'))}\n"
        f"Vulnerability Type: {_as_text(advisory.get('vulnerability_type'))}\n"
        "\nSummary\n"
        f"{_as_text(advisory.get('summary'))}\n"
        "\nAffected Products\n"
        f"{_join_lines(_as_list(advisory.get('affected_products')))}\n"
        "\nAffected Versions\n"
        f"{_join_lines(_as_list(advisory.get('affected_versions')))}\n"
        "\nExploit Status\n"
        f"{_as_text(advisory.get('exploit_status'))}\n"
        "\nPatch\n"
        f"{_as_text(advisory.get('patch'))}\n"
        "\nRecommended Mitigations\n"
        f"{_join_lines(_as_list(advisory.get('recommended_mitigations')))}\n"
    )


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_text_pdf(path: str, text: str) -> None:
    """Write a simple readable text PDF without external dependencies."""
    page_width    = 595
    page_height   = 842
    margin        = 50
    font_size     = 11
    leading       = 14

    usable_width   = page_width - (2 * margin)
    approx_char_width = font_size * 0.53
    max_chars      = max(40, int(usable_width / approx_char_width))
    lines_per_page = max(20, int((page_height - (2 * margin)) / leading))

    wrapper = textwrap.TextWrapper(
        width=max_chars,
        replace_whitespace=True,
        drop_whitespace=True,
        break_long_words=True,
        break_on_hyphens=False,
    )

    wrapped_lines: list[str] = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line:
            wrapped_lines.append("")
            continue
        wrapped_lines.extend(wrapper.wrap(line) or [""])

    if not wrapped_lines:
        wrapped_lines = [""]

    pages = [
        wrapped_lines[i : i + lines_per_page]
        for i in range(0, len(wrapped_lines), lines_per_page)
    ]

    objects: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    }

    kids: list[str] = []
    obj_id = 4
    for page in pages:
        content_id = obj_id
        page_id    = obj_id + 1
        obj_id    += 2

        y_start = page_height - margin
        stream_parts = [
            "BT",
            f"/F1 {font_size} Tf",
            f"{leading} TL",
            f"{margin} {y_start} Td",
        ]
        for idx, line in enumerate(page):
            if idx > 0:
                stream_parts.append("T*")
            stream_parts.append(f"({_pdf_escape(line)}) Tj")
        stream_parts.append("ET")

        stream = "\n".join(stream_parts).encode("latin-1", errors="replace")
        objects[content_id] = (
            f"<< /Length {len(stream)} >>\n".encode("ascii")
            + b"stream\n"
            + stream
            + b"\nendstream"
        )
        objects[page_id] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width} {page_height}] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        ).encode("ascii")
        kids.append(f"{page_id} 0 R")

    objects[2] = (
        f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(kids)}] >>"
    ).encode("ascii")

    max_id = max(objects.keys())
    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}

    for i in range(1, max_id + 1):
        offsets[i] = len(pdf)
        pdf.extend(f"{i} 0 obj\n".encode("ascii"))
        pdf.extend(objects[i])
        pdf.extend(b"\nendobj\n")

    xref_start = len(pdf)
    pdf.extend(f"xref\n0 {max_id + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for i in range(1, max_id + 1):
        pdf.extend(f"{offsets[i]:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode(
            "ascii"
        )
    )

    with open(path, "wb") as f:
        f.write(pdf)


# ── CLI ────────────────────────────────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate CVE advisory PDF from article URL/text using Groq (agentic loop)."
    )
    parser.add_argument("--url",    help="Article URL to fetch and analyse.")
    parser.add_argument("--text",   help="Raw article text input.")
    parser.add_argument("--file",   help="Path to local text file containing article text.")
    parser.add_argument("--api-key", help="Groq API key (optional if GROQ_API_KEY is set).")
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Groq model name (default: {DEFAULT_MODEL}).",
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=DEFAULT_SEARCH_ROUNDS,
        help=f"Web-search refinement rounds (default: {DEFAULT_SEARCH_ROUNDS}).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"API/network timeout seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--max-fetch-chars",
        type=int,
        default=DEFAULT_MAX_FETCH_CHARS,
        help=f"Maximum chars extracted from URL (default: {DEFAULT_MAX_FETCH_CHARS}).",
    )
    parser.add_argument(
        "--save",
        help=f"Output path (default: {DEFAULT_OUTPUT_PDF}).",
    )
    parser.add_argument(
        "--json-output",
        action="store_true",
        help="Output advisory JSON instead of PDF.",
    )
    return parser


def prompt_for_missing_inputs(args: argparse.Namespace) -> argparse.Namespace:
    if not args.url and not args.text and not args.file and sys.stdin.isatty():
        entered_url = input("Enter article URL: ").strip()
        if entered_url:
            args.url = entered_url

    if (
        not args.api_key
        and not os.getenv("GROQ_API_KEY")
        and not SCRIPT_GROQ_API_KEY
        and sys.stdin.isatty()
    ):
        entered_key = input("Enter Groq API key (or press Enter to cancel): ").strip()
        if entered_key:
            args.api_key = entered_key

    return args


# ── main ───────────────────────────────────────────────────────────────────────
def main() -> int:
    args = build_parser().parse_args()
    args = prompt_for_missing_inputs(args)

    try:
        # ── 1. load article ──────────────────────────────────────────────────
        article_text = load_article_text(
            text_arg=args.text,
            file_arg=args.file,
            url_arg=args.url,
            timeout=args.timeout,
            max_fetch_chars=args.max_fetch_chars,
        )
        if not article_text:
            raise RuntimeError("Article text is empty.")

        api_key = get_api_key(args.api_key)

        # ── 2. extract indicators locally ────────────────────────────────────
        print("Extracting CVE indicators from article...", file=sys.stderr)
        indicators = extract_indicators(article_text)
        print(f"  Found {len(indicators)} indicators.", file=sys.stderr)

        # ── 3. generate initial advisory (no web search) ─────────────────────
        print("Generating initial CVE advisory...", file=sys.stderr)
        advisory = generate_initial_advisory(
            api_key=api_key,
            model=args.model,
            article_text=article_text,
            indicators=indicators,
            timeout=args.timeout,
        )

        # ── 4. agentic web-search refinement loop ────────────────────────────
        for round_num in range(1, args.rounds + 1):
            print(
                f"Web-search round {round_num}/{args.rounds}: generating queries...",
                file=sys.stderr,
            )
            queries = build_search_queries(
                api_key=api_key,
                model=args.model,
                advisory=advisory,
                round_num=round_num,
                timeout=args.timeout,
            )
            if not queries:
                print(f"  No queries generated for round {round_num}, skipping.", file=sys.stderr)
                continue

            print(f"  Queries: {queries}", file=sys.stderr)
            print(f"  Searching the web...", file=sys.stderr)
            web_findings = search_web_for_queries(
                api_key=api_key,
                model=args.model,
                queries=queries,
                article_excerpt=article_text,
                timeout=args.timeout,
            )

            print(f"  Refining advisory with web findings...", file=sys.stderr)
            advisory = refine_advisory(
                api_key=api_key,
                model=args.model,
                advisory=advisory,
                web_findings=web_findings,
                round_num=round_num,
                timeout=args.timeout,
            )

        # ── 5. render & save ─────────────────────────────────────────────────
        if args.json_output:
            output_text = json.dumps(advisory, indent=2)
            if args.save:
                out_dir = os.path.dirname(os.path.abspath(args.save))
                if out_dir:
                    os.makedirs(out_dir, exist_ok=True)
                with open(args.save, "w", encoding="utf-8") as f:
                    f.write(output_text)
                print(f"Output saved to: {args.save}")
            else:
                print(output_text)
            return 0

        advisory_text = render_advisory_text(advisory)
        save_path = args.save or DEFAULT_OUTPUT_PDF
        out_dir = os.path.dirname(os.path.abspath(save_path))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)

        if save_path.lower().endswith(".pdf"):
            write_text_pdf(save_path, advisory_text)
        else:
            with open(save_path, "w", encoding="utf-8") as f:
                f.write(advisory_text)

        print(f"Advisory saved to: {save_path}")
        return 0

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
