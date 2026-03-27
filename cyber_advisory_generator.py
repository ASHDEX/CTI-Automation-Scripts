#!/usr/bin/env python3
"""
Generate cybersecurity advisories from news URLs using the OpenAI API.

Usage:
  python cyber_advisory_generator.py

Required environment variable:
  OPENAI_API_KEY (optional if SCRIPT_OPENAI_API_KEY is set below)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from html import unescape
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

if TYPE_CHECKING:
    from openai import OpenAI


DEFAULT_MODEL = "gpt-4.1-mini"
DEFAULT_TIMEOUT = 25
DEFAULT_MAX_TEXT_CHARS = 16000

# ----------------------------
# Portable Config (edit these)
# ----------------------------
# Optional: paste your OpenAI API key here to run this script on any machine.
# Security note: Avoid committing keys to git repositories.
SCRIPT_OPENAI_API_KEY = ""

# Optional: set a default cybersecurity news URL here.
SCRIPT_NEWS_URL = ""


class ArticleHTMLParser(HTMLParser):
    """Small parser that keeps likely article text and title."""

    _capture_tags = {"p", "li", "h1", "h2", "h3", "h4", "article", "section"}
    _ignore_tags = {"script", "style", "noscript", "svg"}

    def __init__(self) -> None:
        super().__init__()
        self._ignore_depth = 0
        self._capture_depth = 0
        self._in_title = False
        self._current: list[str] = []
        self._chunks: list[str] = []
        self._title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self._ignore_tags:
            self._ignore_depth += 1
            return
        if self._ignore_depth > 0:
            return
        if tag == "title":
            self._in_title = True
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
        if tag == "title":
            self._in_title = False
            return
        if tag in self._capture_tags and self._capture_depth > 0:
            self._flush_current_chunk()
            self._capture_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._ignore_depth > 0:
            return
        text = normalize_text(data)
        if not text:
            return
        if self._in_title:
            self._title_parts.append(text)
        if self._capture_depth > 0:
            self._current.append(text)

    def _flush_current_chunk(self) -> None:
        if not self._current:
            return
        chunk = normalize_text(" ".join(self._current))
        self._current = []
        if len(chunk) >= 30:
            self._chunks.append(chunk)

    @property
    def title(self) -> str:
        return normalize_text(" ".join(self._title_parts))

    @property
    def content(self) -> str:
        self._flush_current_chunk()
        deduped = list(dict.fromkeys(self._chunks))
        return "\n".join(deduped)


@dataclass
class Article:
    url: str
    title: str
    content: str


def normalize_text(value: str) -> str:
    cleaned = unescape(value)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip()


def validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must start with http:// or https:// and include a valid hostname.")


def fetch_article(url: str, timeout: int, max_text_chars: int) -> Article:
    validate_url(url)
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
                raise ValueError(
                    "The URL appears to be a PDF. Convert the PDF to text first, then summarize."
                )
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

    title = parser.title or "Untitled article"
    content = parser.content
    if not content:
        text_fallback = normalize_text(re.sub(r"<[^>]+>", " ", html))
        content = text_fallback

    if not content:
        raise RuntimeError("Could not extract readable text from the URL.")

    content = content[:max_text_chars]
    return Article(url=url, title=title, content=content)


def get_openai_client(api_key_override: str | None = None) -> "OpenAI":
    api_key = (api_key_override or os.getenv("OPENAI_API_KEY") or SCRIPT_OPENAI_API_KEY).strip()
    if not api_key:
        raise RuntimeError(
            "No API key found. Set --api-key, OPENAI_API_KEY, or SCRIPT_OPENAI_API_KEY in this script."
        )
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise RuntimeError("The 'openai' package is not installed. Run: pip install openai") from exc
    return OpenAI(api_key=api_key)


def build_model_prompt(article: Article) -> str:
    return f"""
Source URL: {article.url}
Article title: {article.title}

Article text:
{article.content}
""".strip()


def extract_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Model response was not valid JSON. Raw response:\n{cleaned}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ValueError("Model response JSON must be an object.")
    return parsed


def analyze_article_with_openai(client: "OpenAI", model: str, article: Article) -> dict[str, Any]:
    system_prompt = (
        "You are a senior cybersecurity threat intelligence analyst. "
        "Create an advisory-oriented analysis from the provided source text only. "
        "If data is absent, set it to 'Unknown' and explain uncertainty briefly. "
        "Never invent CVEs, PoC links, vendors, exploit activity, or scores. "
        "Return valid JSON only with this exact top-level structure and keys:\n"
        "{\n"
        '  "summary": "string",\n'
        '  "key_points": {\n'
        '    "cause": "string",\n'
        '    "what_goes_wrong": "string",\n'
        '    "attack_method": ["string"],\n'
        '    "impact": ["string"],\n'
        '    "scale_of_exposure": "string",\n'
        '    "poc_exists": "Yes|No|Unknown",\n'
        '    "poc_details": "string",\n'
        '    "known_exploitation": "Yes|No|Unknown",\n'
        '    "known_exploitation_details": "string",\n'
        '    "exploitability_score_0_to_10": "number_or_null",\n'
        '    "exploitability_basis": "CVSS|Article Stated|Analyst Estimate|Unknown",\n'
        '    "exploitability_rationale": "string"\n'
        "  },\n"
        '  "affected_versions": ["string"],\n'
        '  "fix": "string",\n'
        '  "patched_versions": ["string"],\n'
        '  "recommended_mitigations": ["string"],\n'
        '  "remediations": ["string"],\n'
        '  "cve_ids": ["string"],\n'
        '  "affected_assets": ["string"],\n'
        '  "iocs": ["string"],\n'
        '  "references": ["string"]\n'
        "}"
    )

    user_prompt = build_model_prompt(article)
    response = client.responses.create(
        model=model,
        temperature=0.2,
        input=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    )
    return extract_json_object(response.output_text)


def normalize_exploitability_score(score_block: dict[str, Any]) -> dict[str, Any]:
    value = score_block.get("value_0_to_10")
    if isinstance(value, (int, float)):
        bounded = max(0.0, min(10.0, float(value)))
    else:
        bounded = None
    return {
        "value_0_to_10": bounded,
        "basis": str(score_block.get("basis", "Unknown")),
        "rationale": str(score_block.get("rationale", "Unknown")),
    }


def as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if value is None:
        return []
    single = str(value).strip()
    return [single] if single else []


def to_text(value: Any, default: str = "Unknown") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def to_bullets(items: list[str]) -> str:
    return "\n".join(f"- {item}" for item in items) if items else "- Unknown"


def format_advisory_email_style(result: dict[str, Any], article: Article) -> str:
    key_points = result.get("key_points", {}) if isinstance(result.get("key_points"), dict) else {}

    exploitability_value = key_points.get("exploitability_score_0_to_10")
    if isinstance(exploitability_value, (int, float)):
        exploitability_text = (
            f"{max(0.0, min(10.0, float(exploitability_value))):.1f}/10 "
            f"({to_text(key_points.get('exploitability_basis'))})"
        )
    else:
        exploitability_text = "Unknown"

    affected_versions = as_list(result.get("affected_versions"))
    patched_versions = as_list(result.get("patched_versions"))
    recommended_mitigations = as_list(result.get("recommended_mitigations"))
    remediations = as_list(result.get("remediations"))
    cves = as_list(result.get("cve_ids"))
    affected_assets = as_list(result.get("affected_assets"))
    iocs = as_list(result.get("iocs"))
    references = as_list(result.get("references"))

    if not recommended_mitigations and remediations:
        recommended_mitigations = remediations

    return f"""Summary
{to_text(result.get("summary"))}

Key Points
Cause:
{to_text(key_points.get("cause"))}
What goes wrong:
{to_text(key_points.get("what_goes_wrong"))}
Attack method:
{to_bullets(as_list(key_points.get("attack_method")))}
Impact:
{to_bullets(as_list(key_points.get("impact")))}
Scale of exposure:
{to_text(key_points.get("scale_of_exposure"))}
PoC exists:
{to_text(key_points.get("poc_exists"))}
PoC details:
{to_text(key_points.get("poc_details"))}
Known exploitation:
{to_text(key_points.get("known_exploitation"))}
Known exploitation details:
{to_text(key_points.get("known_exploitation_details"))}
Exploitability score:
{exploitability_text}
Exploitability rationale:
{to_text(key_points.get("exploitability_rationale"))}

Affected Versions
{to_bullets(affected_versions)}

Fix
{to_text(result.get("fix"))}

Patched Versions
{to_bullets(patched_versions)}

Recommended Mitigations
{to_bullets(recommended_mitigations)}

CVEs
{to_bullets(cves)}

Affected Assets
{to_bullets(affected_assets)}

Indicators of Compromise (IOCs)
{to_bullets(iocs)}

Source
{article.url}

References
{to_bullets(references)}
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate advisory-ready cybersecurity summaries from a news URL."
    )
    parser.add_argument(
        "--url",
        help="Cybersecurity news URL to summarize. Optional if SCRIPT_NEWS_URL is set in the script.",
    )
    parser.add_argument(
        "--api-key",
        help="OpenAI API key. Optional if OPENAI_API_KEY env var or SCRIPT_OPENAI_API_KEY is set.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"OpenAI model to use (default: {DEFAULT_MODEL}).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"URL fetch timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--max-text-chars",
        type=int,
        default=DEFAULT_MAX_TEXT_CHARS,
        help=f"Maximum extracted article characters sent to the model (default: {DEFAULT_MAX_TEXT_CHARS}).",
    )
    parser.add_argument(
        "--json-output",
        action="store_true",
        help="Print raw JSON response from the model instead of advisory text format.",
    )
    parser.add_argument(
        "--save",
        help="Optional output file path. If omitted, output is printed to stdout.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    url = (args.url or SCRIPT_NEWS_URL).strip()

    try:
        if not url:
            raise RuntimeError(
                "No news URL found. Set --url or SCRIPT_NEWS_URL in this script."
            )
        article = fetch_article(url, timeout=args.timeout, max_text_chars=args.max_text_chars)
        client = get_openai_client(api_key_override=args.api_key)
        model_result = analyze_article_with_openai(client, args.model, article)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    output = (
        json.dumps(model_result, indent=2)
        if args.json_output
        else format_advisory_email_style(model_result, article)
    )

    if args.save:
        with open(args.save, "w", encoding="utf-8") as file:
            file.write(output)
        print(f"Advisory saved to: {args.save}")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
