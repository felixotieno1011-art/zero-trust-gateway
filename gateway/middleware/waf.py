"""Pattern-based Web Application Firewall.

Detects common SQL injection and XSS payloads in the URL, query string, body
and a few request headers. This is a defence-in-depth heuristic, NOT a
security boundary: it will not stop a determined attacker, so backends must
still use parameterised queries and output encoding.

How it works:
- Every inspected value is normalised first (see `_normalize`): repeated URL
  decoding, HTML-entity decoding, SQL comment stripping and whitespace
  collapsing. This defeats `%0a`, `/**/`, `&#x3c;` and double-encoding tricks.
- Each value is scored on its own against two rule sets (SQLi, XSS). Weight 2
  blocks on its own; weight 1 only blocks when another signal fires in the
  SAME value. Signals in different fields are never added together.
- Secret-bearing fields (passwords, tokens) are skipped so legitimate
  credentials such as `it's -- ok` are not blocked.
"""
import html
import json
import re
import urllib.parse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from gateway.middleware.body_guard import check_body, strip_sql_comments


# ---------------------------------------------------------------------------
# Rule definitions: (name, pattern, weight)
# ---------------------------------------------------------------------------

_FLAGS = re.I | re.S

SQLI_RULES = [
    # Strong single-signal patterns (weight 2 -> block)
    ("sqli_union_select",       re.compile(r"\bunion\b.{0,20}\bselect\b", _FLAGS), 2),
    ("sqli_or_true",            re.compile(r"('\s*or\s*'?1'?\s*=\s*'?1)", _FLAGS), 2),
    ("sqli_always_true",        re.compile(r"\bor\s+1\s*=\s*1\b", _FLAGS), 2),
    # OR/AND <x>=<x> for numbers or quoted strings; the closing quote of the right-hand
    # side is optional because injections usually leave it open ("or 'a'='a")
    ("sqli_tautology",          re.compile(
        r"\b(?:or|and)\s+(?:(\d+)\s*=\s*\1\b|(['\"])(\w*)\2\s*=\s*\2\3)", _FLAGS), 2),
    ("sqli_drop",               re.compile(r";\s*drop\s+table\b", _FLAGS), 2),
    ("sqli_stacked",            re.compile(r";\s*(insert|update|delete)\s+", _FLAGS), 2),
    ("sqli_sleep",              re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(", _FLAGS), 2),
    ("sqli_waitfor",            re.compile(r"\bwaitfor\s+delay\b", _FLAGS), 2),
    ("sqli_information_schema", re.compile(r"\binformation_schema\b", _FLAGS), 2),
    ("sqli_file_io",            re.compile(r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b", _FLAGS), 2),
    ("sqli_xp_cmdshell",        re.compile(r"\bxp_cmdshell\b", _FLAGS), 2),
    ("sqli_quote_comment",      re.compile(r"'\s*(--|/\*)", _FLAGS), 2),

    # Weak signals (weight 1 -> need corroboration in the same value)
    ("sqli_comment",            re.compile(r"(--|#)\s*$", _FLAGS), 1),
    ("sqli_quote",              re.compile(r"'\s*(or|and)\s+", _FLAGS), 1),
    ("sqli_select_from",        re.compile(r"\bselect\b.{0,40}\bfrom\b", _FLAGS), 1),
]

XSS_RULES = [
    # Strong
    ("xss_script_tag",      re.compile(r"<\s*script\b", _FLAGS), 2),
    ("xss_javascript_uri",  re.compile(r"javascript\s*:", _FLAGS), 2),
    ("xss_vbscript_uri",    re.compile(r"vbscript\s*:", _FLAGS), 2),
    ("xss_data_html_uri",   re.compile(r"data\s*:\s*text/html", _FLAGS), 2),
    ("xss_onerror",         re.compile(r"\bon(error|load|click|mouseover)\s*=", _FLAGS), 2),
    # any on<event>= attribute inside an opening tag, e.g. <body onpageshow=...>
    ("xss_tag_event",       re.compile(r"<\s*[a-z][^>]{0,200}?\bon[a-z]{3,20}\s*=", _FLAGS), 2),
    ("xss_iframe",          re.compile(r"<\s*iframe\b", _FLAGS), 2),
    ("xss_object_embed",    re.compile(r"<\s*(object|embed)\b", _FLAGS), 2),
    ("xss_srcdoc",          re.compile(r"\bsrcdoc\s*=", _FLAGS), 2),
    ("xss_svg_onload",      re.compile(r"<\s*svg\b.{0,40}\bonload\s*=", _FLAGS), 2),
    ("xss_document_cookie", re.compile(r"\bdocument\s*\.\s*cookie\b", _FLAGS), 2),

    # Weak
    ("xss_img_tag",         re.compile(r"<\s*img\b", _FLAGS), 1),
    ("xss_css_expression",  re.compile(r"\bexpression\s*\(", _FLAGS), 1),
]

ALL_RULES = SQLI_RULES + XSS_RULES
RULE_WEIGHTS = {name: weight for name, _, weight in ALL_RULES}

BLOCK_THRESHOLD = 2

# JSON/form field names whose values are never inspected (credentials).
SECRET_KEYS = {
    "password", "new_password", "current_password", "old_password", "passwd",
    "secret", "token", "access_token", "refresh_token",
}

# Request headers that are inspected (Authorization is deliberately absent).
INSPECTED_HEADERS = ("user-agent", "referer", "origin", "cookie", "x-forwarded-host")


# ---------------------------------------------------------------------------
# Normalisation + inspection
# ---------------------------------------------------------------------------

_MYSQL_VERSIONED_RE = re.compile(r"/\*!\d*")   # /*!50000UNION*/ -> UNION
_WS_RE = re.compile(r"\s+")


def _normalize(text: str, plus_as_space: bool = False) -> str:
    """Canonicalise text so evasion tricks collapse into the plain payload."""
    for _ in range(3):  # decode up to 3 layers, stop early once stable
        decoded = (
            urllib.parse.unquote_plus(text) if plus_as_space else urllib.parse.unquote(text)
        )
        if decoded == text:
            break
        text = decoded
    text = html.unescape(text)
    text = text.replace("\x00", "")
    text = _MYSQL_VERSIONED_RE.sub(" ", text)
    text = strip_sql_comments(text)
    text = text.replace("*/", " ")
    return _WS_RE.sub(" ", text)


def inspect_text(text: str, plus_as_space: bool = True) -> tuple[int, list[str]]:
    """Return (score, matched_rule_names) for ONE value."""
    if not text:
        return 0, []

    normalized = _normalize(text, plus_as_space=plus_as_space)
    score = 0
    matched = []
    for name, pattern, weight in ALL_RULES:
        if pattern.search(normalized):
            score += weight
            matched.append(name)
    return score, matched


def _iter_inspectable(obj, key=None):
    """Yield every string worth inspecting from nested JSON, skipping secrets."""
    if isinstance(obj, str):
        if key is None or key.lower() not in SECRET_KEYS:
            yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() not in SECRET_KEYS:
                yield k
            yield from _iter_inspectable(v, k if isinstance(k, str) else None)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_inspectable(v, key)


def inspect_request_parts(
    method: str,
    path: str,
    query_string: str,
    content_type: str,
    body: bytes,
    headers: dict[str, str] | None = None,
) -> tuple[int, list[str]]:
    """Inspect URL, query, body and selected headers.

    Returns (highest_score_of_any_single_value, all_matched_rule_names).
    """
    best = 0
    matched_all: list[str] = []

    def check(text: str, plus_as_space: bool) -> None:
        nonlocal best
        score, matched = inspect_text(text, plus_as_space=plus_as_space)
        if matched:
            matched_all.extend(matched)
        best = max(best, score)

    check(path, plus_as_space=False)        # '+' is a literal in paths
    check(query_string, plus_as_space=True)

    for name in INSPECTED_HEADERS:
        value = (headers or {}).get(name)
        if value:
            check(value, plus_as_space=False)

    if body:
        text = body.decode("utf-8-sig", errors="replace")
        ct = (content_type or "").lower()

        # Backends may parse JSON whatever the Content-Type says, so we do too.
        try:
            strings = list(_iter_inspectable(json.loads(text)))
        except (ValueError, RecursionError):
            strings = None

        if strings is not None:
            for s in strings:
                check(s, plus_as_space=False)
        elif "x-www-form-urlencoded" in ct:
            for k, v in urllib.parse.parse_qsl(text, keep_blank_values=True):
                check(k, plus_as_space=False)
                if k.lower() not in SECRET_KEYS:
                    check(v, plus_as_space=False)
        else:
            check(text, plus_as_space=True)

    return best, matched_all


def summarize(matched: list[str], limit: int = 3) -> str:
    """Strongest rules first, then alphabetical; used for the response/header."""
    unique = sorted(set(matched), key=lambda n: (-RULE_WEIGHTS.get(n, 0), n))
    return ",".join(unique[:limit])


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class WAFMiddleware(BaseHTTPMiddleware):
    """Blocks requests where any single inspected value scores at or above
    BLOCK_THRESHOLD on the SQLi/XSS heuristics."""

    async def dispatch(self, request: Request, call_next):
        body = b""
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            body = await request.body()

        rejected = check_body(body, request.headers.get("content-type", ""))
        if rejected:
            status, message = rejected
            return JSONResponse({"error": message}, status_code=status)

        score, matched = inspect_request_parts(
            method=request.method,
            path=request.url.path,
            query_string=request.url.query or "",
            content_type=request.headers.get("content-type", ""),
            body=body,
            headers={h: request.headers.get(h, "") for h in INSPECTED_HEADERS},
        )

        if score >= BLOCK_THRESHOLD:
            rule_summary = summarize(matched)
            return JSONResponse(
                {"error": "request blocked by WAF", "reason": rule_summary},
                status_code=403,
                headers={"X-WAF-Blocked": rule_summary},
            )

        return await call_next(request)
