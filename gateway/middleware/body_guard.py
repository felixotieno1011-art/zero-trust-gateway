"""Bodies the WAF cannot inspect properly are rejected, never guessed at."""
import json
import os

MAX_INSPECT_BYTES = int(os.getenv("WAF_MAX_INSPECT_BYTES", str(64 * 1024)))
MAX_JSON_DEPTH = 32


def strip_sql_comments(text: str) -> str:
    """Replace each /* ... */ with a space, in linear time."""
    out, pos = [], 0
    while True:
        start = text.find("/*", pos)
        end = text.find("*/", start + 2) if start >= 0 else -1
        if end < 0:
            out.append(text[pos:])
            return "".join(out)
        out.append(text[pos:start] + " ")
        pos = end + 2


def _too_deep(text: str) -> bool:
    depth, in_string, escaped = 0, False, False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return True
        elif ch in "]}":
            depth -= 1
    return False


def check_body(body: bytes, content_type: str):
    """Return (status, message) to reject the body, or None to allow it."""
    if not body:
        return None
    if len(body) > MAX_INSPECT_BYTES:
        return 413, "request body too large to inspect"
    if b"\x00" in body:
        return 400, "body must be UTF-8 text"
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return 400, "body must be UTF-8 text"
    is_json = "json" in content_type.lower()
    if is_json or text.lstrip().startswith(("{", "[")):
        if _too_deep(text):
            return 400, "JSON nested too deeply"
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            if is_json:
                return 400, "invalid JSON body"
    return None
