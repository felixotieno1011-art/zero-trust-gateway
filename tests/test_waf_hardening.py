import json
import time

import pytest

from gateway.middleware.body_guard import check_body
from gateway.middleware.waf import inspect_request_parts

ESCAPED = '{"q":"\\u003cscript\\u003e"}'


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32"])
def test_other_encodings_rejected(encoding):
    assert check_body(ESCAPED.encode(encoding), "application/json")[0] == 400


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_escaped_json_inspected_whatever_the_content_type(encoding):
    body = ESCAPED.encode(encoding)
    score, _ = inspect_request_parts("POST", "/", "", "text/plain", body)
    assert score >= 2


def test_deep_json_rejected():
    body = b"[" * 30000 + b"]" * 30000
    assert check_body(body, "application/json")[0] == 400


def test_oversized_body_rejected():
    assert check_body(b"a" * (64 * 1024 + 1), "text/plain")[0] == 413


def test_hostile_comments_are_fast():
    started = time.perf_counter()
    inspect_request_parts("POST", "/", "", "text/plain", b"/*a" * 21000)
    assert time.perf_counter() - started < 1.0


def test_non_english_json_allowed():
    body = json.dumps({"name": "Zoë 日本"}, ensure_ascii=False).encode()
    assert check_body(body, "application/json") is None
