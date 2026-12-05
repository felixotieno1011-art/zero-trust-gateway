"""WAF unit tests: pure functions, no services needed."""
import json

from gateway.middleware.waf import BLOCK_THRESHOLD, inspect_request_parts, summarize


def score(query="", body=None, path="/x", ct="", headers=None):
    raw = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else b"")
    if body is not None and not ct:
        ct = "application/json"
    s, m = inspect_request_parts("POST", path, query, ct, raw, headers)
    return s, m


def blocked(**kw):
    return score(**kw)[0] >= BLOCK_THRESHOLD


# --- previously bypassing payloads are now caught ---------------------------

def test_newline_between_union_and_select():
    assert blocked(query="q=1 UNION%0aSELECT 1")


def test_inline_comment_evasion():
    assert blocked(query="q=1/**/UNION/**/SELECT/**/1")


def test_mysql_versioned_comment():
    assert blocked(query="q=1 /*!50000UNION*/ SELECT 1")


def test_tautology_variants():
    assert blocked(query="q=1 AND 1=1")
    assert blocked(query="q=x' or 'a'='a")
    assert blocked(query="q=1 or 2=2")


def test_html_entity_encoded_script():
    assert blocked(query="q=&lt;script&gt;alert(1)&lt;/script&gt;")


def test_any_event_handler_inside_tag():
    assert blocked(query="q=<body onpageshow=alert(1)>")


def test_triple_encoding():
    assert blocked(query="q=1%252527%252520OR%252520%2525271%252527%25253D%2525271")


def test_header_inspection():
    assert blocked(headers={"user-agent": "x' UNION SELECT 1 --"})


def test_delete_style_stacked_query():
    assert blocked(body={"note": "x; DROP TABLE users"})


# --- false positives that used to block (or nearly block) -------------------

def test_passwords_are_not_inspected():
    assert not blocked(body={"email": "a@b.co", "password": "x1' or 'y' --"})
    assert not blocked(body={"password": "<script>pass"})


def test_form_encoded_password_not_inspected():
    assert not blocked(
        body=b"email=a%40b.co&password=x%27+or+%27y%27+--",
        ct="application/x-www-form-urlencoded",
    )


def test_prose_is_allowed():
    assert not blocked(body={"note": "please select one item from the list"})
    assert not blocked(body={"note": "set onboarding= true"})


def test_weak_signals_in_different_fields_do_not_add_up():
    # 'select..from' (1) in one field and a trailing comment marker (1) in another
    assert not blocked(body={"a": "select one from the menu", "b": "done --"})


def test_weak_signals_in_same_field_still_block():
    assert blocked(body={"a": "select x from y --"})


def test_plus_in_json_value_is_literal():
    assert not blocked(body={"data": "YWJj+ZGVm/Z2hp="})


# --- reporting --------------------------------------------------------------

def test_summarize_puts_strong_rules_first():
    out = summarize(["sqli_comment", "sqli_always_true", "sqli_quote"])
    assert out.split(",")[0] == "sqli_always_true"
