"""Body size limit, request IDs and audit log."""
import json
import time
from pathlib import Path

from gateway.middleware.access_log import classify

GATEWAY_LOG = Path(__file__).resolve().parent.parent / ".pytest_service_8180.log"


def _find_record(request_id: str):
    for _ in range(30):
        if GATEWAY_LOG.exists():
            for line in GATEWAY_LOG.read_text().splitlines():
                if request_id in line:
                    return line, json.loads(line)
        time.sleep(0.1)
    raise AssertionError(f"no audit record for {request_id}")


# --- body size limit --------------------------------------------------------

def test_oversized_body_rejected_before_auth(gateway_client):
    r = gateway_client.post(
        "/api/a/echo",
        content=b"x" * (1024 * 1024 + 1),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 413
    assert r.json()["error"] == "request body too large"


def test_small_body_passes_limit(gateway_client):
    r = gateway_client.post("/api/a/echo", json={"a": 1})
    assert r.status_code == 401  # reached auth, so the limit let it through


# --- request IDs ------------------------------------------------------------

def test_request_id_generated(gateway_client):
    r = gateway_client.get("/health")
    assert len(r.headers["x-request-id"]) == 32


def test_valid_client_request_id_is_echoed(gateway_client):
    r = gateway_client.get("/health", headers={"X-Request-ID": "trace-abc-12345"})
    assert r.headers["x-request-id"] == "trace-abc-12345"


def test_invalid_client_request_id_is_replaced(gateway_client):
    r = gateway_client.get("/health", headers={"X-Request-ID": "bad id!!"})
    assert r.headers["x-request-id"] != "bad id!!"
    assert len(r.headers["x-request-id"]) == 32


# --- audit log --------------------------------------------------------------

def test_audit_record_written_without_secrets(gateway_client):
    rid = f"audit-test-{time.time_ns()}"
    r = gateway_client.get(
        "/api/a/hello?token=supersecretquery",
        headers={"X-Request-ID": rid, "Authorization": "Bearer sekritvalue"},
    )
    assert r.status_code == 401

    line, rec = _find_record(rid)
    assert rec["status"] == 401
    assert rec["blocked_by"] == "auth"
    assert rec["path"] == "/api/a/hello"
    assert "supersecretquery" not in line
    assert "sekritvalue" not in line


def test_audit_records_waf_block(gateway_client):
    rid = f"audit-waf-{time.time_ns()}"
    gateway_client.get("/api/a/echo?id=1' OR '1'='1", headers={"X-Request-ID": rid})
    _, rec = _find_record(rid)
    assert rec["status"] == 403
    assert rec["blocked_by"] == "waf"
    assert rec["waf_rule"]


# --- classification (pure) --------------------------------------------------

def test_classify():
    assert classify("/auth/login", 401, None) == ("auth.login", "failure", None)
    assert classify("/auth/login", 429, None) == ("auth.login", "failure", "rate_limit")
    assert classify("/api/a/x", 403, "sqli_union_select") == ("request", "failure", "waf")
    assert classify("/api/a/x", 401, None) == ("request", "failure", "auth")
    assert classify("/x", 413, None) == ("request", "failure", "body_limit")
    assert classify("/api/a/x", 200, None) == ("request", "success", None)
