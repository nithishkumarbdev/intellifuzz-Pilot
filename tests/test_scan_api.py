"""
Tests for app.api.scan - the automation boundary n8n orchestrates
around. Covers input validation (real 4xx), the target allowlist and
spec-directory confinement (the SSRF / arbitrary-file-read defenses),
the distinct scan OUTCOMES (completed with findings, completed with
zero findings, failed/unreachable), and secret safety.

Full-scan tests use the isolated live-server fixture (fresh seed data,
real socket) with a short timeout, for the same reason every full-spec
test since Phase 4 does: the spec includes /slow, and only a real
client with a real timeout excludes it safely.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app

EXAMPLES_DIR = Path(__file__).parent.parent / "examples"


@pytest.fixture
def scan_env(monkeypatch, tmp_path):
    """Spec dir = the repo's examples/, report dir = a temp dir."""
    monkeypatch.setenv("INTELLIFUZZ_SPEC_DIR", str(EXAMPLES_DIR))
    monkeypatch.setenv("INTELLIFUZZ_REPORT_DIR", str(tmp_path / "reports"))


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://fuzzer-test") as c:
        yield c


def _body(target, **overrides):
    body = {
        "spec_path": "vulnerable-api-openapi.json",
        "target_base_url": target,
        "auth_header": "x-api-token",
        "auth_value": "alice-token",
        "timeout_seconds": 1.0,
        "max_mutations": 150,  # enough to reliably reach the field/mutation combos that trip BEHAVIOR-001 live (verified: 40 -> 0 findings, 100+ -> reliable findings)
        "skip_methods": ["DELETE"],
        "use_llm": False,
    }
    body.update(overrides)
    return body


# --- Input validation ---------------------------------------------------


async def test_missing_target_rejected(client, scan_env):
    r = await client.post("/scan", json={"spec_path": "vulnerable-api-openapi.json"})
    assert r.status_code == 422


async def test_missing_spec_rejected(client, scan_env):
    r = await client.post("/scan", json={"target_base_url": "http://localhost:8001"})
    assert r.status_code == 422


async def test_unsupported_report_format_rejected(client, scan_env, monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://localhost:8001", formats=["pdf"]))
    assert r.status_code == 400
    assert "Unsupported report format" in r.json()["detail"]


async def test_invalid_openapi_spec_rejected(client, monkeypatch, tmp_path):
    (tmp_path / "bad.json").write_text(json.dumps({"not": "an openapi doc"}))
    monkeypatch.setenv("INTELLIFUZZ_SPEC_DIR", str(tmp_path))
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://localhost:8001", spec_path="bad.json"))
    assert r.status_code == 400
    assert "Invalid OpenAPI spec" in r.json()["detail"]


# --- Security: target allowlist + spec directory confinement -------------


async def test_refuses_all_targets_when_allowlist_unset(client, scan_env, monkeypatch):
    monkeypatch.delenv("ALLOWED_TARGETS", raising=False)
    r = await client.post("/scan", json=_body("http://localhost:8001"))
    assert r.status_code == 403
    assert "ALLOWED_TARGETS" in r.json()["detail"]


async def test_refuses_target_not_in_allowlist(client, scan_env, monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://evil.example.com"))
    assert r.status_code == 403
    assert "not in ALLOWED_TARGETS" in r.json()["detail"]


async def test_allowlist_is_not_fooled_by_a_lookalike_host(client, scan_env, monkeypatch):
    """'http://localhost:8001.evil.com' starts with the allowed string
    'http://localhost:8001' - a naive startswith() would let it through.
    The check requires an exact match or a '/' boundary."""
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://localhost:8001.evil.com"))
    assert r.status_code == 403


async def test_spec_path_traversal_rejected(client, scan_env, monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://localhost:8001", spec_path="../PROJECT_STATE.md"))
    assert r.status_code == 400
    assert "must resolve inside" in r.json()["detail"]


async def test_absolute_spec_path_outside_spec_dir_rejected(client, scan_env, monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://localhost:8001", spec_path="/etc/passwd"))
    assert r.status_code == 400


async def test_nonexistent_spec_rejected(client, scan_env, monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "http://localhost:8001")
    r = await client.post("/scan", json=_body("http://localhost:8001", spec_path="nope.json"))
    assert r.status_code == 400
    assert "not found" in r.json()["detail"]


# --- Scan outcomes -------------------------------------------------------


async def test_completed_scan_with_findings(client, scan_env, monkeypatch, isolated_live_vulnerable_api_url):
    monkeypatch.setenv("ALLOWED_TARGETS", isolated_live_vulnerable_api_url)
    r = await client.post("/scan", json=_body(isolated_live_vulnerable_api_url))
    assert r.status_code == 200
    data = r.json()

    assert data["status"] == "completed"
    assert data["scan_id"].startswith("scan-")
    assert data["findings_detected"] is True
    assert data["summary"]["total"] > 0
    assert data["summary"]["total"] == sum(data["summary"][k] for k in ("high", "medium", "low", "info"))
    assert data["error"] is None
    assert set(data["reports"]) == {"json", "markdown", "html"}
    for path in data["reports"].values():
        assert Path(path).exists()


async def test_completed_scan_with_zero_findings_is_success_not_error(
    client, monkeypatch, tmp_path, isolated_live_vulnerable_api_url
):
    """A spec with only GET /health has no params or body, so the
    mutation engine generates nothing and there is nothing to find.
    That's status=completed, findings_detected=false - a successful
    scan, explicitly NOT a failure."""
    spec_dir = tmp_path / "specs"
    spec_dir.mkdir()
    (spec_dir / "health-only.json").write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "info": {"title": "Health Only", "version": "1"},
                "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
            }
        )
    )
    monkeypatch.setenv("INTELLIFUZZ_SPEC_DIR", str(spec_dir))
    monkeypatch.setenv("INTELLIFUZZ_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALLOWED_TARGETS", isolated_live_vulnerable_api_url)

    r = await client.post("/scan", json=_body(isolated_live_vulnerable_api_url, spec_path="health-only.json"))
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "completed"
    assert data["findings_detected"] is False
    assert data["summary"] == {"total": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert data["error"] is None

    report = json.loads(Path(data["reports"]["json"]).read_text())
    assert report["metadata"]["total_findings"] == 0


async def test_unreachable_target_is_a_clean_failed_outcome(client, scan_env, monkeypatch, unused_port_url):
    monkeypatch.setenv("ALLOWED_TARGETS", unused_port_url)
    r = await client.post("/scan", json=_body(unused_port_url))
    assert r.status_code == 200  # a scan outcome for the orchestrator to branch on, not a transport error
    data = r.json()
    assert data["status"] == "failed"
    assert data["findings_detected"] is False
    assert "unreachable" in data["error"].lower()
    assert data["reports"] == {}


async def test_only_requested_formats_generated(client, scan_env, monkeypatch, isolated_live_vulnerable_api_url):
    monkeypatch.setenv("ALLOWED_TARGETS", isolated_live_vulnerable_api_url)
    r = await client.post("/scan", json=_body(isolated_live_vulnerable_api_url, formats=["json"]))
    assert set(r.json()["reports"]) == {"json"}


async def test_scan_ids_are_unique(client, scan_env, monkeypatch, unused_port_url):
    monkeypatch.setenv("ALLOWED_TARGETS", unused_port_url)
    ids = {(await client.post("/scan", json=_body(unused_port_url))).json()["scan_id"] for _ in range(5)}
    assert len(ids) == 5


# --- Secret safety -------------------------------------------------------


async def test_credentials_never_appear_in_response_or_reports(
    client, scan_env, monkeypatch, isolated_live_vulnerable_api_url
):
    secret = "alice-token"
    monkeypatch.setenv("ALLOWED_TARGETS", isolated_live_vulnerable_api_url)
    r = await client.post("/scan", json=_body(isolated_live_vulnerable_api_url, auth_value=secret))
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "completed"

    assert secret not in r.text
    for path in data["reports"].values():
        assert secret not in Path(path).read_text()
