"""
The POST /scan endpoint: n8n's (or anyone's) automation boundary into
the full IntelliFuzz pipeline. This is deliberately the ONLY place an
external orchestrator talks to - it wraps the exact same building
blocks app/cli.py already uses (parse -> baseline -> deterministic+LLM
mutations -> execute -> analyze -> rules -> report), not a competing
implementation of any of them. n8n orchestrates around this HTTP
boundary; it never reimplements mutation logic, security rules, or
reporting itself.

Two categories of failure, handled differently on purpose:
- Bad input (unauthorized target, spec outside the allowed directory,
  invalid OpenAPI, unsupported format) -> a real 4xx HTTP error. The
  caller's fault; nothing was attempted.
- A scan that ran but didn't succeed (target unreachable, an
  unexpected internal error) -> a normal 200 response with
  status="failed" and an `error` field. This is a legitimate SCAN
  OUTCOME for an orchestrator to branch on, not a transport-level
  failure.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.core.config import RunnerSettings
from app.fuzzer.baseline import capture_baselines
from app.fuzzer.mutations.models import MutationConfig
from app.generator.config import build_provider, load_llm_settings
from app.generator.models import GeneratorConfig
from app.generator.pipeline import run_combined_fuzzing_pass
from app.parser.openapi_parser import ParserError, parse_openapi_spec
from app.reports.service import ReportService
from app.rules.pipeline import evaluate_fuzzing_results

router = APIRouter()

SUPPORTED_FORMATS = ("json", "markdown", "html")

# Spec files must live under this directory - a request body must never
# be able to name an arbitrary filesystem path.
SPEC_DIR_ENV = "INTELLIFUZZ_SPEC_DIR"
REPORT_DIR_ENV = "INTELLIFUZZ_REPORT_DIR"


def _spec_dir() -> Path:
    return Path(os.getenv(SPEC_DIR_ENV, "examples")).resolve()


def _report_dir() -> str:
    return os.getenv(REPORT_DIR_ENV, "reports")


def _allowed_targets() -> list[str]:
    """
    Comma-separated list of allowed target base URLs, from
    ALLOWED_TARGETS. Empty by default - meaning nothing is scannable
    until explicitly configured. A webhook that scans "whatever host
    the caller sends" is exactly the SSRF-style risk a security-testing
    tool's own threat model has to take seriously about itself, not
    just about the targets it tests.
    """
    raw = os.getenv("ALLOWED_TARGETS", "")
    return [t.strip().rstrip("/") for t in raw.split(",") if t.strip()]


class ScanRequest(BaseModel):
    spec_path: str
    target_base_url: str
    auth_header: Optional[str] = None
    auth_value: Optional[str] = None
    timeout_seconds: float = 5.0
    max_mutations: int = 200
    skip_methods: list[str] = Field(default_factory=list)
    formats: list[str] = Field(default_factory=lambda: list(SUPPORTED_FORMATS))
    use_llm: bool = True


class ScanSummaryPayload(BaseModel):
    total: int
    high: int
    medium: int
    low: int
    info: int


class ScanResponse(BaseModel):
    status: str  # "completed" | "failed"
    scan_id: str
    findings_detected: bool
    summary: ScanSummaryPayload
    reports: dict[str, str]
    error: Optional[str] = None


def _resolve_spec_path(spec_path: str) -> Path:
    spec_dir = _spec_dir()
    candidate = (spec_dir / spec_path).resolve()
    if candidate != spec_dir and spec_dir not in candidate.parents:
        raise HTTPException(status_code=400, detail=f"spec_path must resolve inside {spec_dir}")
    if not candidate.is_file():
        raise HTTPException(status_code=400, detail=f"Spec file not found: {spec_path}")
    return candidate


def _validate_target(target_base_url: str) -> None:
    allowed = _allowed_targets()
    if not allowed:
        raise HTTPException(
            status_code=403,
            detail="No ALLOWED_TARGETS configured - refusing to scan any target. "
            "Set the ALLOWED_TARGETS environment variable to authorize specific targets.",
        )
    normalized = target_base_url.rstrip("/")
    if not any(normalized == t or normalized.startswith(f"{t}/") for t in allowed):
        raise HTTPException(status_code=403, detail=f"Target {target_base_url!r} is not in ALLOWED_TARGETS")


def _failed_response(scan_id: str, error: str) -> ScanResponse:
    return ScanResponse(
        status="failed",
        scan_id=scan_id,
        findings_detected=False,
        summary=ScanSummaryPayload(total=0, high=0, medium=0, low=0, info=0),
        reports={},
        error=error,
    )


@router.post("/scan", response_model=ScanResponse)
async def scan(request: ScanRequest) -> ScanResponse:
    scan_id = f"scan-{uuid.uuid4().hex[:12]}"

    # --- Input validation: the caller's fault, nothing was attempted yet. ---
    _validate_target(request.target_base_url)
    spec_file = _resolve_spec_path(request.spec_path)

    formats = request.formats or list(SUPPORTED_FORMATS)
    unsupported = [f for f in formats if f not in SUPPORTED_FORMATS]
    if unsupported:
        raise HTTPException(status_code=400, detail=f"Unsupported report format(s): {unsupported}")

    try:
        spec = parse_openapi_spec(spec_file)
    except ParserError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid OpenAPI spec: {exc}") from exc

    # --- Scan execution: from here on, a failure is a SCAN OUTCOME, not an HTTP error. ---
    try:
        settings = RunnerSettings(
            base_url=request.target_base_url,
            auth_header_name=request.auth_header,
            auth_header_value=request.auth_value,
            request_timeout_seconds=request.timeout_seconds,
        )
        fuzz_config = MutationConfig(
            max_total_mutations=request.max_mutations,
            skip_methods={m.upper() for m in request.skip_methods},
        )

        baseline_store = await capture_baselines(spec, settings)
        # capture_baselines/execute_test_case never raise for network-level
        # failures (Phase 2's own design - a connection error becomes a
        # TestResult with `error` set, not an exception). So "target
        # unreachable" is detected here explicitly, not via try/except.
        baseline_ok = sum(1 for b in baseline_store.all() if b.result.executed)
        if len(baseline_store) > 0 and baseline_ok == 0:
            return _failed_response(
                scan_id, f"Target unreachable - 0/{len(baseline_store)} baselines executed successfully"
            )

        provider = build_provider(load_llm_settings()) if request.use_llm else None
        combined_summary = await run_combined_fuzzing_pass(
            spec, baseline_store, settings, provider=provider, fuzz_config=fuzz_config, generator_config=GeneratorConfig()
        )

        findings = evaluate_fuzzing_results(baseline_store, combined_summary.results_by_endpoint)

        written = ReportService().generate(
            findings,
            output_dir=_report_dir(),
            formats=formats,
            target_base_url=request.target_base_url,
            spec_title=spec.title,
            base_filename=scan_id,
        )

        severity_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in findings:
            severity_counts[finding.severity.value] += 1

        return ScanResponse(
            status="completed",
            scan_id=scan_id,
            findings_detected=len(findings) > 0,
            summary=ScanSummaryPayload(total=len(findings), **severity_counts),
            reports={fmt: str(path) for fmt, path in written.items()},
        )
    except Exception as exc:  # noqa: BLE001 - last resort: a clean failed-scan response, never an unhandled 500
        return _failed_response(scan_id, str(exc))
