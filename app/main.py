"""
Entrypoint for the fuzzer's own backend.

Run it:
    uvicorn app.main:app --reload --port 8000

(Separate from vulnerable-api, which is the *target* the fuzzer tests
against, typically on port 8001.)

Two routers:
- app.api.routes: /health and /execute (a single TestCase, Phase 2)
- app.api.scan:   /scan (the full pipeline, Phase 9 - the automation
                  boundary n8n orchestrates around)
"""

from fastapi import FastAPI

from app.api.routes import router
from app.api.scan import router as scan_router

app = FastAPI(
    title="IntelliFuzz",
    description="Autonomous API security testing pipeline.",
    version="0.2.0",
)

app.include_router(router)
app.include_router(scan_router)
