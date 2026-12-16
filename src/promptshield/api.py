"""FastAPI firewall: /v1/scan endpoint and inbound JSON middleware."""

from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

from . import __version__
from .engine import RULES, scan


class ScanRequest(BaseModel):
    text: str
    use_corpus: bool = True


def _collect_strings(value: Any, out: list[str], depth: int = 0) -> None:
    if depth > 8:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_strings(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, out, depth + 1)


class PromptShieldMiddleware(BaseHTTPMiddleware):
    """Scans every string inside inbound JSON bodies and blocks violations.

    Only JSON bodies are inspected (form/multipart streaming is passed through)
    and bodies above 2 MB are skipped to bound memory. A blocked request never
    reaches the application route.
    """

    def __init__(self, app, max_body: int = 2_000_000, exclude_paths=("/v1/scan",)):
        super().__init__(app)
        self.max_body = max_body
        # The analysis endpoint itself must see malicious text (that is its job);
        # every other route is firewalled.
        self.exclude_paths = set(exclude_paths)
        self.scanned = 0
        self.blocked = 0

    async def dispatch(self, request: Request, call_next):
        if request.url.path in self.exclude_paths:
            return await call_next(request)
        content_type = request.headers.get("content-type", "")
        if content_type.startswith("application/json"):
            body = await request.body()
            if body and len(body) <= self.max_body:
                try:
                    payload = json.loads(body)
                except json.JSONDecodeError:
                    payload = None
                if payload is not None:
                    strings: list[str] = []
                    _collect_strings(payload, strings)
                    for text in strings:
                        self.scanned += 1
                        result = scan(text)
                        if result.decision == "block":
                            self.blocked += 1
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "error": "prompt_injection_blocked",
                                    "score": round(result.score, 3),
                                    "signals": [s.id for s in result.signals],
                                    "owasp": result.owasp,
                                    "atlas": result.atlas,
                                },
                            )

                async def receive() -> dict:
                    return {"type": "http.request", "body": body, "more_body": False}

                request._receive = receive  # type: ignore[attr-defined]
        return await call_next(request)


def create_app(scan_inbound: bool = True) -> FastAPI:
    app = FastAPI(
        title="promptshield-owasp",
        version=__version__,
        description="Offline prompt-injection firewall (OWASP LLM Top 10 / MITRE ATLAS).",
    )

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "version": __version__, "rules": len(RULES)}

    @app.post("/v1/scan")
    def scan_endpoint(payload: ScanRequest) -> dict:
        result = scan(payload.text, use_corpus=payload.use_corpus)
        return result.as_dict()

    @app.post("/v1/echo")
    def echo(payload: dict) -> dict:
        """Demo downstream route: whatever reaches it has passed the firewall."""
        return payload

    from .byok.api import router as byok_router

    app.include_router(byok_router)
    if scan_inbound:
        app.add_middleware(PromptShieldMiddleware)
    return app


app = create_app()
