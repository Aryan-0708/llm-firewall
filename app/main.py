"""FastAPI gateway: User -> INPUT GUARD -> Ollama -> OUTPUT GUARD -> User.

Behavior is controlled by app/policy.yaml. Every /chat request that reaches the
handler writes one audit record (no prompt or reply text, ever).
"""
import logging
import time
import traceback
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import ollama_client
from app.audit import AuditLog, AuditRecord, InputAudit, OutputAudit
from app.config import Policy, Settings, load_policy, load_settings
from app.guards.input_guard import InjectionClassifier, evaluate_prompt, validate_policy
from app.guards.output_guard import OutputGuard

logger = logging.getLogger("llm_firewall")


def log_guard_crash(guard_name: str, request_id: str, exc: Exception) -> None:
    """Log a guard crash WITHOUT the exception message.

    The message can contain the text being checked (a prompt or a model reply that
    may hold PII or secrets). We log the error TYPE and where it happened instead.
    """
    where = "".join(traceback.format_tb(exc.__traceback__))
    logger.error(
        "%s crashed (request_id=%s, error_type=%s)\n%s",
        guard_name, request_id, type(exc).__name__, where,
    )


# ---------- Pydantic models ----------
class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)


class ChatResponse(BaseModel):
    request_id: str
    response: str
    model: str
    redacted: bool = False  # True if the output guard removed PII or secrets


class HealthResponse(BaseModel):
    status: str  # always "ok" if the gateway itself is running
    ollama: str  # "up" or "down"


class BlockedResponse(BaseModel):
    request_id: str
    blocked: bool = True
    detail: str
    risk_score: float | None = None
    rules_triggered: list[str] = []


# ---------- App factory ----------
def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    classifier=None,
    output_guard=None,
    policy: Policy | None = None,
    audit_log=None,
) -> FastAPI:
    """Everything after `settings` can be swapped by tests. If None, the real thing is
    used: policy from app/policy.yaml, the real DeBERTa model, the real Presidio guard
    and a JSON-lines audit file."""
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Startup: anything wrong with the policy or the guards stops the app here,
        # with a clear message: fail closed, never "run without protection".
        pol = policy or load_policy()
        validate_policy(pol.input_guard)  # unknown rule names
        app.state.policy = pol
        app.state.audit = audit_log or AuditLog(pol.audit.path)
        app.state.output_guard = output_guard or OutputGuard.load(pol.output_guard)
        app.state.classifier = classifier or InjectionClassifier.load()  # slowest: last
        # One shared HTTP client for the whole app lifetime (not per request).
        app.state.http = httpx.AsyncClient(
            base_url=settings.ollama_url,
            timeout=settings.ollama_timeout_seconds,
            transport=transport,
        )
        app.state.settings = settings
        yield
        await app.state.http.aclose()

    app = FastAPI(title="LLM Firewall", lifespan=lifespan)

    @app.get("/health", response_model=HealthResponse)
    async def health():
        up = await ollama_client.is_up(app.state.http)
        return HealthResponse(status="ok", ollama="up" if up else "down")

    @app.post(
        "/chat",
        response_model=ChatResponse,
        responses={
            400: {"model": BlockedResponse, "description": "Blocked by the input guard"},
            403: {"model": BlockedResponse, "description": "Reply blocked by the output guard"},
            503: {"model": BlockedResponse, "description": "A guard failed; blocked (fail-closed)"},
        },
    )
    async def chat(req: ChatRequest):
        request_id = str(uuid.uuid4())
        started = time.perf_counter()
        guard_seconds = 0.0
        llm_seconds = None
        in_policy = app.state.policy.input_guard
        out_policy = app.state.policy.output_guard

        def record(status: int, input_audit: InputAudit, output_audit: OutputAudit | None = None):
            app.state.audit.write(
                AuditRecord(
                    request_id=request_id,
                    http_status=status,
                    model=settings.ollama_model,
                    input=input_audit,
                    output=output_audit,
                    guard_ms=guard_seconds * 1000,
                    llm_ms=None if llm_seconds is None else llm_seconds * 1000,
                    total_ms=(time.perf_counter() - started) * 1000,
                )
            )

        # ---- INPUT GUARD: regex first (fast), classifier second (heavy) ----
        crash = None
        t0 = time.perf_counter()
        try:
            result = evaluate_prompt(req.message, policy=in_policy)
            if not result.blocked:
                ml_score = await app.state.classifier.score_async(req.message)
                result = evaluate_prompt(req.message, ml_score=ml_score, policy=in_policy)
        except Exception as exc:
            crash = exc
        guard_seconds += time.perf_counter() - t0

        if crash is not None:
            # Never log the prompt itself.
            log_guard_crash("input guard", request_id, crash)
            input_audit = InputAudit(
                action="error", error_type=type(crash).__name__, fail_mode=in_policy.on_error
            )
            if in_policy.on_error == "block":  # fail closed (the default)
                record(503, input_audit)
                return JSONResponse(
                    status_code=503,
                    content=BlockedResponse(
                        request_id=request_id,
                        detail="Security check unavailable; request blocked",
                    ).model_dump(),
                )
            # on_error == "allow" (fail open, chosen explicitly in policy.yaml): the
            # prompt continues UNINSPECTED. The audit record above says so.
        else:
            input_audit = InputAudit(
                action=result.action,
                risk_score=round(result.risk_score, 4),
                rules_triggered=tuple(result.rules_triggered),
                classifier_score=None if result.ml_score is None else round(result.ml_score, 4),
            )
            if result.blocked:
                record(400, input_audit)
                return JSONResponse(
                    status_code=400,
                    content=BlockedResponse(
                        request_id=request_id,
                        detail="Request blocked by input guard",
                        risk_score=round(result.risk_score, 4),
                        rules_triggered=result.rules_triggered,
                    ).model_dump(),
                )

        # ---- OLLAMA ----
        t1 = time.perf_counter()
        try:
            text = await ollama_client.chat(app.state.http, settings.ollama_model, req.message)
        except ollama_client.OllamaTimeout:
            llm_seconds = time.perf_counter() - t1
            record(504, input_audit)
            raise HTTPException(status_code=504, detail="LLM backend timed out")
        except ollama_client.OllamaError:
            llm_seconds = time.perf_counter() - t1
            record(502, input_audit)
            raise HTTPException(status_code=502, detail="LLM backend error")
        llm_seconds = time.perf_counter() - t1

        # ---- OUTPUT GUARD: redact PII/secrets, or block the whole reply ----
        out = None
        crash = None
        t2 = time.perf_counter()
        try:
            out = await app.state.output_guard.check_async(text)
        except Exception as exc:
            crash = exc
        guard_seconds += time.perf_counter() - t2

        if crash is not None:
            log_guard_crash("output guard", request_id, crash)
            output_audit = OutputAudit(
                action="error", error_type=type(crash).__name__, fail_mode=out_policy.on_error
            )
            if out_policy.on_error == "block":  # fail closed: the uninspected reply is DISCARDED
                record(503, input_audit, output_audit)
                return JSONResponse(
                    status_code=503,
                    content=BlockedResponse(
                        request_id=request_id,
                        detail="Security check unavailable; response withheld",
                    ).model_dump(),
                )
            # on_error == "allow": the UNINSPECTED reply is returned (explicit opt-in).
            reply, redacted = text, False
        else:
            output_audit = OutputAudit(
                action=out.action,
                findings=tuple((f.entity_type, f.score) for f in out.findings),
            )
            if out.action == "block":
                record(403, input_audit, output_audit)
                return JSONResponse(
                    status_code=403,
                    content=BlockedResponse(
                        request_id=request_id,
                        detail="Response blocked by output guard",
                        rules_triggered=[f.entity_type for f in out.findings],
                    ).model_dump(),
                )
            reply, redacted = out.text, out.action == "redact"

        record(200, input_audit, output_audit)
        return ChatResponse(
            request_id=request_id,
            response=reply,
            model=settings.ollama_model,
            redacted=redacted,
        )

    return app


app = create_app()