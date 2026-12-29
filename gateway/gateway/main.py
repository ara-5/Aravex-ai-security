"""AegisAI Gateway -- the single choke point every agent action must pass
through before it touches a real tool, database, or external API.

    USER -> AI Gateway -> Security Policy Engine -> AI Agent -> RAG / Tools / MCP

Nothing downstream of this service should trust an agent's own claim that an
action is safe. This is where that claim gets checked.
"""
from __future__ import annotations

import hmac
import logging
import os
import re
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from gateway import capabilities
from gateway.approvals.manager import ApprovalStatus, manager as approval_manager
from gateway.audit.logger import log_approval_resolution, log_auth_failure, log_decision, log_inspection
from gateway.identity.credentials import store as credential_store
from gateway.identity.registry import registry
from gateway.models import ActionRequest, Decision, PolicyDecision, SecurityFinding
from gateway.policy.engine import engine, sync_extra_rules_to_opa
from gateway.security.anomaly import tracker as anomaly_tracker
from gateway.security.inspection import inspect_text
from gateway.telemetry import metrics
from gateway.telemetry.otel import get_tracer

_startup_logger = logging.getLogger("aegisai.startup")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not credential_store.is_configured():
        _startup_logger.warning(
            "No agent credentials loaded (gateway/identity/agent_credentials.yaml missing or empty) -- "
            "every /v1/agent-action call will be rejected with 401. "
            "Run `python scripts/generate_agent_keys.py` to mint credentials."
        )
    installed = sync_extra_rules_to_opa()
    if installed:
        _startup_logger.info("installed %d extra rule(s) on OPA", installed)
    yield


app = FastAPI(
    title="AegisAI Gateway",
    description="Zero-trust runtime security gateway for autonomous AI agents.",
    version="0.1.0",
    lifespan=lifespan,
)


def _authenticate(agent_id: str, authorization: str | None) -> None:
    """Proves the caller actually is the agent it claims to be, before
    anything else runs. This is AuthN; the policy engine downstream handles
    AuthZ (what that verified identity is allowed to do). Fails closed: no
    credential store configured means no request gets through.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        log_auth_failure(agent_id, "missing bearer credential")
        anomaly_tracker.record_denial(agent_id)
        raise HTTPException(status_code=401, detail="missing bearer credential")

    presented_key = authorization[len("bearer "):].strip()
    if not credential_store.verify(agent_id, presented_key):
        log_auth_failure(agent_id, "credential did not match claimed agent_id")
        anomaly_tracker.record_denial(agent_id)
        raise HTTPException(status_code=401, detail=f"credential does not match agent '{agent_id}'")


def authenticate_agent(
    action: ActionRequest,
    authorization: Annotated[str | None, Header()] = None,
) -> ActionRequest:
    _authenticate(action.agent_id, authorization)
    return action


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.get("/metrics")
def metrics_endpoint() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/v1/agents")
def list_agents() -> list[dict]:
    return [a.model_dump() for a in registry.agents.values()]


def _capability_denial(request: ActionRequest, token: str | None) -> str | None:
    """Why a presented (or required) capability does not allow this request, or None.

    A capability only ever adds restrictions on top of the normal policy. Never presenting
    one is fine unless GATEWAY_REQUIRE_CAPABILITY=1, so existing callers are unaffected."""
    if token is None:
        if os.environ.get("GATEWAY_REQUIRE_CAPABILITY") == "1":
            return "a capability is required but none was presented"
        return None
    key = os.environ.get("GATEWAY_CAPABILITY_ROOT_KEY", "").encode("utf-8")
    verdict = capabilities.verify(key, token, {
        "agent_id": request.agent_id, "tool_id": request.tool_id, "action": request.action,
        "resource": request.resource, "record_count": request.record_count, "destination": request.destination})
    return None if verdict.ok else f"capability refused: {verdict.reason}"


@app.post("/v1/agent-action", response_model=PolicyDecision)
def agent_action(request: Annotated[ActionRequest, Depends(authenticate_agent)],
                 x_aravex_capability: Annotated[str | None, Header()] = None) -> PolicyDecision:
    """The zero-trust checkpoint. Every tool call an agent wants to make is
    submitted here first; only an ALLOW response authorizes execution."""
    tracer = get_tracer()
    with tracer.start_as_current_span("agent_action") as span:
        span.set_attribute("aegisai.agent_id", request.agent_id)
        span.set_attribute("aegisai.tool_id", request.tool_id)
        span.set_attribute("aegisai.action", request.action)
        span.set_attribute("aegisai.resource", request.resource)

        denial = _capability_denial(request, x_aravex_capability)
        if denial:
            anomaly_tracker.record_denial(request.agent_id)
            decision = PolicyDecision(
                request_id=request.request_id, agent_id=request.agent_id, action=request.action,
                resource=request.resource, decision=Decision.DENY, risk_score=1.0,
                reasons=[denial], matched_rules=["capability"])
        else:
            decision = engine.evaluate(request)

        span.set_attribute("aegisai.decision", decision.decision.value)
        span.set_attribute("aegisai.risk_score", decision.risk_score)

        if decision.decision == Decision.HUMAN_APPROVAL:
            record = approval_manager.create(request, decision)
            decision.approval_id = record.approval_id
            metrics.PENDING_APPROVALS.set(approval_manager.pending_count())

        log_decision(request, decision)
        metrics.record_decision(
            agent_id=request.agent_id,
            decision=decision.decision.value,
            risk_score=decision.risk_score,
            matched_rules=decision.matched_rules,
            findings=decision.findings,
        )

        return decision


class InspectRequest(BaseModel):
    # Longer text is refused, not cut short: an uninspected tail would look inspected.
    agent_id: str
    text: str = Field(max_length=20_000)
    direction: Literal["input", "output"] = "input"
    system_prompt: str | None = Field(default=None, max_length=8_000)


class InspectResponse(BaseModel):
    verdict: Literal["allow", "flag", "sanitize", "block"]
    score: float
    findings: list[SecurityFinding]
    redacted_text: str | None


@app.post("/v1/inspect", response_model=InspectResponse)
def inspect(body: InspectRequest, authorization: Annotated[str | None, Header()] = None) -> InspectResponse:
    """Checks text that is not a tool call: a message on its way to a model, or a model's reply.
    Advisory. It authorizes nothing; tool calls still go through /v1/agent-action."""
    _authenticate(body.agent_id, authorization)
    result = inspect_text(body.text, body.direction, body.system_prompt)
    log_inspection(body.agent_id, body.direction, result.verdict, result.score,
                   [f"{f.category}:{f.detail}" for f in result.findings])
    for finding in result.findings:
        metrics.SECURITY_FINDINGS_TOTAL.labels(category=finding.category).inc()
    return InspectResponse(verdict=result.verdict, score=result.score, findings=result.findings,
                           redacted_text=result.redacted_text)


class ApprovalResolutionRequest(BaseModel):
    approver: str | None = None  # optional; if given it must match the authenticated approver
    approved: bool


def _bearer(authorization: str | None) -> str:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[len("bearer "):].strip()
    return ""


_APPROVER_NAME = re.compile(r"^[A-Za-z0-9_.@-]+$")


def _approvers() -> dict[str, str]:
    """name -> key. GATEWAY_APPROVER_KEYS is "name:key,name:key"; the older single
    GATEWAY_APPROVER_KEY is accepted as the identity "approver". Malformed entries
    are ignored, so a typo cannot create an approver with an empty key."""
    found: dict[str, str] = {}
    for entry in os.environ.get("GATEWAY_APPROVER_KEYS", "").split(","):
        name, _, key = entry.strip().partition(":")
        if name and key and _APPROVER_NAME.match(name):
            found[name] = key
    legacy = os.environ.get("GATEWAY_APPROVER_KEY", "")
    if legacy:
        found.setdefault("approver", legacy)
    return found


def _approver_identity(token: str) -> str | None:
    """The approver this token belongs to, or None. Every key is compared so the
    time taken does not depend on which one matched."""
    who = None
    for name, key in _approvers().items():
        if token and hmac.compare_digest(token.encode(), key.encode()):
            who = name
    return who


def require_approver(authorization: Annotated[str | None, Header()] = None) -> str:
    """Resolving approvals is the human-oversight control, so it needs its own
    credential, separate from every agent key: an agent must never be able to
    approve its own request. Each approver has a key of their own, and the
    returned name is what the audit trail records. Fails closed: with no approver
    keys configured the approval endpoints are disabled rather than open."""
    if not _approvers():
        raise HTTPException(status_code=503, detail="no approver keys configured; approval endpoints are disabled")
    who = _approver_identity(_bearer(authorization))
    if who is None:
        log_auth_failure("approver", "missing or invalid approver credential")
        raise HTTPException(status_code=401, detail="approver credential required")
    return who


@app.get("/v1/approvals", dependencies=[Depends(require_approver)])
def list_pending_approvals() -> list[dict]:
    return [r.model_dump() for r in approval_manager.list_pending()]


@app.get("/v1/approvals/{approval_id}")
def get_approval(approval_id: str, authorization: Annotated[str | None, Header()] = None) -> dict:
    """Status of one approval. The approver may read any; an agent may read only its
    own, so the caller can poll. Unknown id and wrong credential look the same."""
    token = _bearer(authorization)
    record = approval_manager.get(approval_id)
    if _approver_identity(token):
        if record is None:
            raise HTTPException(status_code=404, detail="approval not found")
        return record.model_dump()
    if record is None or not token or not credential_store.verify(record.request.agent_id, token):
        raise HTTPException(status_code=401, detail="credential required")
    return record.model_dump()


@app.post("/v1/approvals/{approval_id}/decision")
def resolve_approval(approval_id: str, body: ApprovalResolutionRequest,
                     approver: Annotated[str, Depends(require_approver)]) -> dict:
    """The approver recorded is the one the credential belongs to, never a name
    the caller typed."""
    if body.approver is not None and body.approver != approver:
        raise HTTPException(status_code=400, detail="approver in the body does not match the credential")
    record = approval_manager.get(approval_id)
    if record is None:
        raise HTTPException(status_code=404, detail="approval not found")
    if record.status != ApprovalStatus.PENDING:
        raise HTTPException(status_code=409, detail=f"approval already {record.status.value}")

    resolved = approval_manager.resolve(approval_id, approver, body.approved)
    metrics.PENDING_APPROVALS.set(approval_manager.pending_count())
    log_approval_resolution(approval_id, approver, body.approved, resolved.decision)
    return resolved.model_dump()
