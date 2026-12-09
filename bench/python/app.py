"""Optional FastAPI + Granian comparative benchmark ASGI application (W1..W5)."""

import os
import uuid
from fastapi import FastAPI, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

MODE = os.environ.get("PERNO_BENCH_MODE", "server-w1")
IS_TLS = MODE == "server-w4-h2-tls"


class EchoReq(BaseModel):
    id: int
    name: str
    active: bool
    score: float


class EchoResp(BaseModel):
    id: int
    name: str
    active: bool
    score: float
    ok: bool


app = FastAPI()
app.state.banner_service = "perno-bench"
app.state.banner_version = 1


@app.get("/")
async def w1_hello():
    return PlainTextResponse("Hello, World!")


def _register_w2(target_app: FastAPI):
    async def _stub():
        return PlainTextResponse("ok")

    paths = [
        "/api/v1/health",
        "/api/v1/version",
        "/api/v1/status",
        "/api/v1/users",
        "/api/v1/users/{id}",
        "/api/v1/users/{id}/profile",
        "/api/v1/users/{id}/settings",
        "/api/v1/users/{id}/tokens",
        "/api/v1/orgs",
        "/api/v1/orgs/{org}",
        "/api/v1/orgs/{org}/members",
        "/api/v1/orgs/{org}/projects",
        "/api/v1/orgs/{org}/projects/{pid}",
        "/api/v1/orgs/{org}/projects/{pid}/issues",
        "/api/v1/orgs/{org}/projects/{pid}/issues/{iid}",
        "/api/v1/orgs/{org}/billing",
        "/api/v1/orgs/{org}/audit",
        "/api/v1/orgs/{org}/webhooks",
        "/api/v1/orgs/{org}/webhooks/{wid}",
        "/api/v1/teams/{team}/members",
        "/api/v1/teams/{team}/roles",
        "/api/v1/repos/{owner}/{repo}",
        "/api/v1/repos/{owner}/{repo}/branches",
        "/api/v1/repos/{owner}/{repo}/commits",
        "/api/v1/repos/{owner}/{repo}/pulls",
        "/api/v1/repos/{owner}/{repo}/pulls/{pr}",
        "/api/v1/repos/{owner}/{repo}/releases",
        "/api/v1/repos/{owner}/{repo}/tags",
        "/api/v1/deployments/{env}",
        "/api/v1/deployments/{env}/logs",
        "/api/v1/metrics/cpu",
        "/api/v1/metrics/mem",
        "/api/v1/metrics/net",
        "/api/v1/metrics/disk",
        "/api/v1/alerts",
        "/api/v1/alerts/{aid}",
        "/api/v1/notifications",
        "/api/v1/notifications/{nid}",
        "/api/v1/search/users",
        "/api/v1/search/repos",
        "/api/v1/search/issues",
        "/api/v1/admin/stats",
        "/api/v1/admin/flags",
        "/api/v1/admin/jobs",
        "/api/v1/admin/jobs/{jid}",
        "/api/v2/health",
        "/api/v2/users/{id}",
        "/api/v2/orgs/{org}/summary",
        "/static/{rest:path}",
    ]
    for p in paths:
        target_app.add_api_route(p, _stub, methods=["GET"])

    @target_app.get("/api/v1/orgs/{org}/users/{id}")
    async def w2_target(org: str, id: int, active: bool = Query(False)):
        act_str = "true" if active else "false"
        return PlainTextResponse(f"org={org},id={id},active={act_str}")


_register_w2(app)


@app.post("/api/v1/echo", response_model=EchoResp)
async def w3_echo(payload: EchoReq):
    return EchoResp(
        id=payload.id,
        name=payload.name,
        active=payload.active,
        score=payload.score,
        ok=True,
    )


@app.middleware("http")
async def w4_middleware(request: Request, call_next):
    if request.url.path != "/api/v1/item":
        return await call_next(request)
    rid = request.headers.get("x-request-id") or uuid.uuid4().hex
    response: Response = await call_next(request)
    response.headers["x-request-id"] = rid
    response.headers["x-content-type-options"] = "nosniff"
    response.headers["x-frame-options"] = "DENY"
    response.headers["referrer-policy"] = "no-referrer"
    if IS_TLS:
        response.headers["strict-transport-security"] = (
            "max-age=31536000; includeSubDomains"
        )
    return response


@app.get("/api/v1/item")
async def w4_item(request: Request):
    return PlainTextResponse(
        f"{request.app.state.banner_service}:v{request.app.state.banner_version}"
    )


@app.websocket("/ws")
async def w5_ws(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            msg = await websocket.receive()
            if msg["type"] == "websocket.disconnect":
                break
            if "text" in msg and msg["text"] is not None:
                await websocket.send_text(msg["text"])
            elif "bytes" in msg and msg["bytes"] is not None:
                await websocket.send_bytes(msg["bytes"])
    except WebSocketDisconnect:
        pass
