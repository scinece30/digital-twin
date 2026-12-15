# SPDX-License-Identifier: Apache-2.0
"""Proxy only explicit protocol routes to fixed Compose service names."""
import re

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request, Response

from twincore.client import API
from twincore.crypto import digest

TARGETS = {"log": "http://log:8002", "host": "http://host:8001", "relay": "http://relay:8004"}
RID = r"[0-9a-f]{64}"
MAIL = rf"(?:person|due-{RID})"
METHODS = ["GET", "POST", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"]
ROUTES = {
    "log": [(r"/(?:entries|head|actors)", {"GET"}), (r"/(?:entries|actors)", {"POST"})],
    "host": [(rf"/records/{RID}", {"GET"})],
    "relay": [(rf"/mail/{MAIL}", {"GET", "POST"}), (rf"/mail/{MAIL}/[0-9a-f]{{32}}", {"DELETE"})],
}


def create_app():
    app = FastAPI(docs_url=None, openapi_url=None, redoc_url=None)
    key = Ed25519PrivateKey.generate()
    audit = API()
    audit.urls["log"] = TARGETS["log"]

    @app.api_route("/{path:path}", methods=METHODS)
    async def forward(request: Request, path: str):
        service, _, suffix = path.partition("/")
        route = "/" + suffix
        if not any(re.fullmatch(pattern, route) and request.method in methods
                   for pattern, methods in ROUTES.get(service, [])):
            try:
                audit.register(key.public_key(), "gateway")
                audit.event(key, "REFUSED_EGRESS", [digest(b"gateway-refusal")])
            except httpx.HTTPError:
                return Response(status_code=503)
            return Response(status_code=403)
        try:
            async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as proxy:
                response = await proxy.request(
                    request.method, TARGETS[service] + route, params=request.query_params,
                    content=await request.body(), headers={"Content-Type": "application/json"},
                )
        except httpx.HTTPError:
            return Response(status_code=502)
        return Response(response.content, status_code=response.status_code, media_type="application/json")

    return app
