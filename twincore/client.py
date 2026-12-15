# SPDX-License-Identifier: Apache-2.0
"""HTTP transport and signed log append."""
import os

import httpx

from twincore.crypto import b64, canonical_json, digest
from twincore.logchain import key_id
from twincore.models import LogEntry, now


class API:
    def __init__(self, http=None):
        gateway = os.environ.get("TWIN_GATEWAY")
        self.urls = {
            key: os.environ.get(f"TWIN_{key.upper()}_URL", f"{gateway}/{key}" if gateway else f"http://127.0.0.1:{port}")
            for key, port in {"host": 8001, "log": 8002, "witness": 8003, "relay": 8004}.items()
        }
        self.http = http or httpx.Client(timeout=5, trust_env=False)

    def call(self, service, method, path, body=None):
        response = self.http.request(method, self.urls[service] + path, json=body)
        response.raise_for_status()
        return response.json()

    def register(self, key, label):
        return self.call("log", "POST", "/actors", {"pub": b64(key.public_bytes_raw()), "label": label})["actor"]

    def event(self, key, kind, subjects, payload=None):
        for _ in range(12):
            head = self.call("log", "GET", "/head")
            entry = LogEntry(
                seq=head["size"] + 1, prev_hash=head["head"], time=now(), type=kind, subject=subjects,
                actor=key_id(key.public_key()), payload_hash=digest(canonical_json(payload)),
            ).signed(key)
            try:
                return self.call("log", "POST", "/entries", entry.wire())
            except httpx.HTTPStatusError as error:
                if error.response.status_code != 409:
                    raise
        raise RuntimeError("Log append contention exceeded retry limit")

    def send(self, mailbox, kind, body):
        return self.call("relay", "POST", f"/mail/{mailbox}", {"kind": kind, "body": body})

    def mail(self, mailbox):
        return self.call("relay", "GET", f"/mail/{mailbox}")

    def acknowledge(self, mailbox, item):
        self.call("relay", "DELETE", f"/mail/{mailbox}/{item['msg_id']}")
