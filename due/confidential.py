# SPDX-License-Identifier: Apache-2.0
"""Analysis-only measured workload for a Google Confidential Space instance."""
import os
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from time import sleep
from urllib.parse import urlsplit

import httpx

from due.core.app import Session
from due.core.gate import Gate
from twincore.attestation import AUDIENCE, binding
from twincore.client import API
from twincore.crypto import digest
from twincore.logchain import public_key
from twincore.models import AccessRequest, AttestationChallenge, AttestationEvidence, GrantMessage, now

SOCKET = "/run/container_launcher/teeserver.sock"


class ConfidentialSession(Session):
    def handle(self, item):
        if item["kind"] == "attest-challenge" and self.state == "LOCKED":
            challenge = AttestationChallenge.model_validate(item["body"])
            if (
                challenge.request_id != self.request.request_id or challenge.instance_id != self.instance
                or challenge.expires_at <= now() or not challenge.valid(self.person)
            ):
                return
            with httpx.Client(transport=httpx.HTTPTransport(uds=SOCKET), timeout=12) as launcher:
                response = launcher.post("http://localhost/v1/token", json={
                    "audience": AUDIENCE, "token_type": "OIDC",
                    "nonces": [binding(challenge, self.request, self.statement)],
                })
                response.raise_for_status()
            evidence = AttestationEvidence(
                request_id=challenge.request_id, instance_id=self.instance, nonce=challenge.nonce,
                token=response.text.strip(),
            )
            self.api.send("person", "attest-evidence", evidence.wire())
        elif item["kind"] == "grant":
            if GrantMessage.model_validate(item["body"]).export_plan is None:
                super().handle(item)
        elif item["kind"] == "delete":
            super().handle(item)


def main():
    if not Path(SOCKET).is_socket():
        raise SystemExit("Confidential Space launcher socket is unavailable")
    if len(Path("/proc/swaps").read_text().splitlines()) != 1 or not any(
        line.split(" - ")[0].split()[4] == "/dev/shm" and line.split(" - ")[1].startswith("tmpfs ")
        for line in Path("/proc/self/mountinfo").read_text().splitlines()
    ):
        raise SystemExit("The workload requires non-swappable temporary storage")
    api = API()
    for service in ("host", "log", "relay"):
        url = urlsplit(api.urls[service])
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise SystemExit("Configure authenticated HTTPS endpoints for the workload")
    image = os.environ["DUE_IMAGE"].removeprefix("sha256:")
    request = AccessRequest(
        request_id=token_hex(32), instance_id=token_hex(32), data_user_id=digest(b"confidential-space-workload-v1"),
        purpose_duo=["DUO:0000006"], record_scope=[], duration_days=1,
    )
    with TemporaryDirectory(dir="/dev/shm") as directory:
        work = Path(directory)
        outbox = work / "outbox"
        outbox.mkdir()
        session = ConfidentialSession(
            api, request, image, digest(b"fixed confidential workload v1"), public_key(os.environ["DUE_PERSON"]),
            work=work, gate=Gate(api, outbox, work / "disabled-export"),
        )
        session.statement = session.statement.model_copy(
            update={"attestation": "google-confidential-space"},
        ).signed(session.ik)
        while session.state != "CLEANUP":
            try:
                session.tick()
            except httpx.HTTPError:
                pass
            sleep(0.5)
        if any(work.iterdir()):
            raise RuntimeError("Managed temporary workspace could not be cleared")
    session.cleanup_complete()
    if session.receipt:
        api.send("person", "receipt", session.receipt.wire())


if __name__ == "__main__":
    main()
