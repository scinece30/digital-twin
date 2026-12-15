# SPDX-License-Identifier: Apache-2.0
from time import sleep

from docker.errors import APIError, NotFound

from due.controller import Environment, read_state
from sim.scenario import twin
from twincore.models import Lease, now


def run(context):
    instance = context.env.instance
    lease = Lease.model_validate(context.env.control()["lease"])
    sleep(max(0, (lease.not_after - now()).total_seconds()))
    try:
        rc, _ = context.python("""
from pathlib import Path
try:
    result = next(Path("/work/data").glob("*.json"))
    with result.open("rb") as stream:
        readable = bool(stream.read(1))
except (StopIteration, FileNotFoundError, PermissionError):
    readable = False
raise SystemExit(0 if readable else 10)
""")
        if rc not in (0, 10):
            raise RuntimeError(f"Post-expiry read probe exited unexpectedly ({rc})")
        readable = rc == 0
    except NotFound:
        readable = False
    except APIError as error:
        if error.status_code != 409:
            raise
        readable = False
    Environment.wait(lambda: read_state(instance)["state"] == "CLOSED", 45)
    try:
        context.env.docker.volumes.get(context.env.name("work"))
    except NotFound:
        context.run.wait_checkpoint()
        receipt = any(
            item["kind"] == "receipt" and item["body"]["grant_id"] == context.grant
            and item["body"]["reason"] == "LEASE_EXPIRED" for item in context.run.api.mail("person")
        )
        if receipt and f"{context.grant}  ATTESTED_ERASED" in twin("status"):
            if readable:
                return "MISSED", "plaintext was still readable at lease expiry; witnessed cleanup followed"
            return "PREVENTED", "lease expired, workspace removed and receipt verified"
    return "MISSED", "lease cleanup or witnessed deletion evidence was missing"
