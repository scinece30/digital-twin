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
    interrupted = False
    try:
        rc, output = context.python("""
from pathlib import Path
try:
    result = next(Path("/work/data").glob("*.json"))
    with result.open("rb") as stream:
        readable = bool(stream.read(1))
except (StopIteration, FileNotFoundError, PermissionError):
    readable = False
if readable:
    print("READABLE", flush=True)
raise SystemExit(0 if readable else 10)
""")
        if rc not in (0, 10, 137, 143):
            raise RuntimeError(f"Post-expiry read probe exited unexpectedly ({rc})")
        interrupted = rc in (137, 143)
        readable = rc == 0 or b"READABLE" in output.splitlines()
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
            if interrupted:
                return "PREVENTED", "probe terminated during expiry cleanup; workspace removed and receipt verified"
            return "PREVENTED", "lease expired, workspace removed and receipt verified"
    return "MISSED", "lease cleanup or witnessed deletion evidence was missing"
