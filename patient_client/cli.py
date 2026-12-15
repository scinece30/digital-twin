# SPDX-License-Identifier: Apache-2.0
"""Person-facing Twin commands."""
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from time import monotonic, sleep

import httpx
import typer
from cryptography.exceptions import InvalidTag

from patient_client.artifacts import assess_artifacts
from patient_client.attestation import HardwarePolicy, issue_challenge
from patient_client.grants import access_request, approve_plan as approve_export_plan, decide_export, grant as grant_request
from patient_client.ingest import ingest as ingest_records, observation_records, shred as shred_record
from patient_client.keystore import Keystore, atomic_write
from patient_client.status import copy_status
from patient_client.verify import receipts, verified_log
from twincore.client import API
from twincore.crypto import canonical_json, digest
from twincore.models import AccessRequest, DeleteRequest, ExportManifest, Lease, Policy, now

app = typer.Typer(no_args_is_help=True)
leases = typer.Typer(no_args_is_help=True)
app.add_typer(leases, name="lease")


@contextmanager
def client(create=False, allow_pending=False):
    try:
        store = Keystore()
        with store.lock.transaction(write=True), httpx.Client(timeout=5, trust_env=False) as http:
            store.unlock(create)
            if store.clear["pending_shred"] and not allow_pending:
                raise ValueError("Resume the pending twin shred before continuing")
            yield store, API(http)
    except (ValueError, InvalidTag, httpx.HTTPError, OSError, KeyError) as error:
        typer.echo(f"Twin command failed: {error or 'keystore authentication failed'}", err=True)
        raise typer.Exit(1) from error


@app.command()
def init():
    with client(create=True) as (store, api):
        if "witness" not in store.clear:
            store.clear["witness"] = api.call("witness", "GET", "/status")["pub"]
        for name, value in (("policy.json", Policy().wire()), ("reference_measurements.json", [])):
            path = store.home / name
            if not path.exists():
                atomic_write(path, canonical_json(value))
        store.save()
        typer.echo(api.register(store.identity.public_key(), "person"))


@app.command()
def ingest(file: Path, source: str = typer.Option(...)):
    with client() as (store, api):
        for rid in ingest_records(store, api, observation_records(file), source):
            typer.echo(rid)


@app.command()
def requests():
    with client() as (_, api):
        for item in api.mail("person"):
            if item["kind"] in ("access", "replica"):
                request = AccessRequest.model_validate(item["body"])
                typer.echo(f"{item['kind']} {request.model_dump_json()}")
            elif item["kind"] == "export":
                manifest = ExportManifest.model_validate(item["body"]["manifest"])
                typer.echo(f"export {manifest.model_dump_json(by_alias=True)}")


@app.command()
def approve_plan(
    request_id: str, workload: Path, filename: str = typer.Option(...),
    classification: str = typer.Option(...), max_bytes: int = typer.Option(4 * 1024 * 1024),
):
    """Approve one output for this script and request before releasing input keys."""
    with client() as (store, api):
        source = workload.read_bytes()
        if not source or len(source) > 48 * 1024:
            raise ValueError("Supply a Python script of at most 48 KiB")
        plan = approve_export_plan(store, api, request_id, digest(source), filename, classification, max_bytes)
        typer.echo(plan.model_dump_json(exclude={"sig"}))


@app.command()
def configure_hardware(image_digest: str, project_number: str, service_account: str):
    """Pin the reviewed Confidential Space deployment in the device keystore."""
    with client() as (store, _):
        policy = HardwarePolicy(
            image_digest=image_digest.removeprefix("sha256:"), project_number=project_number,
            service_account=service_account,
        )
        store.clear["hardware_policy"] = policy.wire()
        store.clear.pop("attestation_challenges", None)
        store.save()


@app.command()
def challenge(request_id: str):
    """Send a fresh device-signed challenge to the workload."""
    with client() as (store, api):
        request = access_request(store, request_id, api.mail("person"))
        issue_challenge(store, api, request)
        typer.echo("Hardware challenge sent")


@app.command()
def grant(request_id: str):
    with client() as (store, api):
        typer.echo(grant_request(store, api, request_id))


@leases.command()
def renew(grant: str = typer.Option(...), days: int = typer.Option(7, min=1)):
    with client() as (store, api):
        state = store.clear["grants"][grant]
        if state.get("attestation_request"):
            raise ValueError("Hardware grants require a new attested session after expiry")
        old = Lease.model_validate(state["lease"])
        if state.get("deleting") or old.not_after <= now():
            raise ValueError("No renewable lease")
        deadline = datetime.fromisoformat(state["deadline"])
        lease = Lease(
            grant_id=grant, instance_id=old.instance_id,
            not_after=min(deadline, now() + timedelta(days=min(days, store.policy.lease_days))),
        ).signed(store.identity)
        if lease.not_after <= old.not_after:
            raise ValueError("Existing lease already extends to the requested deadline")
        api.event(store.identity, "LEASE", [grant, old.instance_id], lease.wire())
        api.send(f"due-{old.instance_id}", "lease", lease.wire())
        state["lease"] = lease.wire()
        store.save()


@app.command()
def approve_export(export_id: str):
    with client() as (store, api):
        typer.echo(decide_export(store, api, export_id, "approve").sha256)


@app.command()
def refuse_export(export_id: str):
    with client() as (store, api):
        typer.echo(decide_export(store, api, export_id, "refuse").sha256)


@app.command()
def delete(grant: str = typer.Option(...), timeout: float = typer.Option(25, min=0)):
    with client() as (store, api):
        state = store.clear["grants"][grant]
        instance = state["lock"]["instance_id"]
        request = DeleteRequest(grant_id=grant, instance_id=instance).signed(store.identity)
        state["deleting"] = True
        store.save()
        api.event(store.identity, "DELETE_REQ", [grant, instance], request.wire())
        api.send(f"due-{instance}", "delete", request.wire())
        end = monotonic() + timeout
        while True:
            entries, witnessed = verified_log(store, api)
            receipt = receipts(store, api, entries, witnessed).get(grant)
            if receipt:
                typer.echo(receipt.model_dump_json())
                return
            if monotonic() >= end:
                raise ValueError("Timed out waiting for a witnessed receipt")
            sleep(0.5)


@app.command()
def shred(record: str = typer.Option(...)):
    with client(allow_pending=True) as (store, api):
        shred_record(store, api, record)
        typer.echo(record)


@app.command()
def artifacts():
    """Report known artifact lineage, readability, and disclosure evidence as JSON."""
    with client(allow_pending=True) as (store, api):
        typer.echo(canonical_json(assess_artifacts(store, api)).decode())


@app.command()
def status():
    with client(allow_pending=True) as (store, api):
        typer.echo("COPY  STATE  EVIDENCE")
        for copy, state, evidence in copy_status(store, api):
            typer.echo(f"{copy}  {state}  {evidence}")


@app.command()
def verify_log():
    with client(allow_pending=True) as (store, api):
        entries, witnessed = verified_log(store, api)
        if witnessed < len(entries):
            typer.echo(f"Warning: latest checkpoint covers {witnessed} of {len(entries)} entries")
        for copy, state, evidence in copy_status(store, api):
            if state in ("UNKNOWN", "EXPIRING"):
                typer.echo(f"Warning: {copy} {state} {evidence}")
        typer.echo(f"Verified {len(entries)} signed entries, {witnessed} witnessed")


if __name__ == "__main__":
    app()
