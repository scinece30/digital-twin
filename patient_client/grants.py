# SPDX-License-Identifier: Apache-2.0
"""Patient authorization for a locked instance, lease and approved export."""
import json
import os
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from patient_client.verify import verified_log
from twincore.crypto import b64, canonical_json, digest, seal_to, unb64, unwrap_key, wrap_key
from twincore.logchain import key_id, public_key
from twincore.models import AccessRequest, Approval, Envelope, ExportManifest, GrantMessage, Lease, LockStatement, now
from twincore.policy import check_request


def send_lease(store, gid, instance, deadline, lease_window=None):
    window = timedelta(days=store.policy.lease_days)
    if lease_window is not None:
        window = min(window, lease_window)
    return Lease(
        grant_id=gid, instance_id=instance,
        not_after=min(now() + window, deadline),
    ).signed(store.identity)


def grant(store, api, request_id, lease_window=None):
    existing = store.clear["grants"].get(request_id)
    if existing and not existing.get("unsent"):
        return request_id
    if existing:
        message = GrantMessage.model_validate(existing["unsent"])
        return finish_grant(store, api, request_id, existing, message)
    mail = api.mail("person")
    request = next((AccessRequest.model_validate(item["body"]) for item in mail
                    if item["kind"] in ("access", "replica") and item["body"]["request_id"] == request_id), None)
    if request is None:
        raise ValueError("Unknown request")
    check_request(request, store.policy)
    lock = next((LockStatement.model_validate(item["body"]) for item in mail
                 if item["kind"] == "lock" and item["body"]["instance_id"] == request.instance_id), None)
    if lock is None or not lock.valid(public_key(lock.ik_pub)):
        raise ValueError("Missing or invalid lock statement")
    measurements = json.loads((store.home / "reference_measurements.json").read_bytes())
    if store.policy.require_attested_setting and lock.image_digest not in measurements:
        raise ValueError("Image digest is outside the simulated attestation allowlist")
    entries, _ = verified_log(store, api)
    if not any(
        e.type == "LOCK" and e.actor == key_id(public_key(lock.ik_pub)) and e.subject == [lock.instance_id]
        and e.payload_hash == digest(canonical_json(lock.wire())) for e in entries
    ):
        raise ValueError("Lock statement has no matching log entry")
    if any(value["lock"]["instance_id"] == request.instance_id for value in store.clear["grants"].values()):
        raise ValueError("Instance already has a grant")
    scope = request.record_scope or [rid for rid, entry in store.clear["records"].items() if not entry["shredded"]]
    if not scope:
        raise ValueError("Grant scope is empty")
    gk = os.urandom(32)
    wrapped = {}
    for rid in scope:
        if rid not in store.clear["records"] or store.clear["records"][rid]["shredded"]:
            raise ValueError("Requested record is unavailable")
        envelope = Envelope.model_validate(api.call("host", "GET", f"/records/{rid}"))
        wrapped[rid] = b64(wrap_key(gk, unwrap_key(store.root, unb64(envelope.wrapped_dk))))
    deadline = now() + timedelta(days=request.duration_days)
    lease = send_lease(store, request_id, request.instance_id, deadline, lease_window)
    message = GrantMessage(
        grant_id=request_id, instance_id=request.instance_id,
        sealed_gk=b64(seal_to(X25519PublicKey.from_public_bytes(unb64(lock.epk_pub)), gk)),
        wrapped_dks=wrapped, lease=lease,
    )
    state = store.clear["grants"][request_id] = {
        "lock": lock.wire(), "lease": lease.wire(), "records": scope,
        "deadline": deadline.isoformat(), "unsent": message.wire(),
    }
    store.save()
    return finish_grant(store, api, request_id, state, message)


def finish_grant(store, api, gid, state, message):
    for event, payload in (("GRANT", state["records"]), ("KEY_RELEASE", message.wire()), ("LEASE", message.lease.wire())):
        api.event(store.identity, event, [gid, message.instance_id], payload)
    api.send(f"due-{message.instance_id}", "grant", message.wire())
    state.pop("unsent", None)
    store.save()
    return gid


def decide_export(store, api, export_id, decision):
    entries, _ = verified_log(store, api)
    for item in api.mail("person"):
        if item["kind"] != "export" or item["body"]["manifest"]["export_id"] != export_id:
            continue
        instance = item["body"]["instance_id"]
        manifest = ExportManifest.model_validate(item["body"]["manifest"])
        if not any(
            grant["lock"]["instance_id"] == instance
            and any(entry.type == "EXPORT_REQ" and entry.actor == key_id(public_key(grant["lock"]["ik_pub"]))
                    and entry.subject == [grant["lease"]["grant_id"], export_id]
                    and entry.payload_hash == digest(canonical_json(manifest.wire())) for entry in entries)
            for grant in store.clear["grants"].values()
        ):
            raise ValueError("Export request is absent from the instance log")
        approval = Approval(export_id=export_id, sha256=manifest.sha256, decision=decision).signed(store.identity)
        api.send(f"due-{instance}", "approval", approval.wire())
        return manifest
    raise ValueError("Unknown export")
