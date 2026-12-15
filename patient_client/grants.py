# SPDX-License-Identifier: Apache-2.0
"""Patient authorization for a locked instance, lease and approved export."""
import json
import os
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from patient_client.attestation import hardware_policy, verify_hardware
from patient_client.verify import verified_log
from twincore.crypto import b64, canonical_json, digest, seal_to, unb64, unwrap_key, wrap_key
from twincore.logchain import key_id, public_key
from twincore.models import (
    AccessRequest, Approval, Envelope, ExportManifest, ExportPlan, GrantMessage, Lease, LockStatement, now,
)
from twincore.policy import check_request


def send_lease(store, gid, instance, deadline, lease_window=None):
    window = timedelta(days=store.policy.lease_days)
    if lease_window is not None:
        window = min(window, lease_window)
    return Lease(
        grant_id=gid, instance_id=instance,
        not_after=min(now() + window, deadline),
    ).signed(store.identity)


def access_request(store, request_id, mail):
    request = next((AccessRequest.model_validate(item["body"]) for item in mail
                    if item["kind"] in ("access", "replica") and item["body"]["request_id"] == request_id), None)
    if request is None:
        raise ValueError("Unknown request")
    check_request(request, store.policy)
    return request


def record_scope(store, request):
    scope = sorted(set(request.record_scope or [
        rid for rid, entry in store.clear["records"].items() if not entry["shredded"]
    ]))
    if not scope or any(
        rid not in store.clear["records"] or store.clear["records"][rid]["shredded"] for rid in scope
    ):
        raise ValueError("Grant scope must contain available records")
    return scope


def approve_plan(store, api, request_id, workload_sha256, filename, classification, max_bytes):
    if request_id in store.clear["grants"]:
        raise ValueError("Approve the plan before granting access to this instance")
    request = access_request(store, request_id, api.mail("person"))
    plan = ExportPlan(
        grant_id=request_id, instance_id=request.instance_id, recipient_id=request.data_user_id,
        record_ids=record_scope(store, request), workload_sha256=workload_sha256, filename=filename,
        classification=classification, max_bytes=max_bytes, request_sha256=digest(canonical_json(request.wire())),
    ).signed(store.identity)
    plans = store.clear.setdefault("export_plans", {})
    if request_id in plans and plans[request_id] != plan.wire():
        raise ValueError("This request already has a different approved plan. Open a new instance.")
    entries, _ = verified_log(store, api)
    plans[request_id] = plan.wire()
    store.save()
    if not any(
        entry.type == "PLAN_APPROVED" and entry.actor == key_id(store.identity.public_key())
        and entry.subject == [request_id, request.instance_id]
        and entry.payload_hash == digest(canonical_json(plan.wire())) for entry in entries
    ):
        api.event(store.identity, "PLAN_APPROVED", [request_id, request.instance_id], plan.wire())
    return plan


def grant(store, api, request_id, lease_window=None):
    existing = store.clear["grants"].get(request_id)
    if existing and not existing.get("unsent"):
        return request_id
    if existing:
        message = GrantMessage.model_validate(existing["unsent"])
        if hardware_policy(store):
            if not existing.get("attestation_request"):
                raise ValueError("A simulated grant cannot be retried under hardware policy")
            request = AccessRequest.model_validate(existing["attestation_request"])
            lock = LockStatement.model_validate(existing["lock"])
            existing["attestation_evidence"] = verify_hardware(store, request, lock, api.mail("person"))
        return finish_grant(store, api, request_id, existing, message)
    mail = api.mail("person")
    request = access_request(store, request_id, mail)
    lock = next((LockStatement.model_validate(item["body"]) for item in mail
                 if item["kind"] == "lock" and item["body"]["instance_id"] == request.instance_id), None)
    if lock is None or not lock.valid(public_key(lock.ik_pub)):
        raise ValueError("Missing or invalid lock statement")
    attestation = None
    if hardware_policy(store):
        if lock.attestation != "google-confidential-space":
            raise ValueError("Hardware policy requires a Confidential Space workload")
        if request_id in store.clear.get("export_plans", {}):
            raise ValueError("This hardware workload supports analysis-only grants")
        attestation = verify_hardware(store, request, lock, mail)
    else:
        if lock.attestation:
            raise ValueError("Configure hardware verification on this device before granting access")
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
    saved_plan = store.clear.get("export_plans", {}).get(request_id)
    plan = ExportPlan.model_validate(saved_plan) if saved_plan else None
    scope = plan.record_ids if plan else record_scope(store, request)
    if plan and (
        plan.instance_id != request.instance_id or plan.recipient_id != request.data_user_id
        or plan.request_sha256 != digest(canonical_json(request.wire()))
        or not plan.valid(store.identity.public_key())
        or not any(
            e.type == "PLAN_APPROVED" and e.actor == key_id(store.identity.public_key())
            and e.subject == [request_id, request.instance_id]
            and e.payload_hash == digest(canonical_json(plan.wire())) for e in entries
        )
    ):
        raise ValueError("Grant does not match the logged export plan")
    gk = os.urandom(32)
    wrapped = {}
    for rid in scope:
        if rid not in store.clear["records"] or store.clear["records"][rid]["shredded"]:
            raise ValueError("Requested record is unavailable")
        envelope = Envelope.model_validate(api.call("host", "GET", f"/records/{rid}"))
        wrapped[rid] = b64(wrap_key(gk, unwrap_key(store.root, unb64(envelope.wrapped_dk))))
    deadline = now() + timedelta(days=request.duration_days)
    if attestation:
        deadline = min(deadline, now() + timedelta(minutes=5))
    lease = send_lease(store, request_id, request.instance_id, deadline, lease_window)
    message = GrantMessage(
        grant_id=request_id, instance_id=request.instance_id,
        sealed_gk=b64(seal_to(X25519PublicKey.from_public_bytes(unb64(lock.epk_pub)), gk)),
        wrapped_dks=wrapped, lease=lease, export_plan=plan,
    )
    state = store.clear["grants"][request_id] = {
        "lock": lock.wire(), "lease": lease.wire(), "records": scope,
        "deadline": deadline.isoformat(), "unsent": message.wire(),
    }
    if plan:
        state["export_plan"] = plan.wire()
    if attestation:
        state["attestation_request"] = request.wire()
        state["attestation_evidence"] = attestation
    store.save()
    return finish_grant(store, api, request_id, state, message)


def finish_grant(store, api, gid, state, message):
    if message.lease.not_after <= now():
        raise ValueError("The pending grant has expired. Use a new access request.")
    if state.get("attestation_evidence"):
        api.event(store.identity, "ATTESTATION_VERIFIED", [gid, message.instance_id], state["attestation_evidence"])
        if now().timestamp() >= state["attestation_evidence"]["valid_until"]:
            raise ValueError("Hardware attestation expired before release")
    for event, payload in (("GRANT", state["records"]), ("KEY_RELEASE", message.wire()), ("LEASE", message.lease.wire())):
        api.event(store.identity, event, [gid, message.instance_id], payload)
    if state.get("attestation_evidence") and now().timestamp() >= state["attestation_evidence"]["valid_until"]:
        raise ValueError("Hardware attestation expired before delivery")
    api.send(f"due-{message.instance_id}", "grant", message.wire())
    state.pop("unsent", None)
    store.clear.get("attestation_challenges", {}).pop(gid, None)
    store.save()
    return gid


def decide_export(store, api, export_id, decision):
    entries, _ = verified_log(store, api)
    for item in api.mail("person"):
        if item["kind"] != "export" or item["body"]["manifest"]["export_id"] != export_id:
            continue
        instance = item["body"]["instance_id"]
        manifest = ExportManifest.model_validate(item["body"]["manifest"])
        state = next((grant for grant in store.clear["grants"].values()
                      if grant["lock"]["instance_id"] == instance), None)
        if state is None or not any(
            entry.type == "EXPORT_REQ" and entry.actor == key_id(public_key(state["lock"]["ik_pub"]))
            and entry.subject == [state["lease"]["grant_id"], export_id]
            and entry.payload_hash == digest(canonical_json(manifest.wire())) for entry in entries
        ):
            raise ValueError("Export request is absent from the instance log")
        approval = Approval(export_id=export_id, sha256=manifest.sha256, decision=decision).signed(store.identity)
        if decision == "approve":
            saved_plan = state.get("export_plan")
            if not saved_plan:
                raise ValueError("This grant has no prior export plan")
            plan = ExportPlan.model_validate(saved_plan)
            if (
                manifest.filename != plan.filename or manifest.class_ != plan.classification
                or manifest.size_bytes is None or manifest.size_bytes > plan.max_bytes
            ):
                raise ValueError("Output does not match the prior export plan")
            api.event(store.identity, "EXPORT_APPROVED", [plan.grant_id, export_id, manifest.sha256], approval.wire())
        api.send(f"due-{instance}", "approval", approval.wire())
        return manifest
    raise ValueError("Unknown export")
