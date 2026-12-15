# SPDX-License-Identifier: Apache-2.0
"""Reconstruct known artifacts and assess only the copies covered by evidence."""
from datetime import timedelta

import httpx
from cryptography.exceptions import InvalidTag

from patient_client.verify import receipts, verified_log
from twincore.crypto import aead_decrypt, canonical_json, digest, unb64, unwrap_key
from twincore.logchain import GENESIS, entry_hash, key_id, public_key
from twincore.models import Envelope, Lease, now

EXPORT_SUBJECT_LENGTH = {"EXPORT_REQ": 2, "EXPORT_AUTHORIZED": 4, "EXPORT_RELEASED": 3}


def artifact_id(*parts):
    return digest(canonical_json(parts))


def evidence(entry):
    return {"event": entry.type, "sequence": entry.seq, "entry_hash": entry_hash(entry)}


def host_readable(store, api, rid, source):
    try:
        envelope = Envelope.model_validate(api.call("host", "GET", f"/records/{rid}"))
        if envelope.record_id != rid or envelope.source_ref != source or not envelope.wrapped_dk:
            return False
        key = unwrap_key(store.root, unb64(envelope.wrapped_dk))
        aead_decrypt(key, unb64(envelope.nonce), unb64(envelope.ciphertext), envelope.associated_data())
        return True
    except (httpx.HTTPError, InvalidTag, ValueError):
        return False


def assess_artifacts(store, api):
    assessed_at = now()
    person = key_id(store.identity.public_key())
    inventory = {key: value.copy() for key, value in store.clear.get("artifact_inventory", {}).items()}
    observations = {}
    checkpoint = None
    issue = None
    try:
        entries, size = verified_log(store, api, fresh_checkpoint=True)
        previous = store.clear.get("artifact_checkpoint")
        if previous and (
            previous["size"] > size
            or previous["head"] != (entry_hash(entries[previous["size"] - 1]) if previous["size"] else GENESIS)
        ):
            raise ValueError("Witnessed artifact history rolled back")
        checkpoint = {"size": size, "head": entry_hash(entries[size - 1]) if size else GENESIS}
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as error:
        entries, size, issue = [], 0, str(error) or type(error).__name__

    def remember(aid, kind, location, parents, keys=(), *, grant_id=None):
        return inventory.setdefault(aid, {
            "id": aid, "kind": kind, "location": location, "parents": list(parents),
            "key_dependencies": list(keys), "grant_id": grant_id, "disclosure": "none",
        })

    def observe(aid, state, reason, *events):
        observations[aid] = (state, reason, [evidence(event) for event in events])

    witnessed = entries[:size]
    people = [entry for entry in witnessed if entry.actor == person]
    for rid, record in store.clear["records"].items():
        source = artifact_id("source-record", record["source_ref"], rid)
        remember(source, "source_record", "provider", [])
        host = remember(rid, "host_record", "ciphertext host", [source], [artifact_id("record-key", rid)])
        host["record_version"] = 1
        observe(source, "UNVERIFIABLE", "Provider originals are outside the assessment scope")
        if issue or store.clear["pending_shred"]:
            continue
        copy = next((entry for entry in people if entry.type == "COPY" and entry.subject == [rid]), None)
        shred = next((entry for entry in people if entry.type == "SHRED" and entry.subject == [rid]), None)
        if copy and host_readable(store, api, rid, record["source_ref"]):
            observe(rid, "READABLE", "The client authenticated and decrypted the current envelope", copy)
        elif record["shredded"] and shred:
            observe(rid, "UNREADABLE", "Local root rotation completed and shred was witnessed", shred)

    try:
        erased = receipts(store, api, entries, size) if checkpoint else {}
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as error:
        erased = {}
        issue = str(error) or type(error).__name__

    for gid, grant in store.clear["grants"].items():
        lock = grant["lock"]
        actor = key_id(public_key(lock["ik_pub"]))
        instance = lock["instance_id"]
        lease = Lease.model_validate(grant["lease"])
        session_entries = [entry for entry in witnessed if entry.actor == actor and entry.subject[0:1] == [gid]]
        ready = next((
            entry for entry in session_entries if entry.type == "WORKSPACE_READY"
            and entry.subject == [gid, instance]
            and entry.payload_hash == digest(canonical_json(sorted(grant["records"])))
        ), None)
        heartbeat = next((entry for entry in reversed(session_entries) if entry.type == "HEARTBEAT"), None)
        cleanup_entries = [
            entry for entry in session_entries
            if entry.type == "DELETE_RECEIPT" and entry.subject == [gid, instance]
        ]
        cleanup = next((
            entry for entry in cleanup_entries if gid in erased
            and entry.payload_hash == digest(canonical_json(erased[gid].wire()))
        ), None)
        workspaces = [artifact_id("workspace", gid, rid) for rid in sorted(grant["records"])]
        for rid, workspace in zip(sorted(grant["records"]), workspaces):
            known = remember(workspace, "workspace_record", instance, [rid], [artifact_id("grant-key", gid)], grant_id=gid)
            known["attestation"] = lock.get("attestation", "simulated")
            if cleanup:
                observe(workspace, "UNREADABLE", "Witnessed receipt covers the managed session workspace", cleanup)
            elif (
                ready and heartbeat and ready.seq < heartbeat.seq and not cleanup_entries
                and not grant.get("deleting") and lease.not_after > assessed_at
                and timedelta(seconds=-30) <= assessed_at - heartbeat.time <= timedelta(seconds=65)
            ):
                observe(workspace, "READABLE", "The trusted core reported a ready workspace and recent activity",
                        ready, heartbeat)

        plan = grant.get("export_plan")
        plan_hash = digest(canonical_json(plan)) if plan else None
        for entry in session_entries:
            if EXPORT_SUBJECT_LENGTH.get(entry.type) != len(entry.subject):
                continue
            _, eid, *_ = entry.subject
            snapshot = artifact_id("snapshot", gid, eid)
            remember(snapshot, "result_snapshot", instance, workspaces, grant_id=gid)
            if cleanup:
                observe(snapshot, "UNREADABLE", "Witnessed receipt covers the managed outbox and session memory", cleanup)
            if entry.type == "EXPORT_REQ":
                continue
            exported = remember(eid, "export", "recipient export directory", [snapshot], grant_id=gid)
            exported["content_sha256"] = entry.subject[2]
            if exported["disclosure"] == "none":
                exported["disclosure"] = "possible"
                exported["disclosure_evidence"] = [evidence(entry)]
            if entry.type == "EXPORT_RELEASED" and plan:
                approval = prior_approval(people, session_entries, entry, plan, plan_hash)
                if approval:
                    exported["disclosure"] = "recorded"
                    exported["disclosure_evidence"] = [evidence(event) for event in (*approval, entry)]
            observe(eid, "UNVERIFIABLE", "Current readability at the recipient is outside the assessment scope")

    if inventory != store.clear.get("artifact_inventory", {}) or (
        checkpoint and checkpoint != store.clear.get("artifact_checkpoint")
    ):
        store.clear["artifact_inventory"] = inventory
        if checkpoint:
            store.clear["artifact_checkpoint"] = checkpoint
        store.save()

    artifacts = []
    for aid, metadata in sorted(inventory.items()):
        state, reason, references = observations.get(
            aid, ("UNVERIFIABLE", "No current evidence establishes readability or erasure", []),
        )
        if issue:
            state, reason, references = "UNVERIFIABLE", "Evidence could not be fully verified", []
        artifacts.append({**metadata, "status": state, "reason": reason, "evidence": references})
    return {
        "assessed_at": assessed_at.isoformat(),
        "scope": "Patient-managed host envelopes and managed session artifacts",
        "trust_assumptions": [
            "Trusted patient client and pinned witness",
            "Simulated sessions trust the Docker engine and controller. Hardware sessions trust Google attestation and the pinned workload.",
            "Inaccessible backups and unobserved copies fall outside the assessment scope",
        ],
        "checkpoint": checkpoint,
        "verification_issue": issue,
        "artifacts": artifacts,
    }


def prior_approval(people, session_entries, delivery, plan, plan_hash):
    if len(delivery.subject) != 3:
        return None
    gid, eid, sha256 = delivery.subject
    plan_entry = next((
        entry for entry in people if entry.type == "PLAN_APPROVED"
        and entry.subject == [gid, plan["instance_id"]] and entry.payload_hash == plan_hash
    ), None)
    if plan_entry is None:
        return None
    grant = next((
        entry for entry in people if entry.type == "KEY_RELEASE"
        and entry.subject == [gid, plan["instance_id"]] and plan_entry.seq < entry.seq
    ), None)
    if grant is None:
        return None
    run = next((
        entry for entry in session_entries if entry.type == "WORKLOAD_FINISHED" and grant.seq < entry.seq
        and entry.subject == [gid, plan["instance_id"], plan["workload_sha256"]]
    ), None)
    if run is None:
        return None
    request = next((
        entry for entry in session_entries if entry.type == "EXPORT_REQ" and run.seq < entry.seq
        and entry.subject == [gid, eid] and entry.payload_hash == delivery.payload_hash
    ), None)
    if request is None:
        return None
    approval = next((
        entry for entry in people if entry.type == "EXPORT_APPROVED"
        and entry.subject == [gid, eid, sha256] and request.seq < entry.seq
    ), None)
    authorization = next((
        entry for entry in session_entries if entry.type == "EXPORT_AUTHORIZED"
        and entry.subject == [gid, eid, sha256, plan_hash] and entry.payload_hash == delivery.payload_hash
        and approval is not None and approval.seq < entry.seq < delivery.seq
    ), None)
    return (plan_entry, grant, run, request, approval, authorization) if authorization else None
