# SPDX-License-Identifier: Apache-2.0
"""Ciphertext-only ingestion and patient-controlled root-key rotation."""
import json
import os

from patient_client.verify import receipts, verified_log
from twincore.crypto import aead_encrypt, b64, canonical_json, hmac_id, unb64, unwrap_key, wrap_key
from twincore.models import AAD, Envelope, now


def observation_records(path):
    records = json.loads(path.read_bytes())
    if isinstance(records, dict) and records.get("resourceType") == "Bundle":
        records = [item["resource"] for item in records["entry"]]
    if isinstance(records, dict):
        records = [records]
    if not isinstance(records, list) or not records or any(
        not isinstance(record, dict) or record.get("resourceType") != "Observation" for record in records
    ):
        raise ValueError("Expected synthetic FHIR-like Observation records")
    return records


def save_envelope(api, envelope):
    api.call("host", "PUT", f"/records/{envelope.record_id}", envelope.wire())


def ingest(store, api, records, source):
    secret = unb64(store.clear["hmac"])
    source_ref = hmac_id(secret, source)
    for record in records:
        rid = hmac_id(secret, os.urandom(32))
        dk = os.urandom(32)
        envelope = Envelope(
            record_id=rid, source_ref=source_ref, wrapped_dk=b64(wrap_key(store.root, dk)),
            nonce="", ciphertext="", aad=AAD(type="Observation", ingested_at=now()),
        )
        nonce, ct = aead_encrypt(dk, canonical_json(record), envelope.associated_data())
        envelope = envelope.model_copy(update={"nonce": b64(nonce), "ciphertext": b64(ct)})
        store.clear["records"][rid] = {"source_ref": source_ref, "shredded": False}
        store.save()
        save_envelope(api, envelope)
        api.event(store.identity, "INGEST", [rid, source_ref], envelope.wire())
        api.event(store.identity, "COPY", [rid], envelope.wire())
        yield rid


def shred(store, api, rid):
    records = store.clear["records"]
    if rid not in records:
        raise ValueError("Unknown record")
    pending = store.clear["pending_shred"]
    if pending and pending["record"] != rid:
        raise ValueError(f"Finish pending shred for {pending['record']} first")
    if not pending and not records[rid]["shredded"]:
        if any(rid in grant["records"] for grant in store.clear["grants"].values()):
            entries, witnessed = verified_log(store, api)
            erased = receipts(store, api, entries, witnessed)
            if any(rid in grant["records"] and gid not in erased for gid, grant in store.clear["grants"].items()):
                raise ValueError("A grant with this data key lacks a witnessed deletion receipt")
        root = os.urandom(32)
        replacements = {}
        for key, record in records.items():
            if record["shredded"]:
                continue
            envelope = Envelope.model_validate(api.call("host", "GET", f"/records/{key}"))
            wrapped = None if key == rid else b64(wrap_key(root, unwrap_key(store.root, unb64(envelope.wrapped_dk))))
            replacements[key] = envelope.model_copy(update={"wrapped_dk": wrapped}).wire()
        pending = {"record": rid, "envelopes": replacements}
        store.clear["pending_shred"] = pending
        store.clear["root"] = b64(root)
        store.save()
    if pending:
        for envelope in pending["envelopes"].values():
            save_envelope(api, Envelope.model_validate(envelope))
        api.event(store.identity, "SHRED", [rid])
        records[rid]["shredded"] = True
        store.clear["pending_shred"] = None
        store.save()
