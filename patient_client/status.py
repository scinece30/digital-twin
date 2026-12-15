# SPDX-License-Identifier: Apache-2.0
from datetime import timedelta

import httpx

from patient_client.verify import receipts, verified_log
from twincore.crypto import canonical_json, digest
from twincore.logchain import key_id, public_key
from twincore.models import Envelope, ExportManifest, Lease, now


def copy_status(store, api):
    entries, witnessed = verified_log(store, api)
    erased = receipts(store, api, entries, witnessed)
    rows = []
    sources = set()
    for rid, record in store.clear["records"].items():
        if record["source_ref"] not in sources:
            sources.add(record["source_ref"])
            rows.append((record["source_ref"], "LEGALLY_RETAINED", "source original (informational)"))
        state, evidence = "UNKNOWN", "host envelope unavailable"
        if record["shredded"] and any(
            entry.type == "SHRED" and entry.subject == [rid] and entry.actor == key_id(store.identity.public_key())
            for entry in entries
        ):
            state, evidence = "SHREDDED", "patient root rotated and wrapped key removed"
        else:
            try:
                envelope = Envelope.model_validate(api.call("host", "GET", f"/records/{rid}"))
                if envelope.wrapped_dk and not store.clear["pending_shred"]:
                    state, evidence = "ACTIVE", "wrapped data key at host"
            except httpx.HTTPError:
                pass
        rows.append((rid, state, evidence))
    for gid, grant in store.clear["grants"].items():
        lease = Lease.model_validate(grant["lease"])
        actor = key_id(public_key(grant["lock"]["ik_pub"]))
        if gid in erased:
            state, evidence = "ATTESTED_ERASED", "signed, witnessed deletion receipt"
        elif lease.not_after <= now():
            state, evidence = "UNKNOWN", "lease expired without verified deletion receipt"
        elif any(
            e.type in ("HEARTBEAT", "LOCK") and e.actor == actor and e.time > now() - timedelta(seconds=65)
            for e in entries
        ):
            state, evidence = "ACTIVE", f"lease through {lease.not_after.isoformat()}"
        else:
            state, evidence = "EXPIRING", f"heartbeat missing; lease through {lease.not_after.isoformat()}"
        rows.append((gid, state, evidence))
    exports = {}
    for item in api.mail("person"):
        if item["kind"] not in ("export", "released"):
            continue
        try:
            manifest = ExportManifest.model_validate(item["body"]["manifest"])
        except (KeyError, ValueError):
            continue
        exports[manifest.export_id] = manifest
    for entry in entries:
        if entry.type != "EXPORT_RELEASED" or len(entry.subject) != 3:
            continue
        gid, eid, sha256 = entry.subject
        grant = store.clear["grants"].get(gid)
        if not grant or entry.actor != key_id(public_key(grant["lock"]["ik_pub"])):
            continue
        manifest = exports.get(eid)
        classification = manifest.class_ if manifest and digest(canonical_json(manifest.wire())) == entry.payload_hash else "unknown"
        rows.append((eid, "EXPOSED", f"{classification} sha256={sha256}"))
    return rows
