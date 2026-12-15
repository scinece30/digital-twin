# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
from secrets import token_hex

import pytest
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI
from fastapi.testclient import TestClient

from due.core import gate as gate_module
from due.core.app import Session
from due.core.gate import Gate
from patient_client.artifacts import assess_artifacts
from patient_client.attestation import HardwarePolicy
from patient_client.grants import approve_plan, decide_export, grant
from patient_client.ingest import ingest, shred
from patient_client.keystore import Keystore, atomic_write
from patient_client.status import copy_status
from services.host.app import create_app as host_app
from services.log.app import create_app as log_app
from services.relay.app import create_app as relay_app
from services.witness.app import create_app as witness_app
from twincore.client import API
from twincore.crypto import canonical_json, digest, unb64, unwrap_key
from twincore.models import AccessRequest, Approval, DeleteRequest, Policy


@pytest.fixture
def system(tmp_path):
    app = FastAPI()
    host = host_app(tmp_path / "host.db")
    log = log_app(tmp_path / "log.db")
    relay = relay_app(tmp_path / "relay.db")
    with TestClient(app) as http:
        api = API(http)
        api.urls = {name: f"http://testserver/{name}" for name in ("host", "log", "relay", "witness")}
        witness = witness_app(tmp_path / "witness.db", api=api)
        for name, subapp in (("host", host), ("log", log), ("relay", relay), ("witness", witness)):
            app.mount(f"/{name}", subapp)
        store = Keystore(tmp_path / "twin", "test passphrase").unlock(create=True)
        store.clear["witness"] = api.call("witness", "GET", "/status")["pub"]
        store.save()
        api.register(store.identity.public_key(), "person")
        yield store, api, witness.state.witness


def test_atomic_write_retries_a_transient_windows_sharing_conflict(tmp_path, monkeypatch):
    original = Path.replace
    attempts = 0

    def replace_once_blocked(path, target):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            error = PermissionError("test sharing conflict")
            error.winerror = 32
            raise error
        return original(path, target)

    monkeypatch.setattr(Path, "replace", replace_once_blocked)
    target = tmp_path / "synthetic-state"
    target.write_bytes(b"old")
    atomic_write(target, b"new")
    assert target.read_bytes() == b"new"
    assert attempts == 2 and list(tmp_path.iterdir()) == [target]


def test_host_active_and_shred_invalidates_historical_envelope(system, tmp_path):
    store, api, witness = system
    records = [
        {"resourceType": "Observation", "id": "unique-synthetic-identifier"},
        {"resourceType": "Observation", "id": "another-unique-synthetic-identifier"},
    ]
    rid, other = ingest(store, api, records, "test source")
    wrapped = api.call("host", "GET", f"/records/{rid}")["wrapped_dk"]
    other_wrapped = api.call("host", "GET", f"/records/{other}")["wrapped_dk"]
    other_key = unwrap_key(store.root, unb64(other_wrapped))
    assert ("ACTIVE", "wrapped data key at host") in [row[1:] for row in copy_status(store, api)]
    assert b"unique-synthetic-identifier" not in (tmp_path / "host.db").read_bytes()
    shred(store, api, rid)
    witness.poll()
    assert [row[1] for row in copy_status(store, api) if row[0] == rid] == ["SHREDDED"]
    assert api.call("host", "GET", f"/records/{rid}")["wrapped_dk"] is None
    with pytest.raises(InvalidTag):
        unwrap_key(store.root, unb64(wrapped))
    assert unwrap_key(store.root, unb64(api.call("host", "GET", f"/records/{other}")["wrapped_dk"])) == other_key


def test_grant_gate_and_witnessed_cleanup(system, tmp_path, monkeypatch):
    store, api, witness = system
    image = digest(b"synthetic analysis image")
    (store.home / "policy.json").write_text(Policy().model_dump_json())
    (store.home / "reference_measurements.json").write_bytes(canonical_json([image]))
    record = {"resourceType": "Observation", "id": "synthetic-observation"}
    rid, = ingest(store, api, [record], "synthetic source")
    request = AccessRequest(
        request_id=token_hex(32), instance_id=token_hex(32), data_user_id=token_hex(32),
        purpose_duo=["DUO:0000006"], record_scope=[rid], duration_days=1,
    )
    work, outbox, export = (tmp_path / directory for directory in ("work", "outbox", "export"))
    for directory in (work, outbox, export):
        directory.mkdir()
    # Windows tests exercise the gate protocol; the Docker cases exercise Linux file handling.
    monkeypatch.setattr(gate_module, "snapshot", Path.read_bytes)
    gate = Gate(api, outbox, export)
    session = Session(api, request, image, digest(b"packages"), store.identity.public_key(), work=work, gate=gate)
    session.tick()
    store.clear["hardware_policy"] = HardwarePolicy(
        image_digest=image, project_number="123", service_account="workload@example.test",
    ).wire()
    with pytest.raises(ValueError, match="requires a Confidential Space workload"):
        grant(store, api, request.request_id)
    assert not any(e["type"] == "KEY_RELEASE" for e in api.call("log", "GET", "/entries"))
    store.clear.pop("hardware_policy")
    workload = digest(b"approved script")
    approve_plan(store, api, request.request_id, workload, "result.csv", "person", 1024)
    gid = grant(store, api, request.request_id)
    session.tick()
    assert session.state == "ACTIVE"
    assert (work / "data" / f"{rid}.json").read_bytes() == canonical_json(record)
    with pytest.raises(ValueError, match="lacks a witnessed deletion receipt"):
        shred(store, api, rid)
    with pytest.raises(ValueError, match="before granting"):
        approve_plan(store, api, request.request_id, workload, "other.csv", "person", 1024)
    with pytest.raises(ValueError, match="does not match"):
        session.start_workload(digest(b"unapproved script"))
    session.start_workload(workload)
    assert not session.status()["exports"]
    session.finish_workload(workload)

    result = outbox / "result.csv"
    for decision, contents in (("refuse", b"first snapshot"), ("approve", b"approved snapshot")):
        result.write_bytes(contents)
        manifest = {
            "export_id": token_hex(32), "filename": result.name,
            "class": "raw" if decision == "refuse" else "person",
            "n_persons": 1, "sha256": digest(contents),
        }
        result.with_name(result.name + ".manifest.json").write_bytes(canonical_json(manifest))
        session.tick()
        pending = session.status()["exports"][0]
        assert not any(export.iterdir())
        if decision == "refuse":
            with pytest.raises(ValueError, match="does not match the prior export plan"):
                decide_export(store, api, pending["export_id"], "approve")
        if decision == "approve":
            unlogged = Approval(
                export_id=pending["export_id"], sha256=pending["sha256"], decision="approve",
            ).signed(store.identity)
            gate.decide(session, unlogged)
            assert not any(export.iterdir())
        decide_export(store, api, pending["export_id"], decision)
        if decision == "approve":
            result.write_bytes(b"modified after approval")
            append = api.event

            def unavailable_delivery_log(key, kind, subjects, payload=None):
                if kind == "EXPORT_RELEASED":
                    raise RuntimeError("delivery log unavailable")
                return append(key, kind, subjects, payload)

            with monkeypatch.context() as interrupted:
                interrupted.setattr(api, "event", unavailable_delivery_log)
                with pytest.raises(RuntimeError, match="delivery log unavailable"):
                    session.tick()
            witness.poll()
            report = {row["id"]: row for row in assess_artifacts(store, api)["artifacts"]}
            assert report[pending["export_id"]]["disclosure"] == "possible"
        session.tick()
        if decision == "refuse":
            assert pending["export_id"] in gate.refused
            result.unlink()
            gate.acknowledge_refusal(pending["export_id"])
    assert [file.read_bytes() for file in export.iterdir()] == [b"approved snapshot"]

    deletion = DeleteRequest(grant_id=gid, instance_id=request.instance_id).signed(store.identity)
    api.send(session.box, "delete", deletion.wire())
    session.tick()
    assert session.state == "CLEANUP" and not any(work.iterdir())
    assert session.gk is None and session.epk is None and not session.gate.pending
    session.cleanup_complete()
    api.send("person", "receipt", session.receipt.wire())
    assert not any(row[1] == "ATTESTED_ERASED" for row in copy_status(store, api))
    witness.poll()
    rows = copy_status(store, api)
    assert (gid, "ATTESTED_ERASED", "signed, witnessed deletion receipt") in rows
    assert any(row[1] == "EXPOSED" for row in rows)
    report = {row["id"]: row for row in assess_artifacts(store, api)["artifacts"]}
    release = report[pending["export_id"]]
    snapshot = report[release["parents"][0]]
    workspace, = snapshot["parents"]
    assert report[workspace]["parents"] == [rid]
    assert snapshot["status"] == report[workspace]["status"] == "UNREADABLE"
    assert release["status"] == "UNVERIFIABLE" and release["disclosure"] == "recorded"
    assert [item["event"] for item in release["disclosure_evidence"]] == [
        "PLAN_APPROVED", "KEY_RELEASE", "WORKLOAD_FINISHED", "EXPORT_REQ",
        "EXPORT_APPROVED", "EXPORT_AUTHORIZED", "EXPORT_RELEASED",
    ]
