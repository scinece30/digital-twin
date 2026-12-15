# SPDX-License-Identifier: Apache-2.0
"""Run the synthetic case and check key security properties against Docker."""
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from docker.errors import NotFound

from due.controller import Environment, read_state
from patient_client.keystore import Keystore
from sim.scenario import ROOT, due, scenario, twin
from twincore.crypto import b64, digest, unb64, unwrap_key


def scan(container, path):
    chunks, _ = container.get_archive(path)
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks))) as archive:
        return [archive.extractfile(file).read() for file in archive if file.isfile()]


def assert_removed(fetch):
    try:
        fetch()
    except NotFound:
        return
    raise AssertionError("Docker still has a supposedly removed resource")


def artifact_report():
    return {item["id"]: item for item in json.loads(twin("artifacts"))["artifacts"]}


def demo(run):
    env, request = run.open(install=True)
    analysis = env.get("analysis")
    rc, output = analysis.exec_run(["python", "-c", "import os; print(sorted(os.listdir('/sys/class/net')))"])
    assert rc == 0 and output.strip() == b"['lo']"
    assert analysis.exec_run(["curl", "--noproxy", "*", "--max-time", "2", "http://192.0.2.1/"]).exit_code != 0

    workload = ROOT / "due/analysis/summarize.py"
    twin("approve-plan", request, str(workload), "--filename", "summary.csv", "--classification", "person")
    gid = run.grant(env, request)
    analysis = env.get("analysis")
    run.wait_checkpoint()
    initial = artifact_report()
    workspace_ids = {
        row["id"] for row in initial.values() if row["kind"] == "workspace_record" and row["grant_id"] == gid
    }
    assert len(workspace_ids) == len(run.record_ids)
    assert {initial[wid]["parents"][0] for wid in workspace_ids} == set(run.record_ids)
    assert all(initial[wid]["status"] == "READABLE" for wid in workspace_ids)
    due("run", str(workload))
    manifest = run.exports(env)[0]
    export = Path(env.state["export"]) / f"{manifest['export_id']}-{manifest['filename']}"
    assert not export.exists()
    twin("approve-export", manifest["export_id"])
    Environment.wait(export.exists)
    assert digest(export.read_bytes()) == manifest["sha256"]

    store = Keystore().unlock()
    old_records = [run.api.call("host", "GET", f"/records/{rid}") for rid in run.record_ids]
    test_keys = [store.root, store.identity.private_bytes_raw(), unb64(store.clear["hmac"])]
    test_keys.extend(unwrap_key(store.root, unb64(record["wrapped_dk"])) for record in old_records)
    disks = [file.read_bytes() for file in Path(os.environ["TWIN_HOME"]).iterdir() if file.is_file()]
    for service in ("host", "relay", "witness", "log"):
        files = scan(run.service_container(env, service), "/db")
        disks.extend(files)
        if service == "host":
            for record in run.records:
                assert all(record["id"].encode() not in item for item in files)
                assert all(record["subject"]["reference"].encode() not in item for item in files)
    disks.extend(scan(analysis, "/work"))
    disks.extend(scan(analysis, "/outbox"))
    for key in test_keys:
        assert all(key not in item and b64(key).encode() not in item for item in disks)
    del store, test_keys, disks

    twin("delete", "--grant", gid, "--timeout", "35")
    Environment.wait(lambda: read_state(env.instance)["state"] == "CLOSED")
    assert_removed(lambda: env.get("analysis"))
    assert_removed(lambda: env.get("core"))
    for component in ("work", "outbox"):
        assert_removed(lambda: env.docker.volumes.get(env.name(component)))
    status = twin("status")
    assert f"{gid}  ATTESTED_ERASED" in status
    assert "EXPOSED" in status and export.exists()

    target = old_records[0]
    twin("shred", "--record", target["record_id"])
    current = Keystore().unlock()
    for record in [target, run.api.call("host", "GET", f"/records/{target['record_id']}")]:
        wrapped = record["wrapped_dk"]
        if wrapped:
            try:
                unwrap_key(current.root, unb64(wrapped))
            except InvalidTag:
                pass
            else:
                raise AssertionError("Shredded host envelope still decrypts")
    run.wait_checkpoint()
    final = artifact_report()
    eid = manifest["export_id"]
    assert final[target["record_id"]]["status"] == "UNREADABLE"
    assert all(final[wid]["status"] == "UNREADABLE" for wid in workspace_ids)
    assert final[eid]["disclosure"] == "recorded" and final[eid]["status"] == "UNVERIFIABLE"
    snapshot = final[final[eid]["parents"][0]]
    assert snapshot["status"] == "UNREADABLE" and set(snapshot["parents"]) == workspace_ids
    audit = final[eid]["disclosure_evidence"]
    assert [item["event"] for item in audit] == [
        "PLAN_APPROVED", "KEY_RELEASE", "WORKLOAD_FINISHED", "EXPORT_REQ",
        "EXPORT_APPROVED", "EXPORT_AUTHORIZED", "EXPORT_RELEASED",
    ]
    assert [item["sequence"] for item in audit] == sorted({item["sequence"] for item in audit})
    assert export.exists()
    print(f"Lineage verified across {len(workspace_ids)} workspace copies, one result snapshot, and one export.")
    print("The witnessed receipt covers the workspace and snapshot. The export remains a recorded disclosure.")
    twin("verify-log", capture=False)
    twin("status", capture=False)
    log = run.service_container(env, "log")
    rc, _ = log.exec_run(["python", "-c", """
import json
import sqlite3
with sqlite3.connect("/db/log.db") as db:
    entry = json.loads(db.execute("SELECT body FROM entries WHERE seq = 1").fetchone()[0])
    entry["payload_hash"] = "0" * 64
    db.execute("UPDATE entries SET body = ? WHERE seq = 1", (json.dumps(entry),))
"""])
    assert rc == 0
    try:
        twin("verify-log")
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("Tampered log passed patient verification")
    Environment.wait(lambda: run.api.call("witness", "GET", "/status")["alarm"])
    after_tamper = artifact_report()
    assert set(final) == set(after_tamper)
    assert all(row["status"] == "UNVERIFIABLE" for row in after_tamper.values())
    assert after_tamper[eid]["disclosure"] == "recorded"
    print("Demo verified artifact lineage, prior plan and output approval, scoped erasure, and evidence invalidation.")


if __name__ == "__main__":
    with scenario() as run:
        demo(run)
