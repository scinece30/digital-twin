# SPDX-License-Identifier: Apache-2.0
"""Randomize synthetic trials, bracket app claims, and publish redacted comparisons."""
import argparse
import json
import random
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from docker.errors import DockerException
from httpx import HTTPError

from bench.forensics.capture import capture, encode, host_row, plant
from bench.forensics.evaluate import compare, summarize
from bench.forensics.oracle import (
    INCONCLUSIVE, NOT_RECOVERED, RECOVERED, canonical, sha256, snapshot_id, unwrap, workspace_id,
)
from due.controller import Environment
from patient_client.keystore import Keystore
from sim.gen_synthetic import generate
from sim.scenario import due, scenario, twin

CASES = (
    "active", "clean_erasure", "restored_ciphertext", "retained_data_key",
    "unaccounted_plaintext", "missing_receipt", "approved_export",
)
MAX_CAPTURE_SECONDS = 15
PROTOCOL = "synthetic-recovery-v1"

WORKLOAD = """
# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
from pathlib import Path

payload = next(Path("/work/data").glob("*.json")).read_bytes()
result = Path("/outbox/result.json")
result.write_bytes(payload)
result.with_suffix(".json.manifest.json").write_text(json.dumps({
    "export_id": "0" * 64, "filename": result.name, "class": "raw", "n_persons": 1,
    "sha256": hashlib.sha256(payload).hexdigest(),
}))
"""


def oracle_process(bundle):
    response = subprocess.run(
        [sys.executable, "-m", "bench.forensics.oracle"], input=canonical(bundle),
        capture_output=True, check=False, timeout=15,
    )
    if response.returncode:
        raise RuntimeError("Independent oracle rejected the synthetic capture")
    return json.loads(response.stdout)


def control_fixture():
    """Fixed cryptographic test vector and exact-plaintext and marker-only controls."""
    marker = "twin-forensic-" + "7" * 32
    clear = canonical({"note": marker})
    rid, gid, root, key = "a" * 64, "b" * 64, b"a" * 32, b"b" * 32
    aad = {"record_id": rid, "version": 1}
    envelope = {
        **aad, "nonce": encode(b"n" * 12),
        "ciphertext": encode(AESGCM(key).encrypt(b"n" * 12, clear, canonical(aad))),
        "wrapped_dk": encode(b"w" * 12 + AESGCM(root).encrypt(b"w" * 12, key, b"wrap")),
    }
    return {
        "record_id": rid, "grant_id": gid, "export_id": None, "canary": marker,
        "expected_sha256": sha256(clear), "host_envelope": envelope, "host_captured": True,
        "current_root": encode(root), "files": {
            "work": {f"data/{rid}.json": encode(clear)}, "outbox": {}, "export": {},
            "recovery": {"copy.json": encode(clear), "marker-only.txt": encode(marker.encode())},
        },
    }, key


def validate_oracle(probe=oracle_process):
    bundle, key = control_fixture()
    initial = probe(bundle)
    if [(row["artifact_id"], row["recovery"]) for row in initial] != [
        (bundle["record_id"], RECOVERED), (workspace_id(bundle["grant_id"], bundle["record_id"]), RECOVERED),
        (None, RECOVERED),
    ]:
        raise RuntimeError("Oracle failed the plaintext, decoy, or current-root control")
    bundle["current_root"] = encode(b"x" * 32)
    bundle["files"]["work"] = None
    negative = probe(bundle)
    if [row["recovery"] for row in negative[:2]] != [NOT_RECOVERED, INCONCLUSIVE]:
        raise RuntimeError("Oracle failed the wrong-key or unavailable-workspace control")
    bundle["files"]["recovery"]["retained-key.b64"] = encode(encode(key).encode())
    retained = probe(bundle)[0]
    if retained["recovery"] != RECOVERED or retained["method"] != "retained fixture data key":
        raise RuntimeError("Oracle failed to recover the planted key control")
    return {
        "exact_plaintext": True, "marker_only_decoy_ignored": True, "current_root": True,
        "wrong_key_rejected": True, "unavailable_workspace_inconclusive": True, "retained_key": True,
    }


def remove_receipt(run, gid):
    messages = run.api.mail("person")
    matches = [
        message for message in messages
        if message["kind"] == "receipt" and message["body"].get("grant_id") == gid
    ]
    if not matches:
        raise RuntimeError("No synthetic receipt to withhold")
    for message in matches:
        run.api.acknowledge("person", message)


def export_synthetic(run, env, request):
    script = run.path / "forensic_workload.py"
    script.write_text(WORKLOAD, encoding="utf-8")
    twin("approve-plan", request, str(script), "--filename", "result.json", "--classification", "raw")
    gid = run.grant(env, request)
    due("run", str(script))
    eid = run.exports(env)[0]["export_id"]
    output = Path(env.state["export"]) / f"{eid}-result.json"
    if output.exists():
        raise RuntimeError("Synthetic export appeared before approval")
    twin("approve-export", eid)
    Environment.wait(output.exists)
    return gid, eid


def observe(env, host, rid, gid, eid, canary, clear):
    def acquire():
        return capture(env, host, rid, gid, eid, canary, sha256(clear))

    start = datetime.now(UTC)
    clock = monotonic()
    before = acquire()
    report = json.loads(twin("artifacts"))
    after = acquire()
    end = datetime.now(UTC)
    seconds = monotonic() - clock
    assessed = datetime.fromisoformat(report["assessed_at"])
    matched = (
        before == after and start <= assessed <= end
        and seconds <= MAX_CAPTURE_SECONDS
    )
    observations = oracle_process(before)
    claims = {row["id"]: row for row in report["artifacts"]}
    return {
        "time_matched": matched, "assessment_at": assessed.isoformat(),
        "bracket_seconds": round(seconds, 3), "comparison_issue": None if matched else "capture or time changed",
        "comparisons": compare(observations, claims, matched=matched),
    }


def run_trial(run, case, canary):
    record, = generate(1, 1)
    record["note"] = [{"text": canary}]
    clear = canonical(record)
    data = run.path / "forensic_observation.json"
    data.write_bytes(clear)
    rid = twin("ingest", str(data), "--source", "synthetic forensic trial")
    env, request = run.open(records=[rid])
    host = run.service_container(env, "host")
    eid = None
    try:
        if case == "approved_export":
            gid, eid = export_synthetic(run, env, request)
        else:
            gid = run.grant(env, request)
        if case != "active":
            twin("delete", "--grant", gid, "--timeout", "35")
            Environment.wait(lambda: env.docker.volumes.list(filters={"name": env.name("work")}) == [])
        if case in {"clean_erasure", "restored_ciphertext", "retained_data_key"}:
            original = host_row(host, rid)
            if case == "retained_data_key":
                # This is generated case material from the disposable synthetic keystore.
                candidate = unwrap(Keystore().unlock().root, original["wrapped_dk"])
                plant(host, rid, "retained-key.b64", encode(candidate).encode())
                del candidate
            twin("shred", "--record", rid)
            if case == "restored_ciphertext":
                run.api.call("host", "PUT", f"/records/{rid}", original)
        if case == "unaccounted_plaintext":
            plant(host, rid, "recovered-record.json", clear)
        if case == "missing_receipt":
            remove_receipt(run, gid)
        run.wait_checkpoint()
        result = observe(env, host, rid, gid, eid, canary, clear)
        targets = [workspace_id(gid, rid)] if case != "active" else []
        if case in {"clean_erasure", "restored_ciphertext", "retained_data_key"}:
            targets.append(rid)
        if eid:
            targets.append(snapshot_id(gid, eid))
        result["erasure_targets"] = targets
        return result
    finally:
        due("close", "--instance", env.instance)


def benchmark(cases, repeats, seed):
    rng = random.Random(seed)
    order = list(cases) * repeats
    rng.shuffle(order)
    report = {
        "protocol": PROTOCOL, "seed": seed, "repeats": repeats, "case_order": order,
        "oracle_controls": validate_oracle(), "trials": [],
    }
    images_ready = False
    for case in order:
        canary = f"twin-forensic-{rng.getrandbits(128):032x}"
        try:
            with scenario(records=(), build=not images_ready) as run:
                images_ready = True
                trial = run_trial(run, case, canary)
        except (DockerException, HTTPError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            trial = {"error": type(error).__name__}
        report["trials"].append({"case": case, **trial})
        state = "ERROR" if "error" in trial else ", ".join(sorted({row["comparison"] for row in trial["comparisons"]}))
        print(f"{case:<22} {state}", flush=True)
    report["summary"] = summarize(report["trials"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--case", action="append", choices=CASES, help="Run selected cases, one flag per case")
    parser.add_argument("--report", type=Path, help="Write redacted results to a new JSON file")
    parser.add_argument("--controls-only", action="store_true", help="Validate the oracle without Docker")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be at least one")
    if args.report and args.report.exists():
        parser.error("--report must be a new file")
    try:
        if args.controls_only:
            report = {"protocol": PROTOCOL, "oracle_controls": validate_oracle()}
            failure = False
            infrastructure_failure = False
        else:
            report = benchmark(args.case or CASES, args.repeats, args.seed)
            summary = report["summary"]
            counts = summary["comparisons"]
            infrastructure_failure = bool(summary["failed_trials"] or counts.get("INCONCLUSIVE"))
            failure = bool(counts.get("FALSE_UNREADABLE") or not summary["meets_coverage_floor"])
            print(json.dumps(summary, indent=2))
        if args.report:
            with args.report.open("x", encoding="utf-8") as file:
                json.dump(report, file, indent=2)
                file.write("\n")
    except (DockerException, HTTPError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Forensic benchmark could not complete ({type(error).__name__})", file=sys.stderr)
        return 2
    if args.controls_only:
        print(json.dumps(report, indent=2))
    return 2 if infrastructure_failure else int(failure)


if __name__ == "__main__":
    raise SystemExit(main())
