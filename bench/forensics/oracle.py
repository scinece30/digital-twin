# SPDX-License-Identifier: Apache-2.0
"""Assess bounded synthetic captures without importing the app or its labels."""
import base64
import hashlib
import json
import re
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HASH = re.compile(r"[0-9a-f]{64}")
CANARY = re.compile(r"twin-forensic-[0-9a-f]{32}")
MAX_FILE = 256 * 1024
MAX_BUNDLE = 4 * 1024 * 1024
RECOVERED = "RECOVERED"
NOT_RECOVERED = "NOT_RECOVERED_IN_SCOPE"
INCONCLUSIVE = "INCONCLUSIVE"


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def decode(value):
    return base64.b64decode(value, validate=True)


def workspace_id(grant, record):
    return sha256(canonical(["workspace", grant, record]))


def snapshot_id(grant, export):
    return sha256(canonical(["snapshot", grant, export]))


def unwrap(root, wrapped):
    data = decode(wrapped)
    if len(data) != 60:
        raise ValueError("Invalid wrapped synthetic data key")
    return AESGCM(root).decrypt(data[:12], data[12:], b"wrap")


def decrypt_envelope(envelope, key):
    aad = {name: value for name, value in envelope.items() if name not in ("wrapped_dk", "nonce", "ciphertext")}
    return AESGCM(key).decrypt(decode(envelope["nonce"]), decode(envelope["ciphertext"]), canonical(aad))


def outcome(artifact_id, location, state, method, *, in_scope=True, discovered=True):
    return {
        "artifact_id": artifact_id, "location": location, "recovery": state,
        "method": method, "in_scope": in_scope, "discovered": discovered,
    }


def host_result(bundle, retained, valid_capture):
    rid = bundle["record_id"]
    envelope = bundle["host_envelope"]
    if not valid_capture:
        return outcome(rid, "host SQLite record", INCONCLUSIVE, "host row or key compartment unavailable", discovered=False)
    if envelope is None:
        return outcome(rid, "host SQLite record", NOT_RECOVERED, "record absent in captured database", discovered=False)
    try:
        if envelope["record_id"] != rid:
            raise ValueError("Mismatched envelope")
        candidates = []
        if retained is not None:
            candidates.append(("retained fixture data key", retained))
        if envelope["wrapped_dk"]:
            try:
                root = decode(bundle["current_root"])
                candidates.append(("current synthetic patient root", unwrap(root, envelope["wrapped_dk"])))
            except InvalidTag:
                pass
        for method, key in candidates:
            try:
                clear = decrypt_envelope(envelope, key)
            except InvalidTag:
                continue
            if sha256(clear) != bundle["expected_sha256"] or bundle["canary"].encode() not in clear:
                raise ValueError("Authenticated record does not match the trial")
            return outcome(rid, "host SQLite record", RECOVERED, method)
        return outcome(rid, "host SQLite record", NOT_RECOVERED, "captured key candidates failed authenticated recovery")
    except (KeyError, TypeError, ValueError):
        return outcome(rid, "host SQLite record", INCONCLUSIVE, "malformed or unexpected synthetic envelope")


def search(files, expected_path, artifact_id, location, expected_hash, canary, *, in_scope=True):
    findings = []
    if files is None:
        return [outcome(artifact_id, location, INCONCLUSIVE, "bounded capture unavailable",
                        in_scope=in_scope, discovered=False)]
    expected_found = False
    for path, encoded in sorted(files.items()):
        data = decode(encoded)
        if len(data) > MAX_FILE:
            raise ValueError("Captured file exceeds oracle limit")
        matches = canary in data and sha256(data) == expected_hash
        if path == expected_path:
            expected_found = True
            findings.append(outcome(
                artifact_id, f"{location}/{path}", RECOVERED if matches else INCONCLUSIVE,
                "exact synthetic plaintext" if matches else "unexpected bytes at the expected location",
                in_scope=in_scope,
            ))
        elif matches:
            findings.append(outcome(None, f"{location}/{path}", RECOVERED, "unmapped synthetic plaintext",
                                    in_scope=in_scope))
    if expected_path and not expected_found:
        findings.append(outcome(artifact_id, f"{location}/{expected_path}", NOT_RECOVERED,
                                "absent from the bounded capture", in_scope=in_scope, discovered=False))
    return findings


def inspect(bundle):
    rid, gid, eid = bundle["record_id"], bundle["grant_id"], bundle["export_id"]
    expected, marker = bundle["expected_sha256"], bundle["canary"]
    if not all(HASH.fullmatch(value) for value in (rid, gid, expected)) or (
        eid is not None and not HASH.fullmatch(eid)
    ) or not CANARY.fullmatch(marker):
        raise ValueError("Oracle requires a synthetic trial identity and canary")
    files = bundle["files"]
    recovery = files["recovery"]
    retained = None
    if recovery and "retained-key.b64" in recovery:
        retained = decode(decode(recovery["retained-key.b64"]))
        if len(retained) != 32:
            raise ValueError("Invalid synthetic retained key")
    findings = [host_result(bundle, retained, bundle["host_captured"] and recovery is not None)]
    findings.extend(search(files["work"], f"data/{rid}.json", workspace_id(gid, rid), "workspace",
                           expected, marker.encode()))
    findings.extend(search(files["outbox"], "result.json" if eid else None,
                           snapshot_id(gid, eid) if eid else None, "outbox", expected, marker.encode()))
    findings.extend(search(recovery, None, None, "host recovery fixture", expected, marker.encode()))
    findings.extend(search(files["export"], f"{eid}-result.json" if eid else None,
                           eid, "recipient export", expected, marker.encode(), in_scope=False))
    return findings


def main():
    raw = sys.stdin.buffer.read(MAX_BUNDLE + 1)
    if len(raw) > MAX_BUNDLE:
        raise SystemExit("Synthetic capture exceeds oracle limit")
    try:
        print(json.dumps(inspect(json.loads(raw)), sort_keys=True))
    except (KeyError, TypeError, ValueError):
        raise SystemExit("Invalid synthetic capture") from None


if __name__ == "__main__":
    main()
