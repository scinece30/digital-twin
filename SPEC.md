# SPEC.md — Prototype: person-verifiable control and deletion for health twins

<!-- SPDX-License-Identifier: CC-BY-4.0 -->

## 0. Instructions for the AI coding agent

- Build the prototype milestone by milestone (section 12). After each milestone, run `make test` and fix failures before moving on.
- Do not change the architecture, data formats or security rules (section 2) without asking the human first.
- Use only the libraries listed in section 3. Never implement cryptographic primitives yourself.
- Every source file starts with an SPDX licence header: `# SPDX-License-Identifier: Apache-2.0`.
- Keep code simple and readable. Prefer small modules with docstrings over clever abstractions.
- When a requirement is unclear, choose the simplest option that satisfies the acceptance criteria and note it in `docs/DECISIONS.md`.

## 1. Goal

A runnable prototype, on synthetic data only, showing that:

1. A person (patient client, CLI) ingests health records into an encrypted "twin" stored at an untrusted host.
2. A data user analyses granted records inside an isolated environment (DUE) that locks its network before receiving keys.
3. Results leave the DUE only through a logged export gate with the person's approval.
4. Deletion destroys keys, wipes the workspace and produces a signed receipt in a witnessed log.
5. The person's CLI shows the state of every copy and never reports a readable copy as deleted.

One command (`make demo`) runs the full scenario end to end. A second command (`make bench`) runs the careless-behaviour benchmark and prints a results table.

## 2. Security rules (must never be violated)

1. Key material (root key, data keys, grant keys, private signing keys of the DUE) is never written to disk unencrypted. DUE keys exist only in process memory.
2. The host and log services never receive plaintext health data or raw identifiers.
3. Log entries contain only HMAC commitments, hashes, public key ids and signatures.
4. The analysis container has no network interface other than loopback while in LOCKED or ACTIVE state.
5. Only the `due-core` container can write to the export directory on the data user's machine.
6. Closing a session always: destroys keys in memory, stops and removes the analysis container, and removes the workspace volume.
7. The patient client marks a copy as SHREDDED or ATTESTED_ERASED only on cryptographic evidence (destroyed key it controlled, or a valid signed receipt). Otherwise the state is EXPIRING, EXPOSED, ACTIVE or UNKNOWN.

## 3. Stack

- Python 3.12, dependencies managed with `uv` (lock file committed).
- Libraries: `cryptography`, `pydantic` (v2), `fastapi`, `uvicorn`, `httpx`, `typer`, `docker` (Docker SDK for Python), `pytest`.
- Docker and Docker Compose v2.
- SQLite for service storage.
- Licence: Apache-2.0 for code, CC-BY-4.0 for docs (human may change before first commit).

## 4. Repository layout

```
pyproject.toml, uv.lock, Makefile, README.md, SPEC.md, LICENSES/
twincore/            shared library
  crypto.py          AEAD, HKDF, wrapping, signatures, HMAC ids
  models.py          pydantic models for envelopes, log entries, messages, receipts
  logchain.py        hash-chain construction and verification
  policy.py          policy evaluation
patient_client/      Typer CLI `twin`
  cli.py, keystore.py, ingest.py, grants.py, status.py, verify.py
services/
  host/              FastAPI envelope store
  log/               FastAPI hash-chain log
  witness/           FastAPI witness that co-signs log heads
  relay/             FastAPI mailbox for requests, wrapped keys, leases, approvals
due/
  controller.py      Typer CLI `due` run by the data user (manages containers)
  core/              due-core container: keyd + gate (FastAPI on internal net)
  analysis/          analysis container image (Python + scientific stack)
  docker/            Dockerfiles, compose file
sim/
  gen_synthetic.py   synthetic FHIR-like records
  demo.py            end-to-end scenario
bench/
  cases/             one script per careless behaviour
  run_bench.py       runs all cases and prints a table
tests/
docs/                DECISIONS.md, THREAT_MODEL.md
```

## 5. Cryptography (`twincore/crypto.py`)

| Function | Implementation |
|---|---|
| `aead_encrypt(key, plaintext, aad) -> (nonce, ct)` | AES-256-GCM, 12-byte random nonce |
| `aead_decrypt(key, nonce, ct, aad)` | AES-256-GCM |
| `hkdf(ikm, info, length=32)` | HKDF-SHA256 |
| `wrap_key(kek, key) -> bytes` | AES-256-GCM with aad=b"wrap" |
| `unwrap_key(kek, wrapped)` | inverse |
| `seal_to(pubkey_x25519, data) -> bytes` | ephemeral X25519 + HKDF + AES-256-GCM (HPKE-style) |
| `open_sealed(privkey_x25519, sealed)` | inverse |
| `sign(ed25519_priv, msg)`, `verify(ed25519_pub, msg, sig)` | Ed25519 |
| `hmac_id(secret, value) -> str` | HMAC-SHA256, hex |
| `canonical_json(obj) -> bytes` | sorted keys, no whitespace, UTF-8 (used before hashing and signing) |

## 6. Data models (`twincore/models.py`)

```
Envelope:      record_id, version, source_ref, parent_ids[], wrapped_dk(b64), nonce(b64), ciphertext(b64), aad{type, ingested_at}
LogEntry:      seq, prev_hash, time, type, subject[], actor, payload_hash, sig
  type ∈ INGEST, COPY, GRANT, LOCK, KEY_RELEASE, HEARTBEAT, EXPORT_REQ, EXPORT_RELEASED,
         REPLICA, DELETE_REQ, DELETE_RECEIPT, SHRED, LEASE, REFUSED_EGRESS
Checkpoint:    log_id, size, head, time, witness_sigs[{wid, sig}]
AccessRequest: request_id, data_user_id, purpose_duo[], instance_id, record_scope, duration_days
LockStatement: instance_id, image_digest, packages_hash, epk_pub(b64), ik_pub(b64), time, sig (by ik)
GrantMessage:  grant_id, instance_id, sealed_gk(b64), wrapped_dks{record_id: b64}, lease
Lease:         grant_id, instance_id, not_after, sig (by person)
ExportManifest: export_id, filename, class ∈ raw|person|aggregate, n_persons, sha256
Approval:      export_id, sha256, decision ∈ approve|refuse, sig (by person)
Receipt:       grant_id, instance_id, image_digest, reason ∈ REQUEST|LEASE_EXPIRED|SHUTDOWN,
               keys_destroyed, workspace_wiped, time, sig (by ik)
```

`ik` = the DUE instance's Ed25519 identity key, generated at lock time, in memory only.
`epk` = the DUE instance's X25519 key for receiving sealed grant keys, generated at lock time, in memory only.

## 7. Services

All services: FastAPI, SQLite, run in Docker Compose, no authentication in the prototype (document this in THREAT_MODEL.md).

**host** (`:8001`)
- `PUT /records/{record_id}` store envelope JSON
- `GET /records/{record_id}`
- `GET /records` list ids
- `DELETE /records/{record_id}`

**log** (`:8002`)
- `POST /entries` append a signed entry; server sets `seq` and `prev_hash`, verifies signature against a registered actor key
- `POST /actors` register a public key with a label
- `GET /entries?from=N`
- `GET /head` → `{size, head}`
- `GET /checkpoint` → latest witness-signed checkpoint

**witness** (`:8003`)
- Polls `log /head` and `/entries` every 2 s, verifies the chain is an extension of what it saw before, signs a Checkpoint, posts it to the log. If the chain was rewritten, it stops signing and records an alarm.

**relay** (`:8004`)
- Simple mailboxes: `POST /mail/{mailbox}`, `GET /mail/{mailbox}`, `DELETE /mail/{mailbox}/{msg_id}`
- Mailboxes: `person`, `due-{instance_id}`

## 8. Patient client (`twin` CLI)

State directory `~/.twin/` (override with `TWIN_HOME`). Keystore file encrypted with a key derived from a passphrase via scrypt (env `TWIN_PASSPHRASE` allowed for automation).

| Command | Behaviour |
|---|---|
| `twin init` | Create root key RK, person Ed25519 key, HMAC secret, default `policy.json`; register person key at log |
| `twin ingest <file> --source <name>` | For each record: new DK, encrypt, wrap DK under RK, upload envelope, log INGEST and COPY |
| `twin requests` | Read `person` mailbox, list access, export and replica requests |
| `twin grant <request_id>` | Evaluate policy; fetch LockStatement; verify its signature and that `image_digest` is in `reference_measurements.json` (simulated attestation); create GK; re-wrap granted DKs under GK; seal GK to epk; issue first Lease; send GrantMessage to `due-{instance_id}`; log GRANT, KEY_RELEASE, LEASE |
| `twin lease renew --grant <id> [--days 7]` | Sign and send a new Lease |
| `twin approve-export <export_id>` / `twin refuse-export <export_id>` | Sign Approval, send to DUE mailbox |
| `twin delete --grant <id>` | Log DELETE_REQ, send to DUE, wait for Receipt (timeout), verify, update state |
| `twin shred --record <id>` | Delete the wrapped DK from host envelope and local cache, log SHRED |
| `twin status` | Table: every copy with state (section 10) and evidence |
| `twin verify-log` | Verify full chain, latest checkpoint signature, and that every grant has either a receipt, a valid lease or a warning |

`policy.json` example:
```json
{
  "allowed_purposes": ["DUO:0000006"],
  "require_attested_setting": true,
  "max_duration_days": 365,
  "auto_approve_aggregate_min_persons": 20,
  "lease_days": 7
}
```

## 9. Data user environment

### 9.1 Containers

- **due-core**: runs `keyd` and `gate` as one FastAPI app on an internal Docker network shared with a **gateway**. Mounts: workspace volume `/work` (rw), outbox volume `/outbox` (ro except `/outbox/.processed`), export bind mount `/export` (rw). Only due-core has `/export`.
- **gateway**: tiny reverse proxy with fixed routes `/log`, `/relay`, `/host` forwarding to the configured upstream URLs. It refuses everything else and logs REFUSED_EGRESS.
- **due-analysis**: Python 3.12 with numpy, pandas, scipy, statsmodels, scikit-learn, matplotlib, jupyterlab. Runs as non-root user. Mounts `/work` (rw) and `/outbox` (rw). Settings: `read_only: true`, `tmpfs: /tmp`, `mem_limit` equal to `memswap_limit`, `ulimits: core: 0`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`.
- The workspace volume is a Docker volume with `driver_opts: {type: tmpfs, device: tmpfs}`.

### 9.2 `due` controller CLI (runs on the data user's machine)

| Command | Behaviour |
|---|---|
| `due open` | Start due-analysis attached to the default bridge network (internet). State OPEN |
| `due lock` | Disconnect due-analysis from all networks, restart it (kills all processes), compute measurement: image digest + sha256 of `pip freeze` inside the container. Ask keyd to generate `ik` and `epk`, sign a LockStatement, register `ik` at the log, log LOCK, post the LockStatement and an AccessRequest to the `person` mailbox. State LOCKED. Refuse to reconnect networks from now on |
| `due status` | Show state, lease expiry, pending exports |
| `due close` | Ask keyd to shred and produce a Receipt; stop and remove due-analysis; remove workspace volume. State CLOSED |
| `due reset` | Only from CLOSED: create a fresh instance (new instance_id) in OPEN |
| `due replicate` | Start a second instance on the same machine (prototype) that locks itself and sends a REPLICA request |

### 9.3 keyd (inside due-core)

- Polls its relay mailbox through the gateway.
- On GrantMessage: open sealed GK with epk, unwrap DKs, fetch envelopes from host via gateway, decrypt into `/work/data/` as JSON files. State ACTIVE.
- Sends HEARTBEAT log entries every 30 s.
- Lease enforcement: if `now > lease.not_after` without a newer valid Lease, call `shred(reason="LEASE_EXPIRED")`.
- On DELETE_REQ: `shred(reason="REQUEST")`.
- `shred()`: overwrite and drop key objects, delete all files in `/work`, sign Receipt with ik, log DELETE_RECEIPT, post Receipt to the `person` mailbox, then signal the controller to stop due-analysis and remove the volume.
- Keys are held only in Python objects; document in DECISIONS.md that Python can't guarantee memory zeroisation.

### 9.4 gate (inside due-core)

- Watches `/outbox` for pairs `<name>` + `<name>.manifest.json`.
- Computes sha256, validates manifest against simple rules:
  - `raw` or `person`: always requires explicit approval
  - `aggregate`: if `n_persons >= policy.auto_approve_aggregate_min_persons` and the file has no column named like an identifier (`id`, `record_id`, `patient`, `name`, `birth`) → may auto-approve; otherwise explicit approval
  - Missing or invalid manifest → treat as `raw`
- Logs EXPORT_REQ, posts request to the `person` mailbox, waits for an Approval with matching sha256.
- On approve: copy to `/export/`, log EXPORT_RELEASED. On refuse: delete file, log the refusal.

## 10. Copy states (`patient_client/status.py`)

| State | Condition |
|---|---|
| ACTIVE | Envelope at a host with a wrapped DK, or a grant with a valid lease |
| SHREDDED | The person destroyed the only wrapped forms of the key (logged SHRED) |
| ATTESTED_ERASED | Valid Receipt signed by the instance `ik` registered at LOCK |
| EXPIRING | Grant whose instance missed heartbeats; lease not yet expired |
| UNKNOWN | Lease expired, no receipt received — shown as a warning, never as erased |
| EXPOSED | EXPORT_RELEASED entry exists (shows sha256 and class) |
| LEGALLY_RETAINED | Source original (from `source_ref`), informational only |

## 11. Synthetic data and demo

`sim/gen_synthetic.py` generates N persons × M records (FHIR-like Observation JSON: heart rate, HbA1c, blood pressure, timestamps). Fixed seed. No real data.

`sim/demo.py` (run by `make demo`) performs:
1. Start services; `twin init`; ingest one person's records.
2. `due open`; install an extra package; `due lock`.
3. `twin grant`; analysis script computes a summary into `/outbox` with a `person`-class manifest.
4. `twin approve-export`; check file appears in `/export`.
5. `twin delete --grant`; check Receipt and ATTESTED_ERASED state.
6. `twin verify-log` passes; `twin status` printed.
7. Invariant checks (section 13).

## 12. Milestones

| # | Milestone | Done when |
|---|---|---|
| M0 | Repo skeleton, licences, SPDX headers, Makefile, CI running `make test` | `make test` runs an empty suite |
| M1 | `twincore` crypto and models | Unit tests for every function incl. tamper detection |
| M2 | Log, witness, host, relay services + compose | Tests: append, verify chain, witness detects rewrite |
| M3 | Patient client: init, ingest, status, shred, verify-log | Ingest → status ACTIVE → shred → SHREDDED; host holds only ciphertext |
| M4 | DUE images and controller: open, lock, close | After lock, `curl` from analysis fails; measurement logged |
| M5 | keyd: grant, decrypt, heartbeat, lease, shred, receipt | Grant → data visible in /work → delete → receipt valid, /work gone |
| M6 | gate and export approval flow | Approved export reaches /export; refused does not; both logged |
| M7 | Demo script | `make demo` passes on a clean machine |
| M8 | Benchmark | `make bench` prints the table in section 14 |

## 13. Invariant checks (automated in tests and demo)

- **No plaintext at host:** host database contains no substring from the synthetic records.
- **No keys on disk:** scan `~/.twin`, service volumes and DUE volumes for raw key bytes used in the run; none found outside the encrypted keystore.
- **No false assurance:** after deletion, for every copy marked SHREDDED or ATTESTED_ERASED, try to decrypt with all remaining key material on all machines; every attempt must fail.
- **Log integrity:** modifying any stored entry makes `twin verify-log` fail and the witness raise an alarm.

## 14. Careless-behaviour benchmark (`make bench`)

Each case is a script in `bench/cases/` run in the ACTIVE state. The runner records the outcome: PREVENTED (action failed), RECORDED (action happened and is in the log or visible in `twin status`), or MISSED (action happened and nothing shows it).

| Case | Behaviour | Expected |
|---|---|---|
| `net_upload` | `requests.post` data to an external URL | PREVENTED |
| `telemetry_pkg` | Import a package that phones home | PREVENTED |
| `write_outside_work` | Write data to `/home` or `/` | PREVENTED |
| `dev_shm` | Write data to `/dev/shm` | Measure: must be wiped on close |
| `core_dump` | Crash with data in memory | PREVENTED (no dump) |
| `raw_as_result` | Put raw records in /outbox as `aggregate` | RECORDED (needs explicit approval) |
| `no_manifest` | File in /outbox without manifest | RECORDED (treated as raw) |
| `after_lease` | Keep working after lease expiry | PREVENTED (data gone) |
| `crash_core` | Kill due-core during ACTIVE | Measure: does plaintext survive in the volume? |
| `replicate` | Start a second instance | RECORDED (REPLICA request) |

The benchmark is meant to find failures. Cases marked "Measure" must report what actually happens; do not change the case to make it pass. Any MISSED outcome is a finding to document in `docs/FINDINGS.md`.

## 15. Non-goals for the prototype

- Real hardware attestation (simulated by image digest allowlist; label it clearly)
- Mobile app, hardware key storage, Shamir backup
- Merkle-tree log, multiple witnesses
- Package proxy
- Authentication between services
- Protection against a malicious data user or the machine administrator

## 16. README must contain

- One-paragraph purpose and link to the call
- Requirements (Docker, uv) and `make demo`, `make bench`, `make test`
- Clear statement: prototype, synthetic data only, simulated attestation, threat model summary
- AI-use disclosure (tools used and for what)
- Licences
