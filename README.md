<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Digital Twin

Digital Twin is a research prototype for **patient-controlled access to synthetic health records**. The patient encrypts observations before upload and grants time-limited access. The patient client tracks artifact lineage and verifies cleanup against a witnessed audit log. The local Docker demo shows how prior plan approval and approval of the exact result govern export.

> **Scope** Use synthetic data only. The local Docker demo uses simulated attestation. The separate hardware path uses Google Confidential Space on Intel TDX. The prototype service APIs require access-controlled deployment infrastructure for remote use.

## Run the demo

Install [uv](https://docs.astral.sh/uv/) and start a local Linux-container Docker engine with Docker Compose v2. On Windows, use Docker Desktop in Linux-container mode. From the repository root, run:

```sh
uv sync --locked --python 3.12
uv run --locked python -m sim.demo
```

These commands also work in PowerShell. The demo builds its images, uses loopback ports `8001`–`8004`, and cleans up its temporary data, containers, and volumes when it exits. Run it separately from the benchmark or a manually started stack, which use the same ports.

The demo generates six observations, verifies that the locked analysis container has only a loopback interface, and releases a summary CSV after two patient approvals. It checks that the export descends from the result snapshot and the granted workspace records. After teardown and witnessed cleanup, it verifies that the managed workspace and snapshot are unreadable while the disclosure remains recorded. It then shreds one host record and confirms that tampering with the audit log makes current readability assessments unverifiable.

## Hardware attestation and phone-side verification

The hardware path runs a fixed workload in Google Confidential Space on Intel TDX. The patient runs `twin` in a phone terminal with Python 3.12 or later and the project dependencies. The encrypted keystore, pinned policy, challenge generation, and key-release decision stay on the phone.

1. Prepare access-controlled HTTPS endpoints for the host, log, relay, and witness. Configure those endpoints on the phone, run `uv run twin init`, and ingest synthetic observations. Keep the person key ID printed by `twin init` so you can look up its public key for the workload.
2. Build the image with `docker build -f due/docker/confidential.Dockerfile -t YOUR_IMAGE .` and publish it to a registry you administer. Deploy the reviewed **registry manifest digest** on Intel TDX with the production launcher. Set `DUE_IMAGE`, `DUE_PERSON`, and the workload’s HTTPS service endpoints as described in the deployment guide. [Hardware and phone setup](docs/HARDWARE_ATTESTATION.md)
3. Pin the deployment and request evidence from the phone:

   ```sh
   uv run twin configure-hardware 'sha256:REVIEWED_DIGEST' 'PROJECT_NUMBER' 'SERVICE_ACCOUNT_EMAIL'
   uv run twin requests
   uv run twin challenge 'REQUEST_ID'
   uv run twin grant 'REQUEST_ID'
   ```

   Run `grant` once the workload’s reply reaches the relay. Issue a new challenge if the previous one expires.

The phone verifies the Google signature, freshness, trusted image and deployment, and the binding to the session’s public keys before wrapping and releasing grant keys. With hardware policy enabled, simulated evidence is rejected. The hardware image currently supports key release, decryption, and cleanup with an analysis-only grant bounded to five minutes. [Verification policy and workload limits](docs/HARDWARE_ATTESTATION.md#release-checks)

Local tests cover signed token fixtures and rejection of invalid or simulated evidence. The confidential image builds and refuses to start without the launcher socket. A live Intel TDX deployment and phone are still required to verify hardware-backed release end to end.

## How it works

The diagram shows the simulated Docker workflow, including its export gate.

```mermaid
flowchart LR
    P["Patient CLI"] -->|Encrypted observations| H["Host store"]
    H -->|Encrypted records| D["Isolated analysis session"]
    P -->|Approved plan and time-limited grant via relay| D
    D -->|Export request and file hash| P
    P -->|Signed approval| G["Export gate"]
    D -->|Result snapshot| G
    G -->|Approved bytes| E["Export directory"]
    D -->|Signed cleanup receipt via relay| P
    D -->|Receipt commitment| L["Audit log"]
    L -->|Log checkpoint| W["Witness"]
    W -->|Signed checkpoint via log| P
```

The patient client (`twin`) holds the encrypted keystore and pins the witness public key at initialization. The controller (`due`) replaces the open analysis container with a disconnected one before the grant keys are released. A plan binds one Python script, the granted records, the request's recipient, and one permitted output with a filename, classification, and maximum size. The controller checks the script digest. The export gate requires a separate logged approval for the exact snapshot hash and records authorization before writing and delivery after publication. [Implementation decisions](docs/DECISIONS.md)

Run `uv run twin artifacts` for JSON lineage with parent IDs, key dependencies, assessment time, scope, and evidence references. The `twin status` command still provides a copy and grant summary.

| Artifact status | What the patient can verify |
| --- | --- |
| `READABLE` | The client authenticated and decrypted a current host envelope, or the trusted core reported a ready workspace and recent activity under a current lease. |
| `UNREADABLE` | Evidence covers this managed copy. The client verified session cleanup or completed local key rotation and checked the witnessed shred entry. |
| `UNVERIFIABLE` | Evidence for current readability is missing, stale, invalid, or outside the assessed scope. A result can have a recorded disclosure and unverifiable current readability at its recipient. |

Original source records remain listed separately. The prototype conservatively links the result snapshot to every record in the granted workspace. Previously recoverable keystores, backups, snapshots, and copies made by a privileged host operator fall outside the erasure boundary. Crash cleanup depends on the local supervisor and Docker engine. [Threat model](docs/THREAT_MODEL.md)

## Run the tests and benchmark

```sh
uv run --locked pytest
uv run --locked python -m bench.run_bench
```

If you have GNU Make, the equivalent targets are `make test`, `make demo`, and `make bench`.

The benchmark runs ten cases, including attempted uploads, telemetry, undeclared exports, lease expiry, and a core crash. The documented Docker Desktop rerun reported **6 prevented and 4 recorded**. An earlier run exposed a brief interval in which a new read could succeed after lease expiry. After adding a separate deadline timer, the same probe was blocked and the client verified the cleanup receipt. [Benchmark findings](docs/FINDINGS.md)

To compare artifact status with actual recovery, run the separate forensic benchmark:

```sh
uv run --locked python -m bench.forensics.run --seed 2026 --report forensic-report.json
```

The oracle matches captured synthetic plaintext and attempts authenticated recovery from ciphertext before its results are compared with the app's claims. The full suite includes a retained-key fault, and a detected false-unreadable claim returns exit status `1`. Use `--controls-only` to validate the oracle without Docker. [Forensic benchmark protocol](docs/FORENSIC_BENCHMARK.md)

## Operate the simulated Docker workflow manually

1. Set `TWIN_WITNESS_PASSPHRASE` in your shell before starting the stack. Use the same value on future starts to reopen the witness’s encrypted signing key.

   ```sh
   docker compose -p twin -f due/docker/compose.yml up --build -d
   docker build -t twin-analysis:prototype -f due/docker/analysis.Dockerfile .
   ```

2. Initialize the patient client and save the person key ID printed by `twin init`. The client prompts for its own keystore passphrase unless `TWIN_PASSPHRASE` is set.

   ```sh
   uv run twin init
   uv run python -m sim.gen_synthetic observations.json
   uv run twin ingest observations.json --source synthetic
   ```

3. Inspect the analysis image with `docker image inspect twin-analysis:prototype --format '{{.Id}}'`. Add the trusted image ID without the `sha256:` prefix to the JSON array in `reference_measurements.json` in the patient state directory. Open and lock the session:

   ```sh
   uv run due open
   uv run due lock --person 'PERSON_KEY_ID'
   uv run twin requests
   uv run twin approve-plan 'REQUEST_ID' due/analysis/summarize.py --filename summary.csv --classification person
   uv run twin grant 'REQUEST_ID'
   uv run due status
   ```

   Replace the uppercase placeholders with the IDs printed by the CLI. By default, the request covers all available records and lasts up to seven days. The grant command prints its grant ID.

4. Once `due status` shows `ACTIVE`, run the approved script in the locked container.

   ```sh
   uv run due run due/analysis/summarize.py
   uv run twin requests
   ```

   When `uv run twin requests` shows the export ID, use `uv run twin approve-export 'EXPORT_ID'` or `uv run twin refuse-export 'EXPORT_ID'`. By default, approved files go to `~/.due/exports`.

5. Delete the grant, inspect the receipt, and verify the resulting status:

   ```sh
   uv run twin delete --grant 'GRANT_ID'
   uv run twin artifacts
   uv run twin status
   uv run twin verify-log
   ```

   Use `uv run twin shred --record 'RECORD_ID'` to shred a host record after any grants that included it have verified cleanup. When finished, `docker compose -p twin -f due/docker/compose.yml stop` stops the services and preserves their SQLite volumes.

`TWIN_HOME` and `DUE_HOME` override the default state directories `~/.twin` and `~/.due`. If you change the Compose project name, set `DUE_SERVICE_NETWORK` to that project’s default network name.

## Explore the project

| Path | Contents |
| --- | --- |
| [`patient_client/`](patient_client/) | Patient CLI, encrypted keystore, approvals, and attestation and receipt verification |
| [`due/`](due/) | Docker controller, export gate, and measured Confidential Space workload |
| [`services/`](services/) | Ciphertext host, audit log, witness, and relay |
| [`twincore/`](twincore/) | Shared protocol models and cryptography |
| [`sim/`](sim/), [`bench/`](bench/), [`tests/`](tests/) | Demo, benchmark, and test suite |
| [`SPEC.md`](SPEC.md) | Original project specification |

## Licences and AI use

Code is licensed under [Apache 2.0](LICENSES/Apache-2.0.txt). The [forensic benchmark protocol](docs/FORENSIC_BENCHMARK.md) is released under CC0 1.0. Other documentation is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt). OpenAI Codex implemented the prototype, wrote its tests and documentation, and verified it using local Python and Docker tools.
