<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Digital Twin

Digital Twin is a research prototype for **patient-controlled access to synthetic health records**. The patient encrypts observations before upload, grants time-limited access to an isolated Docker session, and approves or refuses each export. After cleanup, the patient client checks a signed receipt against a witnessed audit log. Its status report distinguishes the source record, the encrypted host copy, the analysis session, and any released results.

> **Scope:** Local research with synthetic data only. Attestation is simulated and the service APIs are unauthenticated.

## Run the demo

Install [uv](https://docs.astral.sh/uv/) and start a local Linux-container Docker engine with Docker Compose v2. On Windows, use Docker Desktop in Linux-container mode. From the repository root, run:

```sh
uv sync --locked --python 3.12
uv run --locked python -m sim.demo
```

These commands also work in PowerShell. The demo builds its images, uses loopback ports `8001`–`8004`, and cleans up its temporary data, containers, and volumes when it exits. Run it separately from the benchmark or a manually started stack, which use the same ports.

The demo generates six observations, verifies that the locked analysis container has only a loopback interface, and releases a summary CSV after patient approval. It then verifies the analysis teardown and signed receipt, shreds one host record, and confirms that the client detects an intentionally modified audit entry. The final status report includes an `ATTESTED_ERASED` session, a `SHREDDED` host record, and an `EXPOSED` export.

## How it works

```mermaid
flowchart LR
    P["Patient CLI"] -->|Encrypted observations| H["Host store"]
    H -->|Encrypted records| D["Isolated analysis session"]
    P -->|Time-limited grant via relay| D
    D -->|Export request and file hash| P
    P -->|Signed approval| G["Export gate"]
    D -->|Result snapshot| G
    G -->|Approved bytes| E["Export directory"]
    D -->|Signed cleanup receipt via relay| P
    D -->|Receipt commitment| L["Audit log"]
    L -->|Log checkpoint| W["Witness"]
    W -->|Signed checkpoint via log| P
```

The patient client (`twin`) holds the encrypted keystore and pins the witness public key at initialization. The controller (`due`) replaces the open analysis container with a disconnected one before the grant keys are released. The export gate binds approval to the SHA-256 hash of a specific result snapshot. The audit log records signed events, and the witness checks that each new log head extends the history it has already seen. [Implementation decisions](docs/DECISIONS.md)

| Copy status | What the patient can verify |
| --- | --- |
| `ATTESTED_ERASED` | A valid signed cleanup receipt has a witnessed log entry for this grant. |
| `SHREDDED` | The patient removed the target record’s wrapped key and rotated the root key. |
| `EXPOSED` | The log records release of this result. The export remains outside the grant’s cleanup boundary. |
| `UNKNOWN` | Cleanup is unverified, for example when a lease expires without a verified receipt. |

Original source records remain listed separately. Previously recoverable keystores, backups, snapshots, and copies made by a privileged host operator fall outside the erasure boundary. Crash cleanup depends on the local supervisor and Docker engine. [Threat model](docs/THREAT_MODEL.md)

## Run the tests and benchmark

```sh
uv run --locked pytest
uv run --locked python -m bench.run_bench
```

If you have GNU Make, the equivalent targets are `make test`, `make demo`, and `make bench`.

The benchmark runs ten cases, including attempted uploads, telemetry, undeclared exports, lease expiry, and a core crash. The documented Docker Desktop rerun reported **6 prevented and 4 recorded**. An earlier run exposed a brief interval in which a new read could succeed after lease expiry. After adding a separate deadline timer, the same probe was blocked and the client verified the cleanup receipt. [Benchmark findings](docs/FINDINGS.md)

## Operate the prototype manually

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
   uv run twin grant 'REQUEST_ID'
   uv run due status
   ```

   Replace the uppercase placeholders with the IDs printed by the CLI. By default, the request covers all available records and lasts up to seven days. The grant command prints its grant ID.

4. Once `due status` shows `ACTIVE`, run the [example analysis](due/analysis/summarize.py) through standard input in the locked analysis container. Replace `INSTANCE_PREFIX` with the first 24 characters of the instance ID from `due lock`.

   **PowerShell**

   ```powershell
   Get-Content -Raw due/analysis/summarize.py | docker exec -i twin-due-INSTANCE_PREFIX-analysis python -
   ```

   **Bash**

   ```bash
   docker exec -i twin-due-INSTANCE_PREFIX-analysis python - < due/analysis/summarize.py
   ```

   When `uv run twin requests` shows the export ID, use `uv run twin approve-export 'EXPORT_ID'` or `uv run twin refuse-export 'EXPORT_ID'`. By default, approved files go to `~/.due/exports`.

5. Delete the grant, inspect the receipt, and verify the resulting status:

   ```sh
   uv run twin delete --grant 'GRANT_ID'
   uv run twin status
   uv run twin verify-log
   ```

   Use `uv run twin shred --record 'RECORD_ID'` to shred a host record after any grants that included it have verified cleanup. When finished, `docker compose -p twin -f due/docker/compose.yml stop` stops the services and preserves their SQLite volumes.

`TWIN_HOME` and `DUE_HOME` override the default state directories `~/.twin` and `~/.due`. If you change the Compose project name, set `DUE_SERVICE_NETWORK` to that project’s default network name.

## Explore the project

| Path | Contents |
| --- | --- |
| [`patient_client/`](patient_client/) | Patient CLI, encrypted keystore, approvals, and receipt verification |
| [`due/`](due/) | Docker controller, isolated analysis, and export gate |
| [`services/`](services/) | Ciphertext host, audit log, witness, and relay |
| [`twincore/`](twincore/) | Shared protocol models and cryptography |
| [`sim/`](sim/), [`bench/`](bench/), [`tests/`](tests/) | Demo, benchmark, and test suite |
| [`SPEC.md`](SPEC.md) | Original project specification |

## Licences and AI use

Code is licensed under [Apache 2.0](LICENSES/Apache-2.0.txt). Documentation is licensed under [CC BY 4.0](LICENSES/CC-BY-4.0.txt). OpenAI Codex implemented the prototype, wrote its tests and documentation, and verified it using local Python and Docker tools.
