<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Person-verifiable health twin

A command-line prototype of patient-controlled access to a health twin. A patient encrypts synthetic observations before uploading them, grants access to a network-isolated Docker session, approves results before export, and verifies deletion against a signed receipt and a witnessed log. The call for proposals URL was absent from the supplied [specification](SPEC.md).

## Run it

You need a local Linux-container Docker engine, Docker Compose v2, uv, and GNU Make for the Make targets. The benchmark and demo use synthetic observations, disposable Docker resources, and loopback ports 8001–8004. Run one at a time.

```sh
uv sync --locked
make test
make demo
make bench
```

In PowerShell, you can run the same targets directly through uv.

```powershell
uv run pytest
uv run python -m sim.demo
uv run python -m bench.run_bench
```

The demo prints the final copy states, including the exposed export that remains after the DUE is erased. The benchmark reports what happened in each case. A reported `MISSED` is a benchmark finding.

## Operate the prototype manually

1. Set `TWIN_WITNESS_PASSPHRASE` to a passphrase you can provide again on restart. Run `docker compose -p twin -f due/docker/compose.yml up --build -d` and `docker build -t twin-analysis:prototype -f due/docker/analysis.Dockerfile .`.
2. Run `uv run twin init` and keep the displayed person key ID. The client prompts for a passphrase unless `TWIN_PASSPHRASE` is already set.
3. Run `uv run python -m sim.gen_synthetic observations.json` and `uv run twin ingest observations.json --source synthetic`.
4. Inspect the analysis image via `docker image inspect twin-analysis:prototype --format '{{.Id}}'`. Put the trusted image ID, with its `sha256:` prefix removed, in a JSON array in `reference_measurements.json` in the patient state directory.
5. Run `uv run due open`, then `uv run due lock --person <person-key-id>`. The lock command prints the request and instance IDs. Run `uv run twin grant <request-id>` to authorize the request. By default the request covers all available records and lasts up to seven days.
6. Use `uv run due status` to see the lease and pending exports. Only approve an export you intend to retain via `uv run twin approve-export <export-id>`. `uv run twin refuse-export <export-id>` refuses it.
7. Run `uv run twin delete --grant <grant-id>`, then `uv run twin status` and `uv run twin verify-log`. Use `uv run twin shred --record <record-id>` to destroy the patient-controlled wrapping for an ingested record.

`TWIN_HOME` and `DUE_HOME` override the default state directories `~/.twin` and `~/.due`. The default export directory is `exports` inside `DUE_HOME`. When using a different Compose project name, set `DUE_SERVICE_NETWORK` to its default network name. `docker compose -p twin -f due/docker/compose.yml stop` stops the manual service stack and preserves its SQLite volumes.

## Threat model

Use synthetic data only. Attestation is simulated with a trusted local Docker image ID and an observed package-list hash. The services have no authentication and are intended for a local prototype. The design assumes a trusted patient client, DUE controller, Docker engine, and witness. A malicious analyst or machine administrator can bypass controls. See [Threat model](docs/THREAT_MODEL.md) and [Implementation decisions](docs/DECISIONS.md).

## AI use and licences

OpenAI Codex implemented the prototype, wrote its tests and documentation, and used the local Python and Docker tools to verify it. Code is [Apache 2.0](LICENSES/Apache-2.0.txt). Documentation is [CC BY 4.0](LICENSES/CC-BY-4.0.txt).
