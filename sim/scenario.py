# SPDX-License-Identifier: Apache-2.0
"""Shared disposable Docker scenario for the demo and benchmark."""
import json
import os
import subprocess
import sys
from contextlib import contextmanager, suppress
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

from due.controller import Environment, read_state
from sim.gen_synthetic import generate
from twincore.client import API
from twincore.crypto import canonical_json

ROOT = Path(__file__).resolve().parents[1]


def command(args, capture=False):
    result = subprocess.run(
        args, cwd=ROOT, text=True, check=True, stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout.strip() if capture else None


def twin(*args, capture=True):
    return command([sys.executable, "-m", "patient_client.cli", *args], capture)


def due(*args, capture=True):
    return command([sys.executable, "-m", "due.controller", *args], capture)


class Scenario:
    def __init__(self, path, project, records=None):
        self.path, self.project = path, project
        self.api = API()
        self.compose = ["docker", "compose", "-p", project, "-f", str(ROOT / "due/docker/compose.yml")]
        self.records = generate(1, 6) if records is None else records
        self.person = None
        self.record_ids = []

    def start(self, build=True):
        command([*self.compose, "up", "--build" if build else "--no-build", "-d"])
        if build:
            command(["docker", "build", "-t", "twin-analysis:prototype", "-f", "due/docker/analysis.Dockerfile", "."])
        Environment.wait(lambda: self.api.call("witness", "GET", "/status"), 30)
        self.person = twin("init")
        if self.records:
            data = self.path / "synthetic.json"
            data.write_bytes(canonical_json(self.records))
            self.record_ids = twin("ingest", str(data), "--source", "synthetic generator").splitlines()

    def open(self, install=False, records=()):
        env = Environment(read_state(due("open")))
        if install:
            result = env.get("analysis").exec_run([
                "python", "-m", "pip", "install", "--disable-pip-version-check",
                "--no-cache-dir", "--target", "/work/packages", "humanize",
            ])
            if result.exit_code:
                raise RuntimeError("OPEN package installation failed")
        scope = [argument for rid in records for argument in ("--record", rid)]
        request = json.loads(due("lock", "--person", self.person, *scope))
        env.state = read_state(request["instance_id"])
        allowlist = Path(os.environ["TWIN_HOME"]) / "reference_measurements.json"
        allowlist.write_bytes(canonical_json([env.state["image"]]))
        assert env.control()["state"] == "LOCKED"
        return env, request["request_id"]

    def grant(self, env, request_id):
        gid = twin("grant", request_id)
        Environment.wait(lambda: env.control()["state"] == "ACTIVE")
        return gid

    def exports(self, env, count=1):
        return Environment.wait(lambda: (items if len(items := env.control()["exports"]) >= count else None))

    def service_container(self, env, service):
        return env.docker.containers.get(f"{self.project}-{service}-1")

    def wait_checkpoint(self):
        return Environment.wait(lambda: (checkpoint if (checkpoint := self.api.call("log", "GET", "/checkpoint"))
                                and checkpoint["size"] == self.api.call("log", "GET", "/head")["size"] else None))


@contextmanager
def scenario(records=None, build=True):
    project = f"twin-demo-{token_hex(4)}"
    with TemporaryDirectory(prefix="health-twin-") as directory:
        path = Path(directory)
        settings = {
            "TWIN_HOME": str(path / "person"), "DUE_HOME": str(path / "due"),
            "TWIN_PASSPHRASE": token_hex(24), "DUE_SERVICE_NETWORK": f"{project}_default",
            "TWIN_WITNESS_PASSPHRASE": token_hex(24),
            "TWIN_HOST_URL": "http://127.0.0.1:8001",
            "TWIN_LOG_URL": "http://127.0.0.1:8002",
            "TWIN_WITNESS_URL": "http://127.0.0.1:8003",
            "TWIN_RELAY_URL": "http://127.0.0.1:8004",
        }
        old = {key: os.environ.get(key) for key in settings}
        os.environ.update(settings)
        run = Scenario(path, project, records)
        try:
            run.start(build)
            yield run
        finally:
            for file in (path / "due").glob("*.json"):
                with suppress(subprocess.CalledProcessError):
                    due("close", "--instance", file.stem)
            run.api.http.close()
            with suppress(subprocess.CalledProcessError):
                command([*run.compose, "down", "--volumes", "--remove-orphans"])
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
