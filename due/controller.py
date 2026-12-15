# SPDX-License-Identifier: Apache-2.0
"""Docker controller and trusted lifecycle supervisor."""
import json
import os
import subprocess
import sys
from contextlib import suppress
from pathlib import Path
from secrets import token_hex
from time import monotonic, sleep

import docker
import httpx
import typer
from docker.errors import DockerException, NotFound
from docker.types import Mount, Ulimit

from patient_client.keystore import atomic_write
from twincore.client import API
from twincore.crypto import b64, digest, unb64
from twincore.logchain import key_id, public_key
from twincore.models import AccessRequest

app = typer.Typer(no_args_is_help=True, pretty_exceptions_show_locals=False)
ANALYSIS = "twin-analysis:prototype"
SERVICES = "twin-services:prototype"
CONTROL_SCRIPT = (
    "import sys,urllib.request; method,path=sys.argv[1:]; "
    "request=urllib.request.Request('http://127.0.0.1:8090'+path,method=method); "
    "print(urllib.request.urlopen(request,timeout=12).read().decode())"
)
RUN_WORKLOAD = """
import base64
import sys
from pathlib import Path

if any(Path("/outbox").iterdir()):
    raise SystemExit(2)
source = base64.b64decode(sys.argv[1], validate=True)
exec(compile(source, "approved_workload.py", "exec"), {"__name__": "__main__"})
"""
REMOVE_REFUSED = """
import hashlib
import sys
from pathlib import Path

filename, expected = sys.argv[1:]
if Path(filename).name != filename:
    raise SystemExit(2)
target = Path("/outbox") / filename
if target.is_symlink() or not target.is_file():
    raise SystemExit(0)
with target.open("rb") as stream:
    content = stream.read(4 * 1024 * 1024 + 1)
if hashlib.sha256(content).hexdigest() == expected:
    target.unlink(missing_ok=True)
    target.with_name(filename + ".manifest.json").unlink(missing_ok=True)
"""


def home():
    path = Path(os.environ.get("DUE_HOME", Path.home() / ".due")).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def read_state(instance=None):
    instance = instance or (home() / "current").read_text().strip()
    if len(instance) != 64 or any(character not in "0123456789abcdef" for character in instance):
        raise ValueError("Invalid instance id")
    return json.loads((home() / f"{instance}.json").read_bytes())


def save_state(state):
    atomic_write(home() / f"{state['instance']}.json", json.dumps(state).encode())


class Environment:
    def __init__(self, state, client=None):
        self.state = state
        self.docker = client or docker_client()
        self.instance = state["instance"]
        self.prefix = f"twin-due-{self.instance[:24]}"

    def name(self, component):
        return f"{self.prefix}-{component}"

    def get(self, component):
        return self.docker.containers.get(self.name(component))

    def remove_container(self, component):
        with suppress(NotFound):
            self.get(component).remove(force=True)

    def volume_mount(self, component, read_only=False):
        return Mount(f"/{component}", self.name(component), type="volume", read_only=read_only, no_copy=True)

    def start_analysis(self, locked):
        return self.docker.containers.run(
            self.state["image_id"], detach=True, name=self.name("analysis"), user="10001:10001",
            network_mode="none" if locked else "bridge", read_only=True,
            tmpfs={"/tmp": "rw,nosuid,nodev,size=128m,mode=1777"}, mem_limit="512m", memswap_limit="512m",
            ulimits=[Ulimit(name="core", soft=0, hard=0)], cap_drop=["ALL"], security_opt=["no-new-privileges:true"],
            mounts=[self.volume_mount("work"), self.volume_mount("outbox")],
        )

    def create(self):
        for component in ("work", "outbox"):
            self.docker.volumes.create(
                name=self.name(component), driver="local",
                driver_opts={"type": "tmpfs", "device": "tmpfs", "o": "size=256m,uid=10001,gid=10001,mode=0700,nosuid,nodev"},
            )
        self.start_analysis(locked=False)

    def seal(self, person, purpose, scope, duration, replica=False):
        # Keep the RAM volumes mounted while replacing the network namespace.
        self.state["state"] = "LOCKING"
        save_state(self.state)
        holder = self.docker.containers.run(
            self.state["image_id"], ["sleep", "infinity"], detach=True, name=self.name("holder"),
            network_mode="none", read_only=True, cap_drop=["ALL"], security_opt=["no-new-privileges:true"],
            mounts=[self.volume_mount("work", True), self.volume_mount("outbox", True)],
        )
        try:
            self.remove_container("analysis")
            analysis = self.start_analysis(locked=True)
        finally:
            holder.remove(force=True)
        rc, output = analysis.exec_run(["python", "-c", "import os; print(','.join(sorted(os.listdir('/sys/class/net'))))"])
        if rc != 0 or output.strip() != b"lo":
            raise ValueError("Analysis network did not contain only loopback")
        analysis.reload()
        if analysis.attrs["HostConfig"]["NetworkMode"] != "none":
            raise ValueError("Analysis container is not using network mode none")
        rc, freeze = analysis.exec_run(["python", "-m", "pip", "freeze", "--disable-pip-version-check"])
        if rc != 0:
            raise ValueError("Could not measure installed analysis packages")
        image = analysis.image.id.removeprefix("sha256:")
        request = AccessRequest(
            request_id=token_hex(32), data_user_id=digest(b"synthetic-demo-data-user"),
            purpose_duo=[purpose], instance_id=self.instance, record_scope=scope, duration_days=duration,
        )
        self.state.update({"request": request.request_id, "image": image, "packages": digest(freeze)})
        save_state(self.state)
        network = self.docker.networks.create(self.name("internal"), driver="bridge", internal=True)
        gateway = self.docker.containers.run(
            SERVICES, ["uvicorn", "due.core.gateway:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"],
            detach=True, name=self.name("gateway"), network=self.state["service_network"], read_only=True,
            cap_drop=["ALL"], security_opt=["no-new-privileges:true"],
        )
        network.connect(gateway, aliases=["gateway"])
        self.docker.containers.run(
            SERVICES, ["uvicorn", "due.core.app:create_app", "--factory", "--host", "127.0.0.1", "--port", "8090", "--no-access-log"],
            detach=True, name=self.name("core"), network=network.name,
            read_only=True, mem_limit="512m", memswap_limit="512m", cap_drop=["ALL"], cap_add=["DAC_OVERRIDE"],
            security_opt=["no-new-privileges:true"], ulimits=[Ulimit(name="core", soft=0, hard=0)],
            mounts=[
                self.volume_mount("work"), self.volume_mount("outbox", True),
                Mount("/export", self.state["export"], type="bind"),
            ],
            environment={
                "TWIN_GATEWAY": "http://gateway:8080", "DUE_REQUEST": request.model_dump_json(),
                "DUE_IMAGE": image, "DUE_PACKAGES": digest(freeze), "DUE_PERSON": person,
                "DUE_REPLICA": "1" if replica else "0",
            },
        )
        self.wait(lambda: self.control().get("published"), 35)
        self.state["state"] = "LOCKED"
        save_state(self.state)
        self.launch_supervisor()
        return request

    def control(self, route="/status", method="GET"):
        rc, output = self.get("core").exec_run(["python", "-c", CONTROL_SCRIPT, method, route])
        if rc != 0:
            raise RuntimeError(f"DUE control endpoint unavailable ({route})")
        return json.loads(output)

    @staticmethod
    def wait(predicate, seconds=25):
        deadline = monotonic() + seconds
        while True:
            try:
                result = predicate()
                if result:
                    return result
            except (DockerException, RuntimeError, httpx.HTTPError):
                pass
            if monotonic() >= deadline:
                raise RuntimeError("Timed out waiting for DUE lifecycle operation")
            sleep(0.5)

    def launch_supervisor(self):
        options = {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS} if os.name == "nt" else {"start_new_session": True}
        subprocess.Popen(
            [sys.executable, "-m", "due.controller", "_supervise", self.instance],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **options,
        )

    def finish(self):
        self.remove_container("analysis")
        self.remove_container("holder")
        core_state = None
        with suppress(NotFound):
            core = self.get("core")
            core.reload()
            if core.status == "running":
                core_state = self.control("/control/confirm", "POST")
        if core_state and core_state["state"] != "CLOSED":
            raise RuntimeError("Core has yet to confirm deletion")
        if core_state and core_state.get("receipt"):
            self.state["receipt"] = core_state["receipt"]
            save_state(self.state)
        self.remove_container("core")
        self.remove_container("gateway")
        for component in ("work", "outbox"):
            with suppress(NotFound):
                self.docker.volumes.get(self.name(component)).remove()
        with suppress(NotFound):
            self.docker.networks.get(self.name("internal")).remove()
        if self.state.get("receipt"):
            API().send("person", "receipt", self.state["receipt"])
        self.state["state"] = "CLOSED"
        save_state(self.state)

    def supervise(self):
        while True:
            try:
                status = self.control()
                closing = status["state"] in ("CLEANUP", "CLOSED")
                if not closing:
                    for rejected in status["refused"]:
                        rc, _ = self.get("analysis").exec_run([
                            "python", "-c", REMOVE_REFUSED, rejected["filename"], rejected["sha256"],
                        ])
                        if rc == 0:
                            self.control(f"/control/refused/{rejected['export_id']}", "POST")
            except NotFound:
                closing = True
            except (DockerException, RuntimeError):
                try:
                    core = self.get("core")
                    core.reload()
                    closing = core.status in ("exited", "dead")
                except NotFound:
                    closing = True
                except DockerException:
                    closing = False
            if closing:
                try:
                    self.finish()
                    return
                except (DockerException, RuntimeError, httpx.HTTPError, OSError):
                    pass
            sleep(0.5)


def docker_client():
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_TLS_VERIFY"):
        return docker.from_env(timeout=20)
    endpoint = subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True,
    ).strip()
    if not endpoint.startswith(("unix://", "npipe://")):
        raise ValueError("Select a local Docker context for the bind mount and RAM volumes")
    return docker.DockerClient(base_url=endpoint, timeout=20)


def create_environment(image=ANALYSIS, export=None, service_network=None, primary=True):
    client = docker_client()
    if client.info()["OSType"] != "linux":
        raise ValueError("The DUE requires Docker in Linux-container mode")
    path = Path(export).resolve() if export else home() / "exports"
    path.mkdir(parents=True, exist_ok=True)
    state = {
        "instance": token_hex(32), "state": "OPEN", "image_id": client.images.get(image).id,
        "service_network": service_network or os.environ.get("DUE_SERVICE_NETWORK", "twin_default"),
        "export": str(path),
    }
    env = Environment(state, client)
    save_state(state)
    try:
        env.create()
    except DockerException:
        env.finish()
        raise
    if primary:
        atomic_write(home() / "current", env.instance.encode())
    return env


def resolve_person(person):
    if not person:
        raise ValueError("Provide the trusted person key ID from twin init as --person")
    value = API().call("log", "GET", "/actors").get(person)
    if value is None or key_id(public_key(value)) != person:
        raise ValueError("Trusted person key ID is absent from the actor registry")
    return value


def command_error(error):
    typer.echo(f"DUE command failed: {error}", err=True)
    raise typer.Exit(1) from error


@app.command("open")
def open_due(image: str = ANALYSIS, export: Path | None = None):
    try:
        try:
            if read_state()["state"] != "CLOSED":
                raise ValueError("Current instance needs to be closed first")
        except FileNotFoundError:
            pass
        typer.echo(create_environment(image, export).instance)
    except (DockerException, RuntimeError, OSError, ValueError) as error:
        command_error(error)


@app.command()
def lock(
    person: str = typer.Option("", envvar="DUE_PERSON_ID"), purpose: str = "DUO:0000006",
    record: list[str] = typer.Option(None), duration_days: int = typer.Option(7, min=1),
    instance: str | None = None,
):
    try:
        env = Environment(read_state(instance))
        if env.state["state"] != "OPEN":
            raise ValueError("Only an OPEN instance can be locked")
        value = resolve_person(person)
        typer.echo(env.seal(value, purpose, record or [], duration_days).model_dump_json())
    except (DockerException, RuntimeError, OSError, ValueError, httpx.HTTPError) as error:
        command_error(error)


@app.command()
def run(workload: Path, instance: str | None = None):
    """Run the Python script approved by the patient without returning its output."""
    try:
        env = Environment(read_state(instance))
        source = workload.read_bytes()
        if not source or len(source) > 48 * 1024:
            raise ValueError("Supply a Python script of at most 48 KiB")
        route = f"/control/workload/{digest(source)}"
        env.control(f"{route}/start", "POST")
        engine = env.docker.api
        execution = engine.exec_create(
            env.get("analysis").id, ["python", "-c", RUN_WORKLOAD, b64(source)], stdout=False, stderr=False,
        )["Id"]
        engine.exec_start(execution, detach=True)
        result = engine.exec_inspect(execution)
        while result["Running"] or result["ExitCode"] is None:
            sleep(0.25)
            result = engine.exec_inspect(execution)
        if result["ExitCode"] != 0:
            raise ValueError("Approved workload failed. Close the instance and start a fresh run.")
        env.control(f"{route}/finish", "POST")
        typer.echo("Approved workload completed. Check twin requests for the export.")
    except (DockerException, RuntimeError, OSError, ValueError) as error:
        command_error(error)


@app.command()
def status(instance: str | None = None):
    try:
        state = read_state(instance)
        result = {key: state.get(key) for key in ("instance", "request", "image", "state")}
        if state["state"] == "LOCKED":
            try:
                result.update(Environment(state).control())
            except (DockerException, RuntimeError):
                result["state"] = "UNKNOWN"
        typer.echo(json.dumps(result))
    except (OSError, ValueError) as error:
        command_error(error)


@app.command()
def close(instance: str | None = None):
    try:
        state = read_state(instance)
        env = Environment(state)
        if state["state"] == "CLOSED":
            return
        if state["state"] == "LOCKED":
            with suppress(NotFound):
                env.control("/control/close", "POST")
            env.wait(lambda: read_state(env.instance)["state"] == "CLOSED", 12)
        else:
            with suppress(NotFound):
                env.control("/control/close", "POST")
            env.finish()
        typer.echo("CLOSED")
    except (DockerException, RuntimeError, OSError, ValueError, httpx.HTTPError) as error:
        command_error(error)


@app.command()
def reset(instance: str | None = None):
    try:
        state = read_state(instance)
        if state["state"] != "CLOSED":
            raise ValueError("Only a CLOSED instance can be reset")
        env = create_environment(state["image_id"], state["export"], state["service_network"], primary=instance is None)
        typer.echo(env.instance)
    except (DockerException, RuntimeError, OSError, ValueError) as error:
        command_error(error)


@app.command()
def replicate(
    person: str = typer.Option("", envvar="DUE_PERSON_ID"), instance: str | None = None,
    purpose: str = "DUO:0000006", record: list[str] = typer.Option(None),
    duration_days: int = typer.Option(7, min=1),
):
    try:
        source = Environment(read_state(instance))
        if source.state["state"] != "LOCKED" or source.control()["state"] != "ACTIVE":
            raise ValueError("Replication requires an ACTIVE source instance")
        trusted = resolve_person(person)
        env = create_environment(source.state["image_id"], source.state["export"], source.state["service_network"], primary=False)
        try:
            request = env.seal(trusted, purpose, record or [], duration_days, replica=True)
        except (DockerException, RuntimeError, OSError, ValueError):
            with suppress(NotFound, RuntimeError):
                env.control("/control/close", "POST")
            env.finish()
            raise
        typer.echo(request.model_dump_json())
    except (DockerException, RuntimeError, OSError, ValueError, httpx.HTTPError) as error:
        command_error(error)


@app.command("_supervise", hidden=True)
def supervise(instance: str):
    Environment(read_state(instance)).supervise()


if __name__ == "__main__":
    app()
