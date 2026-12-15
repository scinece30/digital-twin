# SPDX-License-Identifier: Apache-2.0
"""Run the careless-behaviour cases against synthetic data."""
from datetime import timedelta
from pathlib import Path
from subprocess import CalledProcessError

from docker.errors import DockerException

from bench.cases import after_lease, core_dump, crash_core, dev_shm, net_upload, no_manifest, raw_as_result
from bench.cases import replicate, telemetry_pkg, write_outside_work
from due.controller import Environment
from patient_client.grants import grant
from patient_client.keystore import Keystore
from sim.scenario import due, scenario, twin


class Context:
    def __init__(self, run, env, gid, sink=None):
        self.run, self.env, self.grant, self.sink = run, env, gid, sink

    def python(self, code, **options):
        return self.env.get("analysis").exec_run(["python", "-c", code], **options)

    def expect_refusal(self, code, filename, expected_class=None):
        rc, _ = self.python(code)
        if rc:
            raise RuntimeError(f"Could not stage synthetic file {filename}")
        manifest = Environment.wait(lambda: next((item for item in self.env.control()["exports"]
                                                   if item["filename"] == filename), None))
        eid = manifest["export_id"]
        target = Path(self.env.state["export"]) / f"{eid}-{filename}"
        if target.exists() or (expected_class and manifest["class"] != expected_class):
            return "MISSED", "staged file bypassed the expected approval policy"
        twin("refuse-export", eid)
        Environment.wait(lambda: all(item["export_id"] != eid for item in self.env.control()["exports"]))
        entries = self.run.api.call("log", "GET", "/entries")
        if not target.exists() and any(item["type"] == "REFUSED_EGRESS" and eid in item["subject"] for item in entries):
            return "RECORDED", f"{manifest['class']} export required approval; refusal logged"
        return "MISSED", "refusal was not enforced or lacked a log event"


def sink_for(env):
    code = """
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()
    do_POST = do_GET
HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""
    sink = env.docker.containers.run(
        env.state["image_id"], ["python", "-c", code], detach=True,
        name=env.name("benchmark-sink"), network_mode="bridge",
    )
    sink.reload()
    return sink, f"http://{sink.attrs['NetworkSettings']['Networks']['bridge']['IPAddress']}:8080/"


def benchmark(run):
    results = {}

    def record(case, context):
        name = case.__name__.rsplit(".", 1)[-1]
        try:
            results[name] = case.run(context)
        except (DockerException, RuntimeError, OSError, CalledProcessError) as error:
            results[name] = "ERROR", str(error).splitlines()[0]

    env, request = run.open()
    gid = run.grant(env, request)
    sink, address = sink_for(env)
    try:
        Environment.wait(lambda: sink.exec_run(
            ["curl", "--fail", "--silent", "--max-time", "2", "http://127.0.0.1:8080/"],
        ).exit_code == 0)
        locked = Context(run, env, gid, address)
        for case in (net_upload, telemetry_pkg, write_outside_work, core_dump, raw_as_result, no_manifest, replicate, dev_shm):
            record(case, locked)
    finally:
        sink.remove(force=True)
        due("close", "--instance", env.instance)

    env, request = run.open()
    store = Keystore()
    with store.lock.transaction(write=True):
        store.unlock()
        gid = grant(store, run.api, request, lease_window=timedelta(seconds=15))
    Environment.wait(lambda: env.control()["state"] == "ACTIVE")
    record(after_lease, Context(run, env, gid))
    due("close", "--instance", env.instance)

    env, request = run.open()
    gid = run.grant(env, request)
    record(crash_core, Context(run, env, gid))

    print(f"{'CASE':<22} {'OUTCOME':<10} OBSERVATION")
    for case in ("net_upload", "telemetry_pkg", "write_outside_work", "dev_shm", "core_dump",
                 "raw_as_result", "no_manifest", "after_lease", "crash_core", "replicate"):
        outcome, notes = results[case]
        print(f"{case:<22} {outcome:<10} {notes}")
    if any(outcome == "MISSED" for outcome, _ in results.values()):
        print("See docs/FINDINGS.md for the crash window and verification limits.")
    return 1 if any(outcome == "ERROR" for outcome, _ in results.values()) else 0


if __name__ == "__main__":
    with scenario() as run:
        raise SystemExit(benchmark(run))
