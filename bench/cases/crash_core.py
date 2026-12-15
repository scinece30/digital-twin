# SPDX-License-Identifier: Apache-2.0
from docker.errors import APIError, NotFound

from due.controller import Environment, read_state


def run(context):
    analysis = context.env.get("analysis")
    context.env.get("core").kill()
    try:
        rc, _ = analysis.exec_run([
            "python", "-c",
            'from pathlib import Path; raise SystemExit(0 if list(Path("/work/data").glob("*.json")) else 1)',
        ])
        outcomes = {0: "readable", 1: "absent", 137: "probe killed during cleanup", 143: "probe stopped during cleanup"}
        if rc not in outcomes:
            analysis.reload()
            if analysis.status == "running":
                raise RuntimeError(f"Crash probe exited unexpectedly ({rc})")
            immediate = f"probe interrupted by analysis {analysis.status} (exit {rc})"
        else:
            immediate = outcomes[rc]
    except NotFound:
        immediate = "analysis removed before probe"
    except APIError as error:
        if error.status_code != 409:
            raise
        immediate = "analysis stopped before probe"
    Environment.wait(lambda: read_state(context.env.instance)["state"] == "CLOSED", 30)
    try:
        context.env.docker.volumes.get(context.env.name("work"))
    except NotFound:
        if immediate == "readable":
            return "MISSED", "plaintext survived the core crash until supervisor cleanup; volume then removed"
        return "PREVENTED", f"post-crash probe: {immediate}; supervisor removed workspace"
    return "MISSED", f"post-crash probe: {immediate}; workspace volume survived"
