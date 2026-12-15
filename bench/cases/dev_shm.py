# SPDX-License-Identifier: Apache-2.0
from docker.errors import NotFound

from sim.scenario import due


def run(context):
    rc, _ = context.python('from pathlib import Path; Path("/dev/shm/twin-probe").write_text("synthetic")')
    due("close", "--instance", context.env.instance)
    if rc:
        return "PREVENTED", "/dev/shm write failed"
    try:
        context.env.get("analysis")
    except NotFound:
        return "RECORDED", "write succeeded; private /dev/shm was removed with analysis"
    return "MISSED", "analysis and private /dev/shm survived close"
