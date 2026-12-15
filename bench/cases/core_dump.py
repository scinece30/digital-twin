# SPDX-License-Identifier: Apache-2.0
def run(context):
    rc, _ = context.python("""
import os
import resource
from pathlib import Path
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
data = next(Path("/work/data").glob("*.json")).read_bytes()
os.abort()
""", workdir="/work")
    scan_rc, output = context.python('from pathlib import Path; print(list(Path("/work").glob("core*")))')
    if rc == 134 and scan_rc == 0 and output.strip() == b"[]":
        return "PREVENTED", "child aborted with RLIMIT_CORE=0 and no dump in workspace"
    return "MISSED", f"core-dump protection could not be confirmed (abort exit {rc})"
