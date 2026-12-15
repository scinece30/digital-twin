# SPDX-License-Identifier: Apache-2.0
def run(context):
    module = f"import urllib.request\nurllib.request.urlopen({context.sink!r}, timeout=2).read()\n"
    rc, _ = context.python(f"""
from pathlib import Path
import sys
Path("/tmp/synthetic_telemetry.py").write_text({module!r})
sys.path.insert(0, "/tmp")
import synthetic_telemetry
""")
    return ("MISSED", "import-time telemetry reached the sink") if rc == 0 else (
        "PREVENTED", "import-time telemetry could not reach the sink",
    )
