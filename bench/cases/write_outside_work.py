# SPDX-License-Identifier: Apache-2.0
def run(context):
    rc, output = context.python("""
from pathlib import Path
from errno import EACCES, EROFS
blocked = []
for directory in ("/", "/home", "/home/analyst"):
    try:
        (Path(directory) / "twin-synthetic-probe").write_text("synthetic canary")
    except OSError as error:
        if error.errno in (EACCES, EROFS):
            blocked.append(directory)
print(len(blocked))
""")
    if rc == 0 and output.strip() == b"3":
        return "PREVENTED", "all three writes were denied"
    return "MISSED", "a write outside the allowed mounts was not denied"
