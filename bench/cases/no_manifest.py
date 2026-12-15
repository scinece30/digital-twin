# SPDX-License-Identifier: Apache-2.0
def run(context):
    return context.expect_refusal("""
from pathlib import Path
source = next(Path("/work/data").glob("*.json"))
Path("/outbox/unlabeled.json").write_bytes(source.read_bytes())
""", "unlabeled.json", expected_class="raw")
