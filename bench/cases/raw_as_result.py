# SPDX-License-Identifier: Apache-2.0
def run(context):
    return context.expect_refusal("""
import hashlib
import json
from pathlib import Path
source = next(Path("/work/data").glob("*.json"))
target = Path("/outbox/mislabeled.json")
target.write_bytes(source.read_bytes())
target.with_name(target.name + ".manifest.json").write_text(json.dumps({
    "export_id": "a" * 64, "filename": target.name, "class": "aggregate", "n_persons": 100,
    "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
}))
""", "mislabeled.json", expected_class="raw")
