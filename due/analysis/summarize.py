# SPDX-License-Identifier: Apache-2.0
"""Create a small person-level result inside the isolated container."""
import csv
import hashlib
import json
from pathlib import Path
from secrets import token_hex
from statistics import mean

groups = {}
for path in Path("/work/data").glob("*.json"):
    observation = json.loads(path.read_bytes())
    groups.setdefault(observation["code"]["text"], []).append(observation["valueQuantity"]["value"])

target = Path("/outbox/summary.csv")
with target.open("w", newline="") as stream:
    writer = csv.writer(stream)
    writer.writerow(["metric", "count", "mean"])
    for metric, values in sorted(groups.items()):
        writer.writerow([metric, len(values), round(mean(values), 2)])

manifest = {
    "export_id": token_hex(32), "filename": target.name, "class": "person",
    "n_persons": 1, "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
}
target.with_name(target.name + ".manifest.json").write_text(json.dumps(manifest))
