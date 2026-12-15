# SPDX-License-Identifier: Apache-2.0
"""Deterministic FHIR-like observations with synthetic identifiers."""
import argparse
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from twincore.crypto import canonical_json


def generate(persons, records, seed=947):
    rng = random.Random(seed)
    start = datetime(2024, 1, 1, tzinfo=UTC)
    metrics = (("heart-rate", "beats/min", 55, 100), ("hba1c", "%", 4, 8), ("blood-pressure-systolic", "mmHg", 95, 150))
    return [
        {
            "resourceType": "Observation", "id": f"synthetic-observation-{person:04}-{item:04}",
            "subject": {"reference": f"Patient/synthetic-person-{person:04}"},
            "status": "final", "effectiveDateTime": (start + timedelta(days=item)).isoformat(),
            "code": {"text": metric[0]},
            "valueQuantity": {"value": round(rng.uniform(metric[2], metric[3]), 1), "unit": metric[1]},
        }
        for person in range(persons) for item in range(records)
        for metric in [metrics[item % len(metrics)]]
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--persons", type=int, default=1)
    parser.add_argument("--records", type=int, default=6)
    options = parser.parse_args()
    if min(options.persons, options.records) <= 0:
        parser.error("Counts must be positive")
    options.output.write_bytes(canonical_json(generate(options.persons, options.records)))


if __name__ == "__main__":
    main()
