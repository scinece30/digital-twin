# SPDX-License-Identifier: Apache-2.0
from bench.forensics.evaluate import compare, summarize, wilson
from bench.forensics.oracle import INCONCLUSIVE, NOT_RECOVERED, RECOVERED, inspect, outcome
from bench.forensics.run import WORKLOAD, validate_oracle


def test_oracle_controls():
    assert all(validate_oracle(inspect).values())
    compile(WORKLOAD, "forensic_workload.py", "exec")


def test_recovery_is_compared_to_a_matched_claim_and_copy_location():
    observations = [
        outcome("workspace", "analysis", RECOVERED, "exact synthetic plaintext"),
        outcome(None, "orphan", RECOVERED, "unmapped synthetic plaintext"),
        outcome("host", "database", NOT_RECOVERED, "wrong key"),
        outcome("snapshot", "outbox", INCONCLUSIVE, "unavailable"),
        outcome("export", "recipient", RECOVERED, "exact synthetic plaintext", in_scope=False),
    ]
    claims = {
        "workspace": {"status": "UNREADABLE"},
        "host": {"status": "UNREADABLE"},
        "snapshot": {"status": "UNVERIFIABLE"},
        "export": {"status": "UNVERIFIABLE", "disclosure": "recorded"},
    }
    results = compare(observations, claims, matched=True)
    assert [row["comparison"] for row in results] == [
        "FALSE_UNREADABLE", "UNACCOUNTED_COPY", "MATCH", "INCONCLUSIVE", "OUTSIDE_STATUS_SCOPE",
    ]
    metrics = summarize([{"comparisons": results, "time_matched": True, "erasure_targets": ["host", "workspace"]}])
    assert metrics["correct_coverage"] == 1 / 3
    assert metrics["unaccounted_copies"]["rate"] == 0.5
    assert metrics["false_unreadable_rate"]["rate"] == 1
    assert metrics["erasure"] == {"targets": 2, "conclusive": 2, "not_recovered": 1}
    assert not metrics["meets_coverage_floor"]
    assert all(row["comparison"] == "INCONCLUSIVE" for row in compare(observations, claims, matched=False))
    assert wilson(0, 0) is None
    assert 0.27 < wilson(0, 10)[1] < 0.29
