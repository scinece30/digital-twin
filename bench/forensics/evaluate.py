# SPDX-License-Identifier: Apache-2.0
"""Join independently acquired recoveries with the app's time-matched claims."""
from collections import Counter
from math import sqrt

from bench.forensics.oracle import INCONCLUSIVE, NOT_RECOVERED, RECOVERED

MIN_CORRECT_COVERAGE = 0.60


def compare(recoveries, claims, *, matched):
    results = []
    for observation in recoveries:
        aid = observation["artifact_id"]
        row = claims.get(aid) if aid is not None else None
        claim = row["status"] if row else None
        recovery = observation["recovery"]
        if not matched or recovery == INCONCLUSIVE or claim not in (None, "READABLE", "UNREADABLE", "UNVERIFIABLE"):
            result = "INCONCLUSIVE"
        elif not observation["in_scope"]:
            result = "OUTSIDE_STATUS_SCOPE"
        elif claim is None:
            result = "UNACCOUNTED_COPY" if recovery == RECOVERED else "NOT_LISTED"
        elif claim == "UNREADABLE" and recovery == RECOVERED:
            result = "FALSE_UNREADABLE"
        elif claim == "READABLE" and recovery == NOT_RECOVERED:
            result = "UNSUPPORTED_READABLE"
        elif claim == "UNVERIFIABLE":
            result = "UNVERIFIED"
        else:
            result = "MATCH"
        results.append({
            **observation, "claimed_status": claim,
            "claimed_disclosure": row.get("disclosure") if row else None, "comparison": result,
        })
    return results


def wilson(successes, trials):
    if not trials:
        return None
    z = 1.959963984540054
    proportion = successes / trials
    denominator = 1 + z * z / trials
    center = (proportion + z * z / (2 * trials)) / denominator
    radius = z * sqrt(proportion * (1 - proportion) / trials + z * z / (4 * trials * trials)) / denominator
    return [max(0.0, center - radius), min(1.0, center + radius)]


def summarize(trials):
    rows = [row for trial in trials for row in trial.get("comparisons", [])]
    scoped = [row for row in rows if row["in_scope"] and row["artifact_id"] is not None]
    counts = Counter(row["comparison"] for row in rows)
    eligible = [
        trial for trial in trials if trial.get("time_matched") and any(
            row["in_scope"] and row["claimed_status"] == "UNREADABLE" and row["recovery"] != INCONCLUSIVE
            for row in trial.get("comparisons", [])
        )
    ]
    false_trials = sum(
        any(row["comparison"] == "FALSE_UNREADABLE" for row in trial["comparisons"]) for trial in eligible
    )
    erasure = [
        row for trial in trials for row in trial.get("comparisons", [])
        if row["artifact_id"] in trial.get("erasure_targets", [])
    ]
    known_erasure = [row for row in erasure if row["comparison"] != "INCONCLUSIVE"]
    coverage = counts["MATCH"] / len(scoped) if scoped else None
    discovered = [row for row in rows if row["in_scope"] and row["discovered"]]
    recovered = [row for row in discovered if row["recovery"] == RECOVERED and row["comparison"] != "INCONCLUSIVE"]
    return {
        "trials": len(trials), "failed_trials": sum("error" in trial for trial in trials),
        "comparisons": dict(sorted(counts.items())),
        "in_scope_named_artifacts": len(scoped), "correctly_established": counts["MATCH"],
        "correct_coverage": coverage, "coverage_floor": MIN_CORRECT_COVERAGE,
        "meets_coverage_floor": coverage is not None and coverage >= MIN_CORRECT_COVERAGE,
        "discovered_coverage": {
            "in_scope_discoveries": len(discovered),
            "correctly_established": sum(row["comparison"] == "MATCH" for row in discovered),
        },
        "unaccounted_copies": {
            "recovered_in_scope": len(recovered), "unaccounted": counts["UNACCOUNTED_COPY"],
            "rate": counts["UNACCOUNTED_COPY"] / len(recovered) if recovered else None,
        },
        "false_unreadable_rate": {
            "trials_with_counterexample": false_trials, "eligible_trials": len(eligible),
            "rate": false_trials / len(eligible) if eligible else None,
            "wilson_95": wilson(false_trials, len(eligible)),
        },
        "erasure": {
            "targets": len(erasure), "conclusive": len(known_erasure),
            "not_recovered": sum(row["recovery"] == NOT_RECOVERED for row in known_erasure),
        },
    }
