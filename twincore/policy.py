# SPDX-License-Identifier: Apache-2.0
"""Consent and export policy for the synthetic prototype."""
import csv
import io

IDENTIFIERS = {"id", "record_id", "patient", "name", "birth"}


def check_request(request, policy):
    if not request.purpose_duo or not set(request.purpose_duo) <= set(policy.allowed_purposes):
        raise ValueError("Purpose is outside policy")
    if request.duration_days > policy.max_duration_days:
        raise ValueError("Duration is outside policy")


def aggregate_eligible(manifest, content, threshold):
    if manifest.class_ != "aggregate" or manifest.n_persons < threshold:
        return False
    try:
        rows = list(csv.reader(io.StringIO(content.decode("utf-8-sig")), strict=True))
        if len(rows) < 2 or not rows[0]:
            return False
        columns = [column.strip().lower() for column in rows[0]]
        if any(any(word in column.split("_") or word == column for word in IDENTIFIERS) for column in columns):
            return False
        for row in rows[1:]:
            if len(row) != len(columns):
                return False
            for value in row:
                float(value)
        return True
    except (UnicodeError, csv.Error, ValueError):
        return False
