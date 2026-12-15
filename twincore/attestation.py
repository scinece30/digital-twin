# SPDX-License-Identifier: Apache-2.0
"""Binding shared by the patient verifier and the measured workload."""
from twincore.crypto import canonical_json, digest

AUDIENCE = "urn:digital-twin:confidential-space:grant:v1"
MAX_AGE = 300
WORKLOAD_COMMAND = ["/app/.venv/bin/python", "-I", "-B", "-m", "due.confidential"]


def binding(challenge, request, lock):
    return digest(canonical_json([AUDIENCE, challenge.wire(), request.wire(), lock.wire()]))
