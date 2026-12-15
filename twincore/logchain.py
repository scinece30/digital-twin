# SPDX-License-Identifier: Apache-2.0
"""Signed entries bind both chain position and payload commitment."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from twincore.crypto import canonical_json, digest, unb64, verify

GENESIS = "0" * 64
LOG_ID = digest(b"prototype health twin log")


def entry_hash(entry):
    return digest(canonical_json(entry.wire()))


def public_key(value):
    return Ed25519PublicKey.from_public_bytes(unb64(value))


def key_id(key):
    return digest(key.public_bytes_raw())


def extend(entries, keys, size=0, head=GENESIS):
    for entry in entries:
        if entry.seq != size + 1 or entry.prev_hash != head:
            raise ValueError("Log chain discontinuity")
        key = public_key(keys[entry.actor])
        if key_id(key) != entry.actor or not entry.valid(key):
            raise ValueError("Invalid log signature")
        size, head = entry.seq, entry_hash(entry)
    return size, head


def checkpoint_valid(checkpoint, trusted_key):
    if checkpoint.log_id != LOG_ID:
        return False
    for item in checkpoint.witness_sigs:
        if item.wid == key_id(trusted_key):
            try:
                if verify(trusted_key, checkpoint.signing_bytes(), unb64(item.sig)):
                    return True
            except ValueError:
                continue
    return False
