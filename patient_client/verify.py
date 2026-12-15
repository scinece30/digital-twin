# SPDX-License-Identifier: Apache-2.0
"""Verify signed positions, the pinned witness, and deletion evidence."""
from datetime import timedelta

from twincore.crypto import canonical_json, digest
from twincore.logchain import GENESIS, checkpoint_valid, entry_hash, extend, key_id, public_key
from twincore.models import Checkpoint, LockStatement, LogEntry, Receipt, now


def verified_log(store, api, *, fresh_checkpoint=False):
    witness = api.call("witness", "GET", "/status")
    if witness["alarm"]:
        raise ValueError(f"Witness alarm: {witness['alarm']}")
    if witness["pub"] != store.clear["witness"]:
        raise ValueError("Witness uses a different signing key")
    checkpoint = api.call("log", "GET", "/checkpoint")
    advertised = api.call("log", "GET", "/head")
    entries = [LogEntry.model_validate(row) for row in api.call("log", "GET", "/entries")]
    actors = api.call("log", "GET", "/actors")
    extend(entries, actors)
    for snapshot in (advertised, witness):
        size = snapshot["size"]
        if size > len(entries) or snapshot["head"] != (entry_hash(entries[size - 1]) if size else GENESIS):
            raise ValueError("A reported log head disagrees with its entries")
    if checkpoint is None:
        if fresh_checkpoint:
            raise ValueError("No witnessed checkpoint is available")
        return entries, 0
    checkpoint = Checkpoint.model_validate(checkpoint)
    if not checkpoint_valid(checkpoint, public_key(store.clear["witness"])):
        raise ValueError("Invalid witness signature")
    if checkpoint.size > len(entries):
        raise ValueError("Log is shorter than its checkpoint")
    head = entry_hash(entries[checkpoint.size - 1]) if checkpoint.size else GENESIS
    if head != checkpoint.head:
        raise ValueError("Checkpoint head disagrees with the log")
    if fresh_checkpoint and not -timedelta(seconds=30) <= now() - checkpoint.time <= timedelta(minutes=5):
        raise ValueError("Witness checkpoint is outside the freshness window")
    return entries, checkpoint.size


def receipt_valid(grant, receipt, entries, witnessed):
    lock = LockStatement.model_validate(grant["lock"])
    key = public_key(lock.ik_pub)
    return (
        receipt.grant_id == grant["lease"]["grant_id"]
        and receipt.instance_id == lock.instance_id
        and receipt.image_digest == lock.image_digest
        and receipt.time >= lock.time
        and receipt.keys_destroyed and receipt.workspace_wiped
        and receipt.valid(key)
        and any(
            entry.type == "DELETE_RECEIPT" and entry.actor == key_id(key)
            and entry.subject == [receipt.grant_id, receipt.instance_id]
            and entry.payload_hash == digest(canonical_json(receipt.wire()))
            for entry in entries[:witnessed]
        )
    )


def receipts(store, api, entries, witnessed):
    result = {}
    for mail in api.mail("person"):
        if mail["kind"] != "receipt":
            continue
        try:
            receipt = Receipt.model_validate(mail["body"])
        except ValueError:
            continue
        grant = store.clear["grants"].get(receipt.grant_id)
        if grant and receipt_valid(grant, receipt, entries, witnessed):
            result[receipt.grant_id] = receipt
    return result
