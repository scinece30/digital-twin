# SPDX-License-Identifier: Apache-2.0
"""An independent witness pins its last verified head in SQLite."""
import asyncio
from contextlib import asynccontextmanager, suppress
import os

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI

from services.storage import Store
from twincore.client import API
from twincore.crypto import aead_decrypt, aead_encrypt, b64, passphrase_key, sign
from twincore.logchain import GENESIS, LOG_ID, entry_hash, extend, key_id
from twincore.models import Checkpoint, LogEntry, WitnessSignature, now


class Witness:
    def __init__(self, store, key, api):
        self.store, self.key, self.api = store, key, api

    def state(self):
        with self.store.transaction() as db:
            return db.execute("SELECT size, head, alarm FROM state WHERE id = 1").fetchone() or (0, GENESIS, None)

    def poll(self):
        size, head, alarm = self.state()
        if alarm:
            return
        try:
            advertised = self.api.call("log", "GET", "/head")
            try:
                entries = self.api.call("log", "GET", "/entries")
            except httpx.HTTPStatusError as error:
                if error.response.status_code != 500:
                    raise
                raise ValueError("Log cannot decode stored entries") from error
            # Read registration after entries so all actors in the snapshot are already registered.
            keys = self.api.call("log", "GET", "/actors")
            if len(entries) < size:
                raise ValueError("Log shrank")
            models = [LogEntry.model_validate(entry) for entry in entries]
            if extend(models[:size], keys) != (size, head):
                raise ValueError("Witnessed prefix changed")
            new_size, new_head = extend(models[size:], keys, size, head)
            advertised_size = advertised["size"]
            if advertised_size > new_size or advertised["head"] != (
                entry_hash(models[advertised_size - 1]) if advertised_size else GENESIS
            ):
                raise ValueError("Log head disagrees with its entries")
        except (ValueError, KeyError) as error:
            with self.store.transaction(write=True) as db:
                db.execute("INSERT OR REPLACE INTO state VALUES (1, ?, ?, ?)", (size, head, str(error)))
            return
        value = Checkpoint(log_id=LOG_ID, size=new_size, head=new_head, time=now())
        value.witness_sigs.append(WitnessSignature(
            wid=key_id(self.key.public_key()), sig=b64(sign(self.key, value.signing_bytes())),
        ))
        with self.store.transaction(write=True) as db:
            db.execute("INSERT OR REPLACE INTO state VALUES (1, ?, ?, NULL)", (new_size, new_head))
        self.api.register(self.key.public_key(), "witness")
        self.api.call("log", "POST", "/checkpoint", value.wire())


def witness_key(store, passphrase):
    context = b"twin/witness-signing-key/v1"
    with store.transaction(write=True) as db:
        row = db.execute("SELECT salt, nonce, ciphertext FROM identity WHERE id = 1").fetchone()
        if row:
            if not passphrase:
                raise ValueError("Set TWIN_WITNESS_PASSPHRASE to reopen the encrypted witness identity")
            salt, nonce, ciphertext = row
            value = aead_decrypt(passphrase_key(passphrase, salt), nonce, ciphertext, context)
            return Ed25519PrivateKey.from_private_bytes(value)
        key = Ed25519PrivateKey.generate()
        if passphrase:
            salt = os.urandom(16)
            nonce, ciphertext = aead_encrypt(passphrase_key(passphrase, salt), key.private_bytes_raw(), context)
            db.execute("INSERT INTO identity VALUES (1, ?, ?, ?)", (salt, nonce, ciphertext))
        return key


def create_app(path=None, key=None, api=None):
    store = Store("witness", [
        "CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, size INTEGER, head TEXT, alarm TEXT)",
        "CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY, salt BLOB, nonce BLOB, ciphertext BLOB)",
    ], path)
    key = key or witness_key(store, os.environ.get("TWIN_WITNESS_PASSPHRASE"))
    witness = Witness(store, key, api or API())

    async def run():
        while True:
            try:
                await asyncio.to_thread(witness.poll)
            except httpx.HTTPError:
                pass
            await asyncio.sleep(2)

    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(run())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(lifespan=lifespan)
    app.state.witness = witness

    @app.get("/status")
    def status():
        size, head, alarm = witness.state()
        return {"size": size, "head": head, "alarm": alarm, "pub": b64(witness.key.public_key().public_bytes_raw())}

    return app
