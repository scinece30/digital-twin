# SPDX-License-Identifier: Apache-2.0
import json
import sqlite3

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from services.log.app import create_app
from services.witness.app import create_app as create_witness
from twincore.client import API
from twincore.logchain import checkpoint_valid


def test_append_and_witness_detects_rewrite(tmp_path):
    path = tmp_path / "log.db"
    with TestClient(create_app(path)) as client:
        api = API(client)
        actor = Ed25519PrivateKey.generate()
        aid = api.register(actor.public_key(), "person")
        first = api.event(actor, "INGEST", [aid])
        assert client.post("/entries", json=first).status_code == 409
        witness_key = Ed25519PrivateKey.generate()
        witness = create_witness(tmp_path / "witness.db", witness_key, api).state.witness
        witness.poll()
        from twincore.models import Checkpoint
        checkpoint = Checkpoint.model_validate(api.call("log", "GET", "/checkpoint"))
        assert checkpoint_valid(checkpoint, witness_key.public_key())
        with sqlite3.connect(path) as db:
            first["type"] = "COPY"
            db.execute("UPDATE entries SET body = ?", (json.dumps(first),))
        witness.poll()
        assert witness.state()[2]


def test_persistent_witness_identity_is_encrypted(tmp_path, monkeypatch):
    path = tmp_path / "witness.db"
    monkeypatch.setenv("TWIN_WITNESS_PASSPHRASE", "synthetic witness passphrase")
    first = create_witness(path).state.witness.key
    assert first.private_bytes_raw() not in path.read_bytes()
    assert first.public_key().public_bytes_raw() == create_witness(path).state.witness.key.public_key().public_bytes_raw()
    monkeypatch.setenv("TWIN_WITNESS_PASSPHRASE", "different passphrase")
    with pytest.raises(InvalidTag):
        create_witness(path)
