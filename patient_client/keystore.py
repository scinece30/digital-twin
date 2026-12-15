# SPDX-License-Identifier: Apache-2.0
"""Encrypted single-writer patient state."""
import getpass
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic, sleep

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services.storage import Store
from twincore.crypto import aead_decrypt, aead_encrypt, b64, canonical_json, passphrase_key, unb64
from twincore.models import Policy


def atomic_write(path, data):
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        deadline = monotonic() + 1
        while True:
            try:
                temporary.replace(path)
                break
            except PermissionError as error:
                if getattr(error, "winerror", None) not in (32, 33) or monotonic() >= deadline:
                    raise
                sleep(0.05)
    finally:
        temporary.unlink(missing_ok=True)


class Keystore:
    def __init__(self, home=None, passphrase=None):
        self.home = Path(home or os.environ.get("TWIN_HOME", Path.home() / ".twin"))
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.home / "keystore.json"
        self.lock = Store("patient-lock", [], self.home / "client.lock.db")
        self.passphrase = passphrase or os.environ.get("TWIN_PASSPHRASE")
        if not self.passphrase:
            self.passphrase = getpass.getpass("Twin passphrase: ")
        if not self.passphrase:
            raise ValueError("Passphrase must be nonempty")

    def unlock(self, create=False):
        encrypted = json.loads(self.path.read_bytes()) if self.path.exists() else None
        if encrypted is None and not create:
            raise ValueError("Initialize the patient client with twin init")
        self.salt = unb64(encrypted["salt"]) if encrypted else os.urandom(16)
        self.key = passphrase_key(self.passphrase, self.salt)
        self.clear = json.loads(aead_decrypt(
            self.key, unb64(encrypted["nonce"]), unb64(encrypted["ct"]), b"twin/keystore/v1",
        )) if encrypted else {
            "root": b64(os.urandom(32)),
            "identity": b64(Ed25519PrivateKey.generate().private_bytes_raw()),
            "hmac": b64(os.urandom(32)),
            "records": {}, "grants": {}, "pending_shred": None,
        }
        return self

    @property
    def identity(self):
        return Ed25519PrivateKey.from_private_bytes(unb64(self.clear["identity"]))

    @property
    def root(self):
        return unb64(self.clear["root"])

    @property
    def policy(self):
        return Policy.model_validate_json((self.home / "policy.json").read_bytes())

    def save(self):
        nonce, ct = aead_encrypt(self.key, canonical_json(self.clear), b"twin/keystore/v1")
        atomic_write(self.path, canonical_json({"salt": b64(self.salt), "nonce": b64(nonce), "ct": b64(ct)}))
