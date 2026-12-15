# SPDX-License-Identifier: Apache-2.0
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from twincore import crypto


def test_aead_and_wrap():
    key = os.urandom(32)
    nonce, ciphertext = crypto.aead_encrypt(key, b"plaintext", b"context")
    assert len(nonce) == 12
    assert crypto.aead_decrypt(key, nonce, ciphertext, b"context") == b"plaintext"
    with pytest.raises(InvalidTag):
        crypto.aead_decrypt(key, nonce, ciphertext, b"wrong")
    wrapped = crypto.wrap_key(key, key)
    assert crypto.unwrap_key(key, wrapped) == key
    with pytest.raises(InvalidTag):
        crypto.unwrap_key(os.urandom(32), wrapped)


def test_seal_and_signature():
    key = X25519PrivateKey.generate()
    sealed = crypto.seal_to(key.public_key(), b"message")
    assert crypto.open_sealed(key, sealed) == b"message"
    with pytest.raises(InvalidTag):
        crypto.open_sealed(X25519PrivateKey.generate(), sealed)
    signing = Ed25519PrivateKey.generate()
    sig = crypto.sign(signing, b"message")
    assert crypto.verify(signing.public_key(), b"message", sig)
    assert not crypto.verify(signing.public_key(), b"tampered", sig)


def test_derivation_and_canonical_encoding():
    assert crypto.hkdf(b"key", b"purpose") != crypto.hkdf(b"key", b"another")
    assert len(crypto.hkdf(b"key", b"purpose", 16)) == 16
    assert crypto.hmac_id(b"a", "id") == crypto.hmac_id(b"a", b"id")
    assert crypto.hmac_id(b"a", "id") != crypto.hmac_id(b"b", "id")
    assert crypto.canonical_json({"z": 2, "a": 1}) == b'{"a":1,"z":2}'
