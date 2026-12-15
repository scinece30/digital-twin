# SPDX-License-Identifier: Apache-2.0
"""Wire-format helpers built on vetted cryptographic primitives."""
import base64
import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    return base64.b64decode(value, validate=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def aead_encrypt(key, plaintext, aad):
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key, nonce, ct, aad):
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("AES-256-GCM requires a 32-byte key and 12-byte nonce")
    return AESGCM(key).decrypt(nonce, ct, aad)


def hkdf(ikm, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(ikm)


def passphrase_key(passphrase, salt):
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase.encode())


def wrap_key(kek, key):
    return b"".join(aead_encrypt(kek, key, b"wrap"))


def unwrap_key(kek, wrapped):
    return aead_decrypt(kek, wrapped[:12], wrapped[12:], b"wrap")


def seal_to(pubkey_x25519, data):
    ephemeral = X25519PrivateKey.generate()
    public = ephemeral.public_key().public_bytes_raw()
    key = hkdf(ephemeral.exchange(pubkey_x25519), b"twin/grant/v1")
    return public + b"".join(aead_encrypt(key, data, public))


def open_sealed(privkey_x25519, sealed):
    public = sealed[:32]
    key = hkdf(privkey_x25519.exchange(X25519PublicKey.from_public_bytes(public)), b"twin/grant/v1")
    return aead_decrypt(key, sealed[32:44], sealed[44:], public)


def sign(ed25519_priv, msg):
    return ed25519_priv.sign(msg)


def verify(ed25519_pub, msg, sig):
    try:
        ed25519_pub.verify(sig, msg)
    except InvalidSignature:
        return False
    return True


def hmac_id(secret, value):
    if isinstance(value, str):
        value = value.encode()
    return hmac.new(secret, value, hashlib.sha256).hexdigest()


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
