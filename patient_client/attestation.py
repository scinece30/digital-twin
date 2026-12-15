# SPDX-License-Identifier: Apache-2.0
"""Verify Google Confidential Space evidence locally before sealing a grant."""
import base64
import json
import re
from datetime import timedelta
from secrets import token_hex

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import Field

from twincore.attestation import AUDIENCE, MAX_AGE, WORKLOAD_COMMAND, binding
from twincore.crypto import digest
from twincore.models import AttestationChallenge, AttestationEvidence, Hash, Message, now

ISSUER = "https://confidentialcomputing.googleapis.com"
JWKS = "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"
HARDWARE = "GCP_INTEL_TDX"
WORKLOAD_ENV = {"DUE_PERSON", "DUE_IMAGE", "TWIN_HOST_URL", "TWIN_LOG_URL", "TWIN_RELAY_URL"}


class HardwarePolicy(Message):
    image_digest: Hash
    project_number: str = Field(pattern=r"^[0-9]+$")
    service_account: str = Field(min_length=1)


def decode(segment):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise ValueError("Invalid attestation token encoding")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def object_json(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate attestation token field")
        return result

    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Expected an attestation token object")
    return value


def fetch_keys():
    with httpx.Client(timeout=8, trust_env=False, follow_redirects=False) as http:
        response = http.get(JWKS)
        response.raise_for_status()
        return response.json()["keys"]


def verify_token(token, keys, policy, challenge, request, lock, at):
    try:
        header, payload, signature = token.split(".")
        metadata = object_json(decode(header))
        if metadata.get("alg") != "RS256" or "crit" in metadata or not isinstance(metadata.get("kid"), str):
            raise ValueError("Unsupported attestation token signature")
        candidates = [key for key in keys if key.get("kid") == metadata["kid"]]
        if len(candidates) != 1:
            raise ValueError("Unknown or ambiguous Google signing key")
        key = candidates[0]
        if key.get("kty") != "RSA" or key.get("alg", "RS256") != "RS256" or key.get("use", "sig") != "sig":
            raise ValueError("Invalid Google signing key")
        public = rsa.RSAPublicNumbers(
            int.from_bytes(decode(key["e"]), "big"), int.from_bytes(decode(key["n"]), "big"),
        ).public_key()
        if public.key_size < 2048:
            raise ValueError("Google signing key is too small")
        public.verify(decode(signature), f"{header}.{payload}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        claims = object_json(decode(payload))
        issued, expiry = claims["iat"], claims["exp"]
        first_valid = claims.get("nbf", issued)
        timestamp = at.timestamp()
        if (
            any(type(value) is not int for value in (issued, expiry, first_valid))
            or at >= challenge.expires_at or not issued <= timestamp < expiry
            or first_valid > timestamp or timestamp - issued > MAX_AGE
        ):
            raise ValueError("Attestation or challenge is outside its freshness window")
        subs = claims["submods"]
        container = subs["container"]
        expected = binding(challenge, request, lock)
        accounts = claims["google_service_accounts"]
        environments = (container.get("env", {}), container.get("env_override", {}))
        if (
            claims["iss"] != ISSUER or claims["aud"] != AUDIENCE
            or claims["eat_nonce"] not in (expected, [expected])
            or claims["swname"] != "CONFIDENTIAL_SPACE" or claims["hwmodel"] != HARDWARE
            or claims["dbgstat"] != "disabled-since-boot" or claims["secboot"] is not True
            or "LATEST" not in subs["confidential_space.support_attributes"]
            or subs["gce"]["project_number"] != policy.project_number
            or not isinstance(accounts, list) or policy.service_account not in accounts
            or container["image_digest"] != f"sha256:{policy.image_digest}" or lock.image_digest != policy.image_digest
            or container["args"] != WORKLOAD_COMMAND
            or container.get("cmd_override") or container.get("restart_policy", "Never") != "Never"
            or any(not isinstance(value, dict) or set(value) - WORKLOAD_ENV for value in environments)
        ):
            raise ValueError("Attestation claims do not satisfy the device policy")
        return min(challenge.expires_at.timestamp(), expiry, issued + MAX_AGE)
    except (InvalidSignature, KeyError, TypeError, AttributeError) as error:
        raise ValueError("Invalid hardware attestation") from error


def hardware_policy(store):
    saved = store.clear.get("hardware_policy")
    return HardwarePolicy.model_validate(saved) if saved is not None else None


def issue_challenge(store, api, request):
    if hardware_policy(store) is None:
        raise ValueError("Set the hardware policy on this device first")
    if request.request_id in store.clear["grants"] and not store.clear["grants"][request.request_id].get("unsent"):
        raise ValueError("This request already has a released grant")
    challenge = AttestationChallenge(
        request_id=request.request_id, instance_id=request.instance_id, nonce=token_hex(32),
        expires_at=now() + timedelta(seconds=MAX_AGE),
    ).signed(store.identity)
    store.clear.setdefault("attestation_challenges", {})[request.request_id] = challenge.wire()
    store.save()
    api.send(f"due-{request.instance_id}", "attest-challenge", challenge.wire())
    return challenge


def verify_hardware(store, request, lock, inbox):
    saved = store.clear.get("attestation_challenges", {}).get(request.request_id)
    if saved is None:
        raise ValueError("Request a hardware attestation challenge on this device")
    challenge = AttestationChallenge.model_validate(saved)
    if challenge.instance_id != lock.instance_id or not challenge.valid(store.identity.public_key()):
        raise ValueError("Challenge does not match the grant instance")
    for item in reversed(inbox):
        if item["kind"] != "attest-evidence":
            continue
        received = AttestationEvidence.model_validate(item["body"])
        if (received.request_id, received.instance_id, received.nonce) != (
            request.request_id, lock.instance_id, challenge.nonce,
        ):
            continue
        expiry = verify_token(received.token, fetch_keys(), hardware_policy(store), challenge, request, lock, now())
        return {"provider": "google-confidential-space", "token_sha256": digest(received.token.encode()),
                "challenge_nonce": challenge.nonce, "verified_at": now().isoformat(), "valid_until": expiry}
    raise ValueError("No matching hardware evidence has arrived")
