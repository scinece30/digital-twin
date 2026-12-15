# SPDX-License-Identifier: Apache-2.0
import base64
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from patient_client.attestation import HardwarePolicy, ISSUER, verify_token
from twincore.attestation import AUDIENCE, WORKLOAD_COMMAND, binding
from twincore.crypto import canonical_json
from twincore.models import AccessRequest, AttestationChallenge, LockStatement, now


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def test_attestation_checks_signature_freshness_measurement_and_key_binding():
    at = now()
    request = AccessRequest(request_id="a"*64, instance_id="b"*64, data_user_id="c"*64,
                            purpose_duo=[], record_scope=[], duration_days=1)
    challenge = AttestationChallenge(request_id=request.request_id, instance_id=request.instance_id,
                                    nonce="d"*64, expires_at=at + timedelta(minutes=5))
    lock = LockStatement(instance_id=request.instance_id, image_digest="e"*64, packages_hash="f"*64,
                         epk_pub="grant-key", ik_pub="log-key", time=at)
    policy = HardwarePolicy(image_digest=lock.image_digest, project_number="123", service_account="workload@example.test")
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = signing.public_key().public_numbers()
    keys = [{"kid": "test", "kty": "RSA", "e": encoded(numbers.e.to_bytes(3)).decode(),
             "n": encoded(numbers.n.to_bytes(256)).decode()}]
    claims = {
        "iss": ISSUER, "aud": AUDIENCE, "eat_nonce": [binding(challenge, request, lock)],
        "iat": int(at.timestamp()), "exp": int(at.timestamp()) + 600,
        "swname": "CONFIDENTIAL_SPACE", "hwmodel": "GCP_INTEL_TDX",
        "dbgstat": "disabled-since-boot", "secboot": True, "google_service_accounts": [policy.service_account],
        "submods": {"confidential_space.support_attributes": ["LATEST"], "gce": {"project_number": "123"},
                    "container": {"image_digest": f"sha256:{lock.image_digest}", "args": WORKLOAD_COMMAND}},
    }

    def token(**changes):
        body = encoded(canonical_json({"alg": "RS256", "kid": "test"})) + b"." + encoded(canonical_json({**claims, **changes}))
        return (body + b"." + encoded(signing.sign(body, padding.PKCS1v15(), hashes.SHA256()))).decode()

    verify_token(token(), keys, policy, challenge, request, lock, at)
    for changed in ({"dbgstat": "enabled"}, {"hwmodel": "GCP_SHIELDED_VM"}, {"aud": "wrong"},
                    {"iat": int(at.timestamp()) - 301}, {"eat_nonce": "replayed"}):
        with pytest.raises(ValueError):
            verify_token(token(**changed), keys, policy, challenge, request, lock, at)
    with pytest.raises(ValueError):
        verify_token(token(), keys, policy, challenge, request, lock.model_copy(update={"epk_pub": "different"}), at)
    with pytest.raises(ValueError):
        verify_token(token(), keys, policy.model_copy(update={"image_digest": "0"*64}), challenge, request, lock, at)
    with pytest.raises(ValueError):
        verify_token(token() + "A", keys, policy, challenge, request, lock, at)
