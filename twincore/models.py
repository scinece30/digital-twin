# SPDX-License-Identifier: Apache-2.0
"""Validated protocol messages."""
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from twincore.crypto import b64, canonical_json, sign, unb64, verify

Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
ExportClass = Literal["raw", "person", "aggregate"]
Reason = Literal["REQUEST", "LEASE_EXPIRED", "SHUTDOWN"]
Event = Literal[
    "INGEST", "COPY", "GRANT", "LOCK", "KEY_RELEASE", "HEARTBEAT", "EXPORT_REQ",
    "EXPORT_RELEASED", "REPLICA", "DELETE_REQ", "DELETE_RECEIPT", "SHRED", "LEASE",
    "REFUSED_EGRESS", "PLAN_APPROVED", "WORKSPACE_READY", "WORKLOAD_FINISHED",
    "EXPORT_APPROVED", "EXPORT_AUTHORIZED", "ATTESTATION_VERIFIED",
]


def now():
    return datetime.now(UTC)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")

    def wire(self):
        return self.model_dump(mode="json")


class Signed(Message):
    sig: str = ""

    def signing_bytes(self):
        return canonical_json(self.model_dump(mode="json", exclude={"sig"}))

    def signed(self, key):
        return self.model_copy(update={"sig": b64(sign(key, self.signing_bytes()))})

    def valid(self, key):
        try:
            return verify(key, self.signing_bytes(), unb64(self.sig))
        except ValueError:
            return False


class AAD(Message):
    type: Literal["Observation"]
    ingested_at: AwareDatetime


class Envelope(Message):
    record_id: Hash
    version: Literal[1] = 1
    source_ref: Hash
    parent_ids: list[Hash] = Field(default_factory=list)
    wrapped_dk: str | None
    nonce: str
    ciphertext: str
    aad: AAD

    def associated_data(self):
        return canonical_json(self.model_dump(mode="json", exclude={"wrapped_dk", "nonce", "ciphertext"}))


class LogEntry(Signed):
    seq: int = Field(ge=1)
    prev_hash: Hash
    time: AwareDatetime
    type: Event
    subject: list[Hash]
    actor: Hash
    payload_hash: Hash


class WitnessSignature(Message):
    wid: Hash
    sig: str


class Checkpoint(Message):
    log_id: Hash
    size: int = Field(ge=0)
    head: Hash
    time: AwareDatetime
    witness_sigs: list[WitnessSignature] = Field(default_factory=list)

    def signing_bytes(self):
        return canonical_json(self.model_dump(mode="json", exclude={"witness_sigs"}))


class AccessRequest(Message):
    request_id: Hash
    data_user_id: Hash
    purpose_duo: list[str]
    instance_id: Hash
    record_scope: list[Hash]
    duration_days: int = Field(gt=0)


class LockStatement(Signed):
    instance_id: Hash
    image_digest: Hash
    packages_hash: Hash
    epk_pub: str
    ik_pub: str
    time: AwareDatetime
    attestation: Literal["google-confidential-space"] | None = None

    def wire(self):
        return self.model_dump(mode="json", exclude_none=True)

    def signing_bytes(self):
        return canonical_json(self.model_dump(mode="json", exclude={"sig"}, exclude_none=True))


class Lease(Signed):
    grant_id: Hash
    instance_id: Hash
    not_after: AwareDatetime


class AttestationChallenge(Signed):
    request_id: Hash
    instance_id: Hash
    nonce: Hash
    expires_at: AwareDatetime


class AttestationEvidence(Message):
    request_id: Hash
    instance_id: Hash
    nonce: Hash
    token: str = Field(max_length=32768, min_length=1)


class ExportPlan(Signed):
    grant_id: Hash
    instance_id: Hash
    recipient_id: Hash
    record_ids: list[Hash] = Field(min_length=1)
    request_sha256: Hash
    workload_sha256: Hash
    filename: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    classification: ExportClass
    max_bytes: int = Field(default=4 * 1024 * 1024, gt=0, le=4 * 1024 * 1024)


class GrantMessage(Message):
    grant_id: Hash
    instance_id: Hash
    sealed_gk: str
    wrapped_dks: dict[Hash, str]
    lease: Lease
    export_plan: ExportPlan | None = None

    def wire(self):
        return self.model_dump(mode="json", exclude_none=True)


class ExportManifest(Message):
    export_id: Hash
    filename: str
    class_: ExportClass = Field(alias="class")
    n_persons: int = Field(ge=0)
    sha256: Hash
    size_bytes: int | None = Field(default=None, ge=0)

    def wire(self):
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)


class Approval(Signed):
    export_id: Hash
    sha256: Hash
    decision: Literal["approve", "refuse"]


class Receipt(Signed):
    grant_id: Hash
    instance_id: Hash
    image_digest: Hash
    reason: Reason
    keys_destroyed: bool
    workspace_wiped: bool
    time: AwareDatetime


class DeleteRequest(Signed):
    grant_id: Hash
    instance_id: Hash


class Policy(Message):
    allowed_purposes: list[str] = Field(default_factory=lambda: ["DUO:0000006"])
    require_attested_setting: bool = True
    max_duration_days: int = Field(default=365, gt=0)
    auto_approve_aggregate_min_persons: int = Field(default=20, gt=0)
    lease_days: int = Field(default=7, gt=0)
