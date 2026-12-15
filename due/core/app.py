# SPDX-License-Identifier: Apache-2.0
"""In-memory grant handling and cleanup coordination."""
import asyncio
import os
import shutil
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from threading import Lock, RLock, Timer
from time import monotonic

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import FastAPI, HTTPException

from due.core.gate import Gate
from twincore.client import API
from twincore.crypto import aead_decrypt, b64, canonical_json, digest, open_sealed, unb64, unwrap_key
from twincore.logchain import key_id, public_key
from twincore.models import (
    AccessRequest, Approval, DeleteRequest, Envelope, GrantMessage, Lease, LockStatement,
    LogEntry, Receipt, now,
)


class Session:
    def __init__(self, api, request, image, packages, person, replica=False, work=Path("/work"), gate=None):
        self.api, self.request = api, request
        self.instance, self.box = request.instance_id, f"due-{request.instance_id}"
        self.image, self.packages, self.person, self.replica = image, packages, person, replica
        self.work = work
        self.ik, self.epk = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
        self.lease = self.gk = self.reason = self.receipt = None
        self.plan = None
        self.workload_state = "pending"
        self.state, self.heartbeat = "LOCKED", 0
        self.gate = gate or Gate(api)
        self.published = self.logged_receipt = False
        self.lock = RLock()
        self.deadline_lock = Lock()
        self.timer = None
        self.statement = LockStatement(
            instance_id=self.instance, image_digest=image, packages_hash=packages,
            epk_pub=b64(self.epk.public_key().public_bytes_raw()),
            ik_pub=b64(self.ik.public_key().public_bytes_raw()), time=now(),
        ).signed(self.ik)

    def publish(self):
        self.api.register(self.ik.public_key(), "due")
        self.api.event(self.ik, "LOCK", [self.instance], self.statement.wire())
        self.api.send("person", "lock", self.statement.wire())
        if self.replica:
            self.api.event(self.ik, "REPLICA", [self.instance, self.request.request_id], self.request.wire())
        self.api.send("person", "replica" if self.replica else "access", self.request.wire())
        self.published = True

    def lease_valid(self, lease):
        return lease.instance_id == self.instance and lease.not_after > now() and lease.valid(self.person)

    def schedule_expiry(self, lease):
        remaining = max(0, (lease.not_after - now()).total_seconds())
        self.timer = Timer(remaining, self.expire, args=(lease,))
        self.timer.daemon = True
        self.timer.start()

    def set_lease(self, lease):
        with self.deadline_lock:
            if lease.not_after <= now() or (self.lease and self.lease.not_after <= now()):
                return False
            if self.timer:
                self.timer.cancel()
            self.lease = lease
            self.schedule_expiry(lease)
            return True

    def expire(self, lease):
        with self.deadline_lock:
            if self.lease is not lease or self.state in ("CLEANUP", "CLOSED"):
                return
            if lease.not_after > now():
                self.schedule_expiry(lease)
                return
            # Revoke new reads even when a relay call holds the session lock.
            with suppress(OSError):
                (self.work / "data").chmod(0)
        with self.lock:
            self.shred("LEASE_EXPIRED")

    def commitment(self, kind, subjects, payload, entries=None):
        actor = key_id(self.person)
        expected = digest(canonical_json(payload))
        if entries is None:
            entries = self.api.call("log", "GET", "/entries")
        return next((
            entry.seq for entry in map(LogEntry.model_validate, entries)
            if entry.type == kind and entry.subject == subjects and entry.payload_hash == expected
            and entry.actor == actor and entry.valid(self.person)
        ), None)

    def activate(self, message):
        lease = message.lease
        if (
            message.instance_id != self.instance or lease.grant_id != message.grant_id
            or message.grant_id != self.request.request_id or not self.lease_valid(lease)
            or not message.wrapped_dks
        ):
            return
        subjects = [message.grant_id, self.instance]
        entries = self.api.call("log", "GET", "/entries")
        release = self.commitment("KEY_RELEASE", subjects, message.wire(), entries)
        if release is None:
            return
        plan = message.export_plan
        if plan:
            approved = self.commitment("PLAN_APPROVED", subjects, plan.wire(), entries)
            if (
                approved is None or approved >= release or not plan.valid(self.person)
                or plan.grant_id != message.grant_id or plan.instance_id != self.instance
                or plan.recipient_id != self.request.data_user_id
                or plan.request_sha256 != digest(canonical_json(self.request.wire()))
                or plan.record_ids != sorted(message.wrapped_dks)
                or self.request.record_scope and plan.record_ids != sorted(set(self.request.record_scope))
            ):
                return
        if not self.set_lease(lease):
            return
        self.plan = plan
        try:
            self.gk = open_sealed(self.epk, unb64(message.sealed_gk))
            self.epk = None
            data = self.work / "data"
            data.mkdir(mode=0o755)
            for rid, wrapped in message.wrapped_dks.items():
                if lease.not_after <= now():
                    self.shred("LEASE_EXPIRED")
                    return
                envelope = Envelope.model_validate(self.api.call("host", "GET", f"/records/{rid}"))
                if lease.not_after <= now():
                    self.shred("LEASE_EXPIRED")
                    return
                dk = unwrap_key(self.gk, unb64(wrapped))
                clear = aead_decrypt(dk, unb64(envelope.nonce), unb64(envelope.ciphertext), envelope.associated_data())
                (data / f"{rid}.json").write_bytes(clear)
                del dk, clear
            self.api.event(self.ik, "WORKSPACE_READY", subjects, sorted(message.wrapped_dks))
            self.state = "ACTIVE"
        except (httpx.HTTPError, OSError, ValueError, InvalidTag):
            self.shred("SHUTDOWN")

    def shred(self, reason):
        if self.state in ("CLEANUP", "CLOSED"):
            return
        self.reason = self.reason or reason
        self.state = "CLEANUP"
        with self.deadline_lock:
            if self.timer:
                self.timer.cancel()
                self.timer = None
        self.gk = self.epk = None
        self.gate.pending.clear()
        self.gate.refused.clear()
        # Best effort until the controller stops analysis and removes both mounted volumes.
        for child in self.work.iterdir():
            with suppress(OSError):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()

    def cleanup_complete(self):
        if self.state != "CLEANUP":
            return
        if self.lease and not self.logged_receipt:
            if self.receipt is None:
                self.receipt = Receipt(
                    grant_id=self.lease.grant_id, instance_id=self.instance, image_digest=self.image,
                    reason=self.reason, keys_destroyed=True, workspace_wiped=True, time=now(),
                ).signed(self.ik)
            self.api.event(self.ik, "DELETE_RECEIPT", [self.lease.grant_id, self.instance], self.receipt.wire())
            self.logged_receipt = True
        self.ik = None
        self.state = "CLOSED"

    def handle(self, item):
        body, kind = item["body"], item["kind"]
        if self.state == "LOCKED" and kind == "grant":
            self.activate(GrantMessage.model_validate(body))
        elif self.state == "ACTIVE" and kind == "lease":
            lease = Lease.model_validate(body)
            if lease.grant_id == self.lease.grant_id and lease.not_after > self.lease.not_after and self.lease_valid(lease):
                self.set_lease(lease)
        elif self.state in ("LOCKED", "ACTIVE") and kind == "delete":
            request = DeleteRequest.model_validate(body)
            if request.grant_id == self.request.request_id and request.instance_id == self.instance and request.valid(self.person):
                self.shred("REQUEST")
        elif self.state == "ACTIVE" and kind == "approval":
            self.gate.decide(self, Approval.model_validate(body))

    def tick(self):
        with self.lock:
            if self.state in ("CLEANUP", "CLOSED"):
                return
            if self.lease and self.lease.not_after <= now():
                self.shred("LEASE_EXPIRED")
                return
            if not self.published:
                self.publish()
            for item in self.api.mail(self.box):
                if self.lease and self.lease.not_after <= now():
                    self.shred("LEASE_EXPIRED")
                    break
                try:
                    self.handle(item)
                except (KeyError, ValueError):
                    pass
                self.api.acknowledge(self.box, item)
            if self.state == "ACTIVE":
                if self.lease.not_after <= now():
                    self.shred("LEASE_EXPIRED")
                    return
                if monotonic() >= self.heartbeat:
                    self.api.event(self.ik, "HEARTBEAT", [self.lease.grant_id, self.instance])
                    self.heartbeat = monotonic() + 30
                if self.plan is None or self.workload_state == "finished":
                    self.gate.poll(self)

    def start_workload(self, workload_sha256):
        if (
            self.state != "ACTIVE" or self.lease.not_after <= now() or self.plan is None
            or self.plan.workload_sha256 != workload_sha256 or self.workload_state != "pending"
        ):
            raise ValueError("Workload does not match an active, unused export plan")
        self.workload_state = "running"

    def finish_workload(self, workload_sha256):
        if (
            self.state != "ACTIVE" or self.lease.not_after <= now() or self.plan is None
            or self.plan.workload_sha256 != workload_sha256 or self.workload_state != "running"
        ):
            raise ValueError("Workload completion does not match the running plan")
        self.api.event(self.ik, "WORKLOAD_FINISHED", [self.plan.grant_id, self.instance, workload_sha256])
        self.workload_state = "finished"

    def status(self):
        return {
            "state": self.state, "lease": self.lease.wire() if self.lease else None,
            "exports": [manifest.wire() for manifest, _ in self.gate.pending.values()],
            "refused": [manifest.wire() for manifest in self.gate.refused.values()],
            "published": self.published,
            "workload": self.workload_state if self.plan else None,
        }


def create_app():
    session = Session(
        API(), AccessRequest.model_validate_json(os.environ["DUE_REQUEST"]),
        os.environ["DUE_IMAGE"], os.environ["DUE_PACKAGES"], public_key(os.environ["DUE_PERSON"]),
        replica=os.environ.get("DUE_REPLICA") == "1",
    )

    async def run():
        while True:
            try:
                await asyncio.to_thread(session.tick)
            except (httpx.HTTPError, OSError, RuntimeError):
                pass
            await asyncio.sleep(0.5)

    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(run())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/status")
    def status():
        with session.lock:
            return session.status()

    @app.post("/control/close")
    def close():
        with session.lock:
            session.shred("SHUTDOWN")
            return session.status()

    @app.post("/control/confirm")
    def confirm():
        with session.lock:
            session.cleanup_complete()
            return {**session.status(), "receipt": session.receipt.wire() if session.receipt else None}

    @app.post("/control/refused/{export_id}")
    def refused(export_id: str):
        with session.lock:
            session.gate.acknowledge_refusal(export_id)
            return session.status()

    @app.post("/control/workload/{workload_sha256}/{stage}")
    def workload(workload_sha256: str, stage: str):
        with session.lock:
            try:
                if stage == "start":
                    session.start_workload(workload_sha256)
                elif stage == "finish":
                    session.finish_workload(workload_sha256)
                else:
                    raise ValueError("Unknown workload stage")
            except ValueError as error:
                raise HTTPException(409, str(error)) from error
            return session.status()

    return app
