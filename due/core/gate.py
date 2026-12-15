# SPDX-License-Identifier: Apache-2.0
"""Snapshot untrusted outbox files and release only the approved bytes."""
import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic

from twincore.crypto import canonical_json, digest
from twincore.models import Approval, ExportManifest, now
from twincore.policy import aggregate_eligible

MAX_FILE = 4 * 1024 * 1024


def snapshot(path):
    # The container runs on Linux. Refuse symlinks, fifos, devices and oversized files.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_FILE:
            raise ValueError("Outbox file is not a bounded regular file")
        content = stream.read(MAX_FILE + 1)
    if len(content) > MAX_FILE:
        raise ValueError("Outbox file became oversized")
    return content


class Gate:
    def __init__(self, api, outbox=Path("/outbox"), export=Path("/export")):
        self.api, self.outbox, self.export = api, outbox, export
        self.pending = {}
        self.refused = {}
        self.seen = set()
        self.first_seen = {}
        self.authorized = None
        self.released = False

    def poll(self, session):
        for file in self.outbox.iterdir():
            if file.name.startswith(".") or file.name.endswith(".manifest.json"):
                continue
            manifest_file = file.with_name(file.name + ".manifest.json")
            first = self.first_seen.setdefault(file.name, monotonic())
            if not manifest_file.exists() and monotonic() - first < 2:
                continue
            try:
                content = snapshot(file)
            except (OSError, ValueError):
                continue
            sha256 = digest(content)
            fingerprint = file.name, sha256
            if fingerprint in self.seen or len(self.pending) >= 16:
                continue
            data = {
                "export_id": digest(canonical_json([session.instance, file.name, sha256])),
                "filename": file.name, "class": "raw",
                "n_persons": 0, "sha256": sha256, "size_bytes": len(content),
            }
            try:
                proposed = ExportManifest.model_validate_json(snapshot(manifest_file))
                if proposed.filename == file.name and proposed.sha256 == sha256:
                    if proposed.class_ != "aggregate" or aggregate_eligible(proposed, content, threshold=1):
                        data.update({"class": proposed.class_, "n_persons": proposed.n_persons})
            except (OSError, ValueError):
                pass
            manifest = ExportManifest.model_validate(data)
            eid = manifest.export_id
            self.api.event(session.ik, "EXPORT_REQ", [session.lease.grant_id, eid], manifest.wire())
            self.api.send("person", "export", {"instance_id": session.instance, "manifest": manifest.wire()})
            self.pending[eid] = (manifest, content)
            self.seen.add(fingerprint)

    def decide(self, session, approval: Approval):
        item = self.pending.get(approval.export_id)
        if item is None or approval.export_id in self.refused or not approval.valid(session.person):
            return
        manifest, content = item
        if approval.sha256 != manifest.sha256:
            return
        gid, eid = session.lease.grant_id, manifest.export_id
        if approval.decision == "approve":
            plan = session.plan
            if (
                plan is None or session.workload_state != "finished" or self.released
                or self.authorized not in (None, eid)
                or manifest.filename != plan.filename or manifest.class_ != plan.classification
                or len(content) > plan.max_bytes
                or not session.commitment("EXPORT_APPROVED", [gid, eid, manifest.sha256], approval.wire())
            ):
                return
            target = self.export / f"{eid}-{manifest.filename}"
            if self.authorized is None:
                self.api.event(
                    session.ik, "EXPORT_AUTHORIZED",
                    [gid, eid, manifest.sha256, digest(canonical_json(plan.wire()))], manifest.wire(),
                )
                self.authorized = eid
            if session.lease.not_after <= now():
                return
            if not target.exists():
                temporary = None
                try:
                    with NamedTemporaryFile(dir=self.export, prefix=f".{eid}-", delete=False) as stream:
                        temporary = Path(stream.name)
                        stream.write(content)
                        stream.flush()
                        os.fsync(stream.fileno())
                    if session.lease.not_after <= now():
                        return
                    temporary.chmod(0o644)
                    os.replace(temporary, target)
                finally:
                    if temporary:
                        temporary.unlink(missing_ok=True)
            elif snapshot(target) != content:
                raise ValueError("Existing export does not match the approved snapshot")
            self.api.event(session.ik, "EXPORT_RELEASED", [gid, eid, manifest.sha256], manifest.wire())
            self.released = True
        else:
            self.api.event(session.ik, "REFUSED_EGRESS", [gid, eid], approval.wire())
            self.refused[eid] = manifest
            return
        self.pending.pop(eid)

    def acknowledge_refusal(self, eid):
        if self.refused.pop(eid, None) is not None:
            self.pending.pop(eid, None)
