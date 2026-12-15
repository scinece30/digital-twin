# SPDX-License-Identifier: Apache-2.0
"""Acquire bytes only from resources owned by the disposable Docker scenario."""
import base64
import io
import json
import tarfile
from pathlib import Path, PurePosixPath

from docker.errors import DockerException, NotFound

from bench.forensics.oracle import MAX_FILE
from patient_client.keystore import Keystore

MAX_ARCHIVE = 512 * 1024
MAX_FILES = 64

READ_HOST_ROW = """
import sqlite3
import sys
with sqlite3.connect("file:/db/host.db?mode=ro", uri=True) as db:
    row = db.execute("SELECT body FROM records WHERE id = ?", (sys.argv[1],)).fetchone()
print(row[0] if row else "null")
"""

PLANT_FIXTURE = """
import base64
import sys
from pathlib import Path
record, name, payload = sys.argv[1:]
if len(record) != 64 or any(c not in "0123456789abcdef" for c in record):
    raise SystemExit(2)
if name not in ("retained-key.b64", "recovered-record.json"):
    raise SystemExit(2)
directory = Path("/db/.forensics") / record
directory.mkdir(mode=0o700, parents=True, exist_ok=True)
(directory / name).write_bytes(base64.b64decode(payload, validate=True))
"""


def encode(value):
    return base64.b64encode(value).decode("ascii")


def archive_files(container, path):
    """Return bounded regular files without extracting an archive to disk."""
    data = io.BytesIO()
    stream, _ = container.get_archive(path)
    with data:
        try:
            for chunk in stream:
                if data.tell() + len(chunk) > MAX_ARCHIVE:
                    return None
                data.write(chunk)
        finally:
            stream.close()
        data.seek(0)
        files = {}
        with tarfile.open(fileobj=data, mode="r:") as archive:
            for member in archive:
                if member.isdir():
                    continue
                name = PurePosixPath(member.name)
                if name.is_absolute() or ".." in name.parts or not member.isfile() or not name.parts:
                    return None
                if len(files) >= MAX_FILES or member.size > MAX_FILE or len(name.parts) < 2:
                    return None
                files[str(PurePosixPath(*name.parts[1:]))] = encode(archive.extractfile(member).read())
        return files


def managed_mount(env, name):
    try:
        analysis = env.get("analysis")
    except NotFound:
        try:
            env.docker.volumes.get(env.name(name))
        except NotFound:
            return {}
        except DockerException:
            return None
        # A detached volume could still contain data.
        return None
    except DockerException:
        return None
    try:
        return archive_files(analysis, f"/{name}")
    except (DockerException, OSError, tarfile.TarError):
        return None


def recovery_files(host, rid):
    try:
        return archive_files(host, f"/db/.forensics/{rid}")
    except NotFound:
        return {}
    except (DockerException, OSError, tarfile.TarError):
        return None


def exports(path):
    files = {}
    remaining = MAX_ARCHIVE
    try:
        for file in sorted(path.iterdir()):
            if file.is_symlink() or not file.is_file() or len(files) >= MAX_FILES:
                return None
            with file.open("rb") as stream:
                data = stream.read(min(MAX_FILE, remaining) + 1)
            if len(data) > min(MAX_FILE, remaining):
                return None
            files[file.name] = encode(data)
            remaining -= len(data)
    except OSError:
        return None
    return files


def host_row(host, rid):
    result = host.exec_run(["python", "-c", READ_HOST_ROW, rid])
    if result.exit_code or len(result.output) > MAX_FILE:
        raise RuntimeError("Could not read the synthetic host row")
    return json.loads(result.output)


def plant(host, rid, name, content):
    result = host.exec_run(["python", "-c", PLANT_FIXTURE, rid, name, encode(content)])
    if result.exit_code:
        raise RuntimeError("Could not plant the synthetic fault fixture")


def capture(env, host, rid, gid, eid, canary, expected_sha256):
    try:
        envelope, captured = host_row(host, rid), True
    except (DockerException, ValueError, RuntimeError):
        envelope, captured = None, False
    store = Keystore().unlock()
    return {
        "record_id": rid, "grant_id": gid, "export_id": eid, "canary": canary,
        "expected_sha256": expected_sha256, "host_envelope": envelope, "host_captured": captured,
        "current_root": encode(store.root),
        "files": {
            "work": managed_mount(env, "work"), "outbox": managed_mount(env, "outbox"),
            "recovery": recovery_files(host, rid), "export": exports(Path(env.state["export"])),
        },
    }
