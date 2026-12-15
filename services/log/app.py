# SPDX-License-Identifier: Apache-2.0
from fastapi import FastAPI, HTTPException, Query

from services.storage import Store
from twincore.logchain import GENESIS, checkpoint_valid, entry_hash, extend, key_id, public_key
from twincore.models import Checkpoint, LogEntry, Message

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS entries (seq INTEGER PRIMARY KEY, head TEXT, body TEXT)",
    "CREATE TABLE IF NOT EXISTS actors (id TEXT PRIMARY KEY, key TEXT, label TEXT)",
    "CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY, body TEXT)",
]


class Actor(Message):
    pub: str
    label: str


def head_at(db, size=None):
    if size == 0:
        return 0, GENESIS
    if size is None:
        return db.execute("SELECT seq, head FROM entries ORDER BY seq DESC LIMIT 1").fetchone() or (0, GENESIS)
    return db.execute("SELECT seq, head FROM entries WHERE seq = ?", (size,)).fetchone()


def create_app(path=None):
    app = FastAPI()
    store = Store("log", SCHEMA, path)

    @app.post("/actors")
    def register(actor: Actor):
        try:
            aid = key_id(public_key(actor.pub))
        except ValueError as error:
            raise HTTPException(400, "Malformed public key") from error
        with store.transaction(write=True) as db:
            db.execute("INSERT OR IGNORE INTO actors VALUES (?, ?, ?)", (aid, actor.pub, actor.label))
        return {"actor": aid}

    @app.get("/actors")
    def actors():
        with store.transaction() as db:
            return dict(db.execute("SELECT id, key FROM actors"))

    @app.get("/head")
    def head():
        with store.transaction() as db:
            size, value = head_at(db)
        return {"size": size, "head": value}

    @app.get("/entries")
    def entries(start: int = Query(1, alias="from", ge=1)):
        with store.transaction() as db:
            rows = db.execute("SELECT body FROM entries WHERE seq >= ? ORDER BY seq", (start,)).fetchall()
        return [LogEntry.model_validate_json(row[0]).wire() for row in rows]

    @app.post("/entries")
    def append(entry: LogEntry):
        with store.transaction(write=True) as db:
            size, previous = head_at(db)
            if entry.seq != size + 1 or entry.prev_hash != previous:
                raise HTTPException(409, "Head changed. Refresh and re-sign.")
            row = db.execute("SELECT key FROM actors WHERE id = ?", (entry.actor,)).fetchone()
            try:
                extend([entry], {entry.actor: row[0]} if row else {}, size, previous)
            except (ValueError, KeyError) as error:
                raise HTTPException(400, "Invalid entry signature") from error
            db.execute("INSERT INTO entries VALUES (?, ?, ?)", (entry.seq, entry_hash(entry), entry.model_dump_json()))
        return entry.wire()

    @app.get("/checkpoint")
    def checkpoint():
        with store.transaction() as db:
            row = db.execute("SELECT body FROM checkpoint WHERE id = 1").fetchone()
        return Checkpoint.model_validate_json(row[0]).wire() if row else None

    @app.post("/checkpoint")
    def publish(value: Checkpoint):
        with store.transaction(write=True) as db:
            keys = [public_key(row[0]) for row in db.execute("SELECT key FROM actors WHERE label = 'witness'")]
            if head_at(db, value.size) != (value.size, value.head) or not any(
                checkpoint_valid(value, key) for key in keys
            ):
                raise HTTPException(400, "Invalid checkpoint")
            row = db.execute("SELECT body FROM checkpoint WHERE id = 1").fetchone()
            if row and Checkpoint.model_validate_json(row[0]).size > value.size:
                raise HTTPException(409, "Checkpoint rollback")
            db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1, ?)", (value.model_dump_json(),))
        return value.wire()

    return app
