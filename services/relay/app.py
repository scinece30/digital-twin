# SPDX-License-Identifier: Apache-2.0
import json
from uuid import uuid4

from fastapi import FastAPI

from services.storage import Store


def create_app(path=None):
    app = FastAPI()
    store = Store("relay", ["CREATE TABLE IF NOT EXISTS mail (id TEXT PRIMARY KEY, box TEXT, body TEXT)"], path)

    @app.post("/mail/{mailbox}")
    def post(mailbox: str, message: dict):
        mid = uuid4().hex
        with store.transaction(write=True) as db:
            db.execute("INSERT INTO mail VALUES (?, ?, ?)", (mid, mailbox, json.dumps(message)))
        return {"msg_id": mid}

    @app.get("/mail/{mailbox}")
    def get(mailbox: str):
        with store.transaction() as db:
            return [
                {"msg_id": mid, **json.loads(body)}
                for mid, body in db.execute("SELECT id, body FROM mail WHERE box = ? ORDER BY rowid", (mailbox,))
            ]

    @app.delete("/mail/{mailbox}/{msg_id}")
    def delete(mailbox: str, msg_id: str):
        with store.transaction(write=True) as db:
            db.execute("DELETE FROM mail WHERE id = ? AND box = ?", (msg_id, mailbox))
        return {"removed": msg_id}

    return app
