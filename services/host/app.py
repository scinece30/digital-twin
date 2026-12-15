# SPDX-License-Identifier: Apache-2.0
from fastapi import FastAPI, HTTPException

from services.storage import Store
from twincore.models import Envelope, Hash


def create_app(path=None):
    app = FastAPI()
    store = Store("host", ["CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, body TEXT NOT NULL)"], path)

    @app.put("/records/{record_id}")
    def put(record_id: Hash, envelope: Envelope):
        if record_id != envelope.record_id:
            raise HTTPException(400, "Record mismatch")
        with store.transaction(write=True) as db:
            db.execute("INSERT OR REPLACE INTO records VALUES (?, ?)", (record_id, envelope.model_dump_json()))
        return {"record_id": record_id}

    @app.get("/records/{record_id}")
    def get(record_id: Hash):
        with store.transaction() as db:
            row = db.execute("SELECT body FROM records WHERE id = ?", (record_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Unknown record")
        return Envelope.model_validate_json(row[0]).wire()

    @app.get("/records")
    def list_records():
        with store.transaction() as db:
            return [row[0] for row in db.execute("SELECT id FROM records ORDER BY id")]

    @app.delete("/records/{record_id}")
    def delete(record_id: Hash):
        with store.transaction(write=True) as db:
            db.execute("DELETE FROM records WHERE id = ?", (record_id,))
        return {"record_id": record_id}

    return app
