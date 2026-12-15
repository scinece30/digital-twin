# SPDX-License-Identifier: Apache-2.0
"""Small SQLite store with serialized writes and secure row deletion."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class Store:
    def __init__(self, service, schema, path=None):
        self.path = Path(path or Path(os.environ.get("TWIN_DB_DIR", ".")) / f"{service}.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.transaction(write=True) as db:
            for statement in schema:
                db.execute(statement)

    @contextmanager
    def transaction(self, write=False):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA secure_delete = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
