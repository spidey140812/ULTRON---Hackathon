"""Small data-access layer over SQLite. Everything else goes through these functions."""
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar

import config

owner: ContextVar[str] = ContextVar("owner", default="")  # set per visitor in public mode
MINE = "COALESCE(json_extract(data,'$.owner'),'')=?"
TABLES = ["conversations", "messages", "workflows", "reports", "files", "memory", "audit"]


@contextmanager
def _conn():
    c = sqlite3.connect(config.data_dir() / "ultron.db", timeout=10)
    try:
        with c:
            yield c
    finally:
        c.close()


def init():
    with _conn() as c:
        for t in TABLES:
            c.execute(f"CREATE TABLE IF NOT EXISTS {t} (id TEXT PRIMARY KEY, created REAL, data TEXT)")


def _table(t):
    if t not in TABLES:
        raise ValueError("unknown table")
    return t


def put(table: str, data: dict, id: str | None = None) -> dict:
    id = id or uuid.uuid4().hex[:12]
    created = data.get("created") or time.time()
    data = {**data, "id": id, "created": created, "owner": owner.get()}
    with _conn() as c:
        c.execute(f"INSERT OR REPLACE INTO {_table(table)} VALUES (?,?,?)", (id, created, json.dumps(data)))
    return data


def get(table: str, id: str) -> dict | None:
    with _conn() as c:
        row = c.execute(f"SELECT data FROM {_table(table)} WHERE id=? AND {MINE}", (id, owner.get())).fetchone()
    return json.loads(row[0]) if row else None


def all(table: str, limit: int = 200) -> list[dict]:
    with _conn() as c:
        rows = c.execute(f"SELECT data FROM {_table(table)} WHERE {MINE} ORDER BY created DESC LIMIT ?", (owner.get(), limit)).fetchall()
    return [json.loads(r[0]) for r in rows]


def delete(table: str, id: str) -> bool:
    with _conn() as c:
        return c.execute(f"DELETE FROM {_table(table)} WHERE id=? AND {MINE}", (id, owner.get())).rowcount > 0


def purge_older_than(days: int):
    cutoff = time.time() - days * 86400
    with _conn() as c:
        for t in ("messages", "conversations", "workflows", "files"):
            c.execute(f"DELETE FROM {t} WHERE created < ?", (cutoff,))


def audit(action: str, detail: str = ""):
    put("audit", {"action": action, "detail": detail[:300]})
