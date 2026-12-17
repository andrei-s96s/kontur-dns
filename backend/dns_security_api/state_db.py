"""Local control-plane state. JSON is the import/export boundary, not the live store."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from tempfile import TemporaryDirectory

from . import storage

# file -> (table, collection within the envelope, representation)
LAYOUT = {
    "users.json": ("users", None, "list"),
    "directory-users.json": ("directory_users", None, "list"),
    "access-control.json": ("roles", "roles", "map"),
    "account-security.json": ("accounts", "accounts", "map"),
    "auth-challenges.json": ("challenges", None, "map"),
    "sessions.json": ("sessions", "sessions", "map"),
    "audit.json": ("audit", None, "list"),
    "alerts.json": ("alerts", "events", "list"),
    "alert-settings.json": ("alert_settings", None, "map"),
}
_connection: ContextVar[sqlite3.Connection | None] = ContextVar("state_connection", default=None)


def path():
    return storage.STATE / "control.sqlite3"


def active():
    if path().is_file():
        return True
    if (storage.STATE / "control.schema").exists():
        raise RuntimeError("control database missing; restore the database before starting")
    return False


def managed(target: Path):
    return target.parent == storage.STATE and target.name in LAYOUT and active()


@contextmanager
def transaction(*, write=True):
    current = _connection.get()
    if current is not None:
        yield current
        return
    db = sqlite3.connect(path().resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
    token = _connection.set(db)
    try:
        db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
    finally:
        _connection.reset(token)
        db.close()


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _store(db, name, value):
    table, field, kind = LAYOUT[name]
    if field:
        meta = dict(value)
        items = meta.pop(field)
    else:
        meta, items = {}, value
    if not isinstance(items, list if kind == "list" else dict):
        raise TypeError(f"invalid collection in {name}")
    db.execute("INSERT OR REPLACE INTO metadata VALUES (?,?)", (name, encode(meta)))
    db.execute(f"DELETE FROM {table}")
    rows = []
    for pos, (key, row) in enumerate(enumerate(items) if kind == "list" else items.items()):
        if table in ("users", "directory_users", "alerts"):
            key = row["id"]
        if table != "alert_settings" and not isinstance(row, dict):
            raise ValueError(f"invalid record in {name}")
        rows.append((str(key), pos, encode(row)))
    db.executemany(f"INSERT INTO {table}(id,position,payload) VALUES (?,?,?)", rows)


def _read(db, name):
    table, field, kind = LAYOUT[name]
    meta = db.execute("SELECT payload FROM metadata WHERE name=?", (name,)).fetchone()
    if not meta:
        raise FileNotFoundError(name)
    records = db.execute(f"SELECT id,payload FROM {table} ORDER BY position")
    items = ([json.loads(raw) for _, raw in records] if kind == "list"
             else {key: json.loads(raw) for key, raw in records})
    return {**json.loads(meta[0]), field: items} if field else items


def read(target):
    if not managed(target):
        return target.read_bytes()
    with transaction(write=False) as db:
        return encode(_read(db, target.name)).encode()


def exists(target):
    if not managed(target):
        return target.exists()
    with transaction(write=False) as db:
        return db.execute("SELECT 1 FROM metadata WHERE name=?", (target.name,)).fetchone() is not None


def write(target, raw):
    with transaction() as db:
        if raw is None:
            db.execute("DELETE FROM metadata WHERE name=?", (target.name,))
            db.execute(f"DELETE FROM {LAYOUT[target.name][0]}")
        else:
            value = json.loads(raw)
            try:
                if _read(db, target.name) == value:
                    return
            except FileNotFoundError:
                pass
            _store(db, target.name, value)


def append_audit(event):
    with transaction() as db:
        db.execute("INSERT OR IGNORE INTO metadata VALUES ('audit.json','{}')")
        position = db.execute("SELECT coalesce(min(position),0)-1 FROM audit").fetchone()[0]
        db.execute("INSERT INTO audit VALUES (?,?,?)", (str(position), position, encode(event)))
        db.execute("DELETE FROM audit WHERE position IN (SELECT position FROM audit ORDER BY position LIMIT -1 OFFSET 500)")


def session(key, now, *, touch):
    with transaction(write=touch) as db:
        result = db.execute("SELECT payload FROM sessions WHERE id=?", (key,)).fetchone()
        if not result:
            return None
        row = json.loads(result[0])
        if row["expires_at"] <= now:
            return None
        if touch and now - row["last_seen_at"] >= 60:
            row["last_seen_at"] = now
            db.execute("UPDATE sessions SET payload=? WHERE id=?", (encode(row), key))
        return row


def _sync():
    fd = os.open(storage.STATE, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _build(db):
    db.execute("BEGIN IMMEDIATE")
    db.execute("CREATE TABLE metadata(name TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    for name, (table, _, _) in LAYOUT.items():
        db.execute(f"CREATE TABLE {table}(id TEXT PRIMARY KEY, position INTEGER NOT NULL UNIQUE, payload TEXT NOT NULL)")
        source = storage.STATE / name
        if source.is_symlink():
            raise ValueError(f"unexpected symlink for {name}")
        if source.exists():
            data = json.loads(source.read_bytes())
            _store(db, name, data)
            if _read(db, name) != data:
                raise ValueError(f"migration mismatch in {name}")
    db.execute("CREATE TABLE replica_directory(revision TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    db.execute("PRAGMA user_version=1")
    db.commit()


def directory(data):
    revision = data.get("directory_ref")
    if revision is None:
        return data.get("directory")
    with transaction(write=False) as db:
        row = db.execute("SELECT payload FROM replica_directory WHERE revision=?", (revision,)).fetchone()
    if not row or hashlib.sha256(row[0].encode()).hexdigest() != revision:
        raise RuntimeError("replica directory unavailable")
    return json.loads(row[0])


def stage_directory(data):
    # Publish the reference only after commit. Keep the old revision readable
    # through a process crash between the SQL commit and cluster.json rename.
    if "directory" not in data or not active():
        return
    payload = encode(data.pop("directory"))
    revision = hashlib.sha256(payload.encode()).hexdigest()
    with transaction() as db:
        db.execute("INSERT OR IGNORE INTO replica_directory VALUES (?,?)", (revision, payload))
    data["directory_ref"] = revision


def clean_directory(data):
    with transaction() as db:
        db.execute("DELETE FROM replica_directory WHERE revision != ?", (data.get("directory_ref", ""),))


def _check_legacy(db):
    for name in LAYOUT:
        legacy = storage.STATE / name
        if legacy.exists():
            try:
                matches = json.loads(legacy.read_bytes()) == _read(db, name)
            except FileNotFoundError:
                matches = False
            if not matches:
                raise RuntimeError(f"conflicting legacy state: {name}")


def initialize():
    """Run before the API accepts requests. Re-entry after a crash only finishes cleanup."""
    storage.STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not active():
        with TemporaryDirectory(dir=storage.STATE) as tmp:
            staged = Path(tmp) / "control.sqlite3"
            staged.touch(mode=0o600)
            db = sqlite3.connect(staged)
            try:
                _build(db)
            finally:
                db.close()
            # Save a sealed recovery copy before removing any legacy records.
            from . import security_vault
            original = {name: json.loads((storage.STATE / name).read_bytes())
                        for name in (*LAYOUT, "cluster.json", "clickhouse.json")
                        if (storage.STATE / name).is_file()}
            if original:
                sealed = security_vault.encrypt_secret(encode(original), "control:pre-migration")
                if json.loads(security_vault.decrypt_secret(sealed, "control:pre-migration")) != original:
                    raise RuntimeError("migration backup mismatch")
                storage.write_file(storage.STATE / "control.before-migration.enc", sealed)
            staged.replace(path())
            _sync()
    with transaction(write=False) as db:
        if db.execute("PRAGMA user_version").fetchone()[0] != 1 or db.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise RuntimeError("invalid or unsupported control database")
        for table in ["metadata", "replica_directory", *(v[0] for v in LAYOUT.values())]:
            db.execute(f"SELECT payload FROM {table} LIMIT 0")
        _check_legacy(db)
    marker = storage.STATE / "control.schema"
    if not marker.exists():
        storage.write_private(marker, "1\n")
    cluster_file = storage.STATE / "cluster.json"
    if cluster_file.exists():
        data = json.loads(cluster_file.read_bytes())
        if "directory" in data:
            stage_directory(data)
            storage.write_file(cluster_file, encode(data))
        directory(data)
        clean_directory(data)
    for name in LAYOUT:
        (storage.STATE / name).unlink(missing_ok=True)
    _sync()


def export_legacy():
    """Offline downgrade only. Keep the database until all legacy files are durable."""
    if (storage.STATE / "full-restore-pending").exists():
        raise RuntimeError("finish backup recovery before downgrading")
    if not active():
        if storage.CONFIG.exists():
            storage.write_file(storage.CONFIG, encode(storage.connection_data()))
        return
    with transaction() as db:
        _check_legacy(db)
        cluster_file = storage.STATE / "cluster.json"
        if cluster_file.exists():
            data = json.loads(cluster_file.read_bytes())
            if "directory_ref" in data:
                data["directory"] = directory(data)
                del data["directory_ref"]
                storage.write_file(cluster_file, encode(data))
        for name in LAYOUT:
            try:
                value = _read(db, name)
            except FileNotFoundError:
                (storage.STATE / name).unlink(missing_ok=True)
            else:
                storage.write_file(storage.STATE / name, encode(value))
        if storage.CONFIG.exists():
            storage.write_file(storage.CONFIG, encode(storage.connection_data()))
    _sync()
    (storage.STATE / "control.schema").unlink(missing_ok=True)
    path().replace(storage.STATE / "control.before-downgrade.sqlite3")
    _sync()
