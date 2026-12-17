import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from time import time

import pytest
from dns_security_api import (
    access_control,
    account_security,
    alerts,
    cluster_access,
    journals,
    security_vault,
    session_store,
    state_db,
    storage,
    users,
)


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "STATE", tmp_path)
    monkeypatch.setattr(storage, "CONFIG", tmp_path / "clickhouse.json")
    monkeypatch.setattr(access_control, "FILE", tmp_path / "access-control.json")
    monkeypatch.setattr(journals, "AUDIT", tmp_path / "audit.json")
    return tmp_path


def test_roundtrip_and_latest_state_on_downgrade(root):
    user = {"id": "uid", "username": "alice", "role": "reader", "active": True, "token_version": 1}
    source = {
        "users.json": [user],
        "access-control.json": {"roles": {"reader": {"name": "reader", "permissions": ["dns_read"]}}},
        "directory-users.json": [dict(user, id="ldap:uid")],
        "sessions.json": {"sessions": {}, "legacy_until": 0},
        "account-security.json": {"version": 1, "accounts": {"uid": {"generation": 3}}},
        "auth-challenges.json": {"challenge": {"expires_at": int(time()) + 60}},
        "alerts.json": {"events": [{"id": "event", "key": "dns"}]},
        "alert-settings.json": {"enabled": False},
        "audit.json": [{"action": "before"}],
    }
    for name, data in source.items():
        (root / name).write_text(json.dumps(data))
    state_db.initialize()
    assert state_db.path().stat().st_mode & 0o777 == 0o600
    backup = (root / "control.before-migration.enc").read_text()
    assert json.loads(security_vault.decrypt_secret(backup, "control:pre-migration")) == source
    assert not list(root.glob("*.json"))
    for name, data in source.items():
        assert json.loads(state_db.read(root / name)) == data
    assert users._read_users() == [user]
    assert "reader" in access_control._load()["roles"]
    assert account_security._load()["accounts"]["uid"]["generation"] == 3
    assert not alerts.read_settings().enabled
    assert alerts._state()["events"][0]["key"] == "dns"
    user["username"] = "renamed"
    users._write_users([user])
    token = session_store.issue("uid", 1, 3, 3600)
    state_db.initialize()
    assert session_store.resolve(token)["account_id"] == "uid"
    assert users._read_users() == [user]
    session_store.revoke(token)
    assert session_store.resolve(token) is None
    journals.record("after", "alice", 200)
    state_db.export_legacy()
    assert not state_db.active()
    assert json.loads((root / "users.json").read_bytes()) == [user]
    assert not json.loads((root / "sessions.json").read_bytes())["sessions"]
    assert journals.read_audit()[0]["action"] == "after"
    state_db.initialize()
    assert users._read_users() == [user]
    assert journals.read_audit()[1]["action"] == "before"


def test_corrupt_input_cannot_publish_partial_database(root):
    (root / "users.json").write_text("[]")
    (root / "sessions.json").write_text('{"sessions":')
    with pytest.raises(ValueError):
        state_db.initialize()
    assert not state_db.path().exists()
    assert (root / "users.json").read_text() == "[]"
    (root / "sessions.json").unlink()
    state_db.initialize()
    state_db.path().unlink()
    with pytest.raises(RuntimeError):
        state_db.initialize()


def test_transaction_and_audit(root):
    state_db.initialize()
    with pytest.raises(sqlite3.IntegrityError), state_db.transaction():
        storage.write_private(root / "alert-settings.json", '{"enabled":false}')
        storage.write_private(root / "users.json", '[{"id":"dup"},{"id":"dup"}]')
    assert not state_db.exists(root / "alert-settings.json")
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(state_db.append_audit, [{"action": i} for i in range(40)]))
    assert len(journals.read_audit()) == 40
    with state_db.transaction():
        for i in range(510):
            state_db.append_audit({"action": i})
    assert [e["action"] for e in journals.read_audit()] == list(range(509, 9, -1))


def test_replica_snapshot_migration_and_rollback(root):
    original = {"role": "replica", "directory_revision": "rev", "directory": {"users": [{"id": "uid"}]}}
    cluster_file = root / "cluster.json"
    cluster_file.write_text(json.dumps(original))
    state_db.initialize()
    assert "users" not in cluster_file.read_text()
    assert cluster_access.overlay() == original["directory"]
    state_db.export_legacy()
    assert json.loads(cluster_file.read_text()) == original


def test_migrate_clickhouse_and_reject_swapped_secrets(root):
    raw = {"host": "clickhouse", "username": "admin", "password": "secretadmin", "port": 8123,
               "reader_username": "reader", "reader_password": "secretread",
               "writer_username": "writer", "writer_password": "secretwrite"}
    storage.CONFIG.write_text(json.dumps(raw))
    storage.migrate_credentials()
    first = storage.CONFIG.read_bytes()
    assert b"secretadmin" not in first and b"secretread" not in first and b"secretwrite" not in first
    storage.migrate_credentials()
    assert first == storage.CONFIG.read_bytes()
    forged = json.loads(first)
    forged["sealed_password"] = forged["sealed_reader_password"]
    with pytest.raises(RuntimeError):
        storage.connection_data(json.dumps(forged))
    state_db.initialize()
    state_db.export_legacy()
    restored = json.loads(storage.CONFIG.read_bytes())
    assert all(restored[k] == v for k, v in raw.items())


def test_restart_only_removes_matching_legacy_data(root):
    legacy = root / "users.json"
    legacy.write_text("[]")
    state_db.initialize()
    legacy.write_text("[]")
    state_db.initialize()
    assert not legacy.exists()
    legacy.write_text('[{"id":"new"}]')
    with pytest.raises(RuntimeError, match="conflicting legacy state"):
        state_db.initialize()
    with pytest.raises(RuntimeError, match="conflicting legacy state"):
        state_db.export_legacy()
    assert legacy.exists()
    assert json.loads(state_db.read(legacy)) == []
