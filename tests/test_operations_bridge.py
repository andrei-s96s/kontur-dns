import os
from time import time
from unittest.mock import patch

import pytest

from dns_security_api import cluster, dns_settings, ingest, maintenance, operations, storage


@pytest.fixture
def replica(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "STATE", tmp_path)
    monkeypatch.setattr(storage, "CONFIG", tmp_path / "clickhouse.json")
    monkeypatch.setattr(ingest, "NODE_ID", tmp_path / "node-id")
    monkeypatch.setattr(dns_settings, "settings", dns_settings.initial)
    monkeypatch.setattr(dns_settings, "read_status", lambda: {"state": "running", "revision": "initial"})
    monkeypatch.setattr(operations, "database_ready", lambda: True)
    monkeypatch.setenv("DNS_SECURITY_DNS_LAN_IP", "192.168.5.2")
    storage.CONFIG.touch()
    data = {"id": cluster.identity(), "role": "replica", "destination": "direct", "local": "initial",
            "source": "v1", "seen": int(time()) - 200, "master": "master", "ca": "test"}
    cluster.save(data)
    return data


def test_fenced_promotion_once(replica):
    request = {"action": "fenced", "candidate": operations.candidate(replica)}
    assert request["candidate"]
    assert operations.handle(request)["queued"]
    with patch.object(cluster.journals, "record") as log:
        operations.consume_fence()
        operations.consume_fence()
        log.assert_called_once()
    new = cluster.load()
    assert new["role"] == "master" and new["id"] == replica["id"]
    assert new["address"] == os.environ["DNS_SECURITY_DNS_LAN_IP"]
    assert "invitation" not in new
    with pytest.raises(ValueError):
        operations.handle(request)


def test_recovered_master_or_expired_receipt_blocks_promotion(replica):
    request = {"action": "fenced", "candidate": operations.candidate(replica)}
    operations.handle(request)
    maintenance.write("promotion.json", {**request, "issued": int(time()) - 60})
    operations.consume_fence()
    assert cluster.replica()
    operations.handle(request)
    cluster.save({**replica, "seen": int(time())})
    operations.consume_fence()
    assert cluster.replica()


def test_unsafe_candidates_and_diagnostics(replica):
    for change in ({"destination": "master"}, {"local": "changed"}, {"seen": 0}, {"source": ""}):
        assert operations.candidate({**replica, **change}) is None
    checks = operations.diagnostics(replica)["checks"]
    assert checks["dns"] and checks["revision"] and not checks["sync"]
    with patch.object(operations, "database_ready", return_value=False):
        assert operations.candidate(replica) is None
