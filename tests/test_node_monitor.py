from unittest.mock import patch

import pytest
from dns_security_api import cluster, ingest, node_monitor, storage


def test_sample_rates_resets_and_expiry(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "STATE", tmp_path)
    monkeypatch.setattr(node_monitor, "time", lambda: 1010)
    node_monitor.sample("dns", {"questions": 10, "servfail": 1, "ticks": 30, "idle": 10}, 0, 1000)
    row = node_monitor.sample("dns", {"questions": 35, "servfail": 2, "ticks": 50, "idle": 25}, 3, 1010)
    assert (row["qps"], row["errors"], row["cpu"], row["queued"]) == (2.5, 0.1, 25, 3)
    assert "ticks" not in node_monitor.history(["dns"])["dns"][-1]
    assert "qps" not in node_monitor.sample("dns", {"questions": 1}, 0, 1020)
    assert "qps" not in node_monitor.sample("dns", {"questions": 50}, 0, 1080)
    node_monitor.sample("other", {}, 0, 5000)
    assert node_monitor.history(["dns"])["dns"] == []


def test_replica_route_and_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "STATE", tmp_path)
    monkeypatch.setattr(storage, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(ingest, "SPOOL", tmp_path / "queue")
    monkeypatch.setattr(ingest, "MAX_INSERT_DELAY_SECONDS", 0)
    ingest.SPOOL.mkdir()
    batch = ingest.SPOOL / "batch-00000000000000000000000000000001.json"
    payload = ('[{"tags":[],"time":"2026-12-01T00:00:00Z","client":"192.0.2.5",'
               '"name":"example.org","qtype":"A","rcode":"NOERROR","cache_hit":false,'
               '"latency_ms":5,"revision":"initial"}]')
    batch.write_text(payload)
    state = {"role": "replica", "destination": "paused"}
    monkeypatch.setattr(cluster, "load", lambda: state)
    with patch.object(cluster, "forward") as forward, patch.object(ingest, "insert_delivery") as insert:
        assert not ingest.send_batch() and batch.exists()
        state.pop("destination")
        forward.side_effect = TimeoutError
        with pytest.raises(TimeoutError):
            ingest.send_batch()
        token = forward.call_args.args[1]
        storage.CONFIG.touch()
        state["destination"] = "direct"
        with pytest.raises(ValueError, match="in-flight"):
            ingest.send_batch()
        insert.assert_not_called()
        state["destination"] = "master"
        forward.side_effect = None
        assert ingest.send_batch() and not batch.exists()
        assert forward.call_args.args[1] == token
        batch.write_text(payload)
        state["destination"] = "direct"
        assert ingest.send_batch()
        insert.assert_called_once()


def test_spool_reports_oldest_legacy_batch_and_limit(tmp_path, monkeypatch):
    import os

    monkeypatch.setattr(ingest, "SPOOL", tmp_path)
    monkeypatch.setattr(storage, "STATE", tmp_path)
    oldest = tmp_path / "0001-legacy.json"
    oldest.touch()
    os.utime(oldest, (900, 900))
    (tmp_path / "0002-new.json").touch()
    (tmp_path / "0000-incomplete.tmp").touch()
    queue = node_monitor.spool_status()
    assert queue == {"queued": 2, "oldest_batch": 900}
    row = node_monitor.sample("dns", {**queue, "spool_limit": 100}, queue["queued"], 1000)
    assert (row["oldest_batch"], row["spool_limit"]) == (900, 100)
