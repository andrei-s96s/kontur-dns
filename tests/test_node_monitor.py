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
    batch = ingest.SPOOL / "1.json"
    batch.write_text("[]")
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
        batch.write_text("[]")
        state["destination"] = "direct"
        assert ingest.send_batch()
        insert.assert_called_once()
