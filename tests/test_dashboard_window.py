import pytest
from fastapi import HTTPException

from dns_security_api.main import _analytics_window


def test_adjacent_windows():
    start, end, params = _analytics_window("24", 1735689600000, 86400)
    previous = _analytics_window("24", int(start.timestamp() * 1000), params["span"])
    assert previous[1] == start
    assert start - previous[0] == end - start


@pytest.mark.parametrize("span", [0, -24, 0.001, 25.0001, 604824, None, "24"])
def test_bad_window(span):
    with pytest.raises(HTTPException) as exc:
        _analytics_window("6", 1735689600000, span)
    assert exc.value.status_code == 422


@pytest.mark.parametrize("seconds", [60, 61, 180, 900, 86400, 604800, 2.5])
def test_exact_bucket_edges(monkeypatch, tmp_path, seconds):
    from unittest.mock import Mock
    from dns_security_api import main
    client = Mock()
    client.query.return_value.result_rows = []
    monkeypatch.setattr(main.storage, "CONFIG", tmp_path)
    monkeypatch.setattr(main.storage, "client", lambda: client)
    monkeypatch.setattr(main.cluster, "uses_master", lambda: False)
    end = 1735689600000
    report = main.analytics_traffic(until_ms=end, span=seconds)
    params = client.query.call_args.kwargs["parameters"]
    duration = round(seconds * 1000)
    assert params["start_ms"] == end - duration
    assert params["end_ms"] == end
    assert params["duration_ms"] == duration
    assert report.bucket_seconds == seconds / 24
    for i, bucket in enumerate(report.buckets):
        offset = round((bucket.start - report.start).total_seconds() * 1000)
        assert offset * 24 // duration == i
        assert (offset - 1) * 24 // duration == i - 1
