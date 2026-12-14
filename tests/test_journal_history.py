from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from dns_security_api import journals


def test_history_cursor_uses_last_visible_row_and_binds_search(monkeypatch):
    now = datetime.now(UTC)
    timestamp = int(now.timestamp() * 1000)
    rows = [
        (now, "::ffff:192.0.2.1", "example.test", "A", "NOERROR", "allow",
         [], "", 0, [], [], 1, 1.5, timestamp, str(UUID(int=index)), "Гости")
        for index in range(21, 0, -1)
    ]
    query = Mock(return_value=SimpleNamespace(result_rows=rows))
    monkeypatch.setattr(journals.storage, "client", lambda: SimpleNamespace(query=query))
    monkeypatch.setattr(journals.dns_settings, "require_setup_token", Mock())
    search = "' OR 1=1 --"
    filters = [{"field": "rcode", "operator": "is-not", "value": "SERVFAIL"}]
    period = {"start": now - timedelta(days=30), "end": now}
    first = journals.paged_queries(journals.JournalHistory(**period, search=search, filters=filters))

    assert len(first["events"]) == 20
    assert first["events"][0]["client"] == "192.0.2.1"
    assert first["events"][0]["client_group"] == "Гости"
    assert first["next_cursor"] == {"time_ms": timestamp, "event_id": str(UUID(int=2))}
    sql = query.call_args.args[0]
    params = query.call_args.kwargs["parameters"]
    assert search not in sql and params["search"] == search
    assert "NOT arrayExists" in sql and params["filter0"] == "SERVFAIL"
    assert params["limit"] == 21

    query.return_value.result_rows = rows[-1:]
    second = journals.paged_queries(journals.JournalHistory(
        **period, snapshot_ms=first["snapshot_ms"], before=first["next_cursor"],
    ))
    params = query.call_args.kwargs["parameters"]
    assert params["snapshot"] == first["snapshot_ms"]
    assert params["before_id"] == str(UUID(int=2))
    assert params["before_ms"] == timestamp
    assert second["next_cursor"] is None


def test_history_requires_snapshot_for_cursor(monkeypatch):
    monkeypatch.setattr(journals.dns_settings, "require_setup_token", Mock())
    request = journals.JournalHistory(before={"time_ms": 0, "event_id": str(UUID(int=1))})
    with pytest.raises(HTTPException, match="invalid_dns_history_snapshot"):
        journals.paged_queries(request)


@pytest.mark.parametrize("field,value", [("name", "1"), ("latency", "NaN"), ("latency", "slow")])
def test_history_rejects_invalid_numeric_filters(field, value):
    with pytest.raises(ValidationError):
        journals.HistoryCondition(field=field, operator="gt", value=value)
