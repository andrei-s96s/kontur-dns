import pytest
from fastapi import HTTPException

from dns_security_api.main import _analytics_window


def test_adjacent_windows():
    start, end, params = _analytics_window("24", 1735689600000, 86400)
    previous = _analytics_window("24", int(start.timestamp() * 1000), params["span"])
    assert previous[1] == start
    assert start - previous[0] == end - start


@pytest.mark.parametrize("span", [0, -24, 25, 604824, None, "24"])
def test_bad_window(span):
    with pytest.raises(HTTPException) as exc:
        _analytics_window("6", 1735689600000, span)
    assert exc.value.status_code == 422
