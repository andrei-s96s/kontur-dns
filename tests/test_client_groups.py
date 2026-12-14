from uuid import uuid4

import pytest
from pydantic import ValidationError

from dns_security_api.dns_settings import Settings
from dns_security_api.policy_preview import Query, preview


def test_named_profiles_use_most_specific_network_and_preserve_unassigned_clients():
    guest, staff = uuid4(), uuid4()
    source = {
        "filter_profiles": [{"id": guest, "name": "Гости"}, {"id": staff, "name": "Сотрудники"}],
        "client_groups": [
            {"id": uuid4(), "name": "Wi-Fi", "networks": ["192.0.2.211/24"], "profile_id": guest},
            {"id": uuid4(), "name": "Тестовый клиент", "networks": ["192.0.2.10"], "profile_id": staff},
        ],
        "rules": [
            {"name": "В гостевой сети", "target": "example.org", "action": "block", "profile_id": guest},
            {"name": "Для сотрудников", "target": "example.org", "action": "monitor", "profile_id": staff},
        ],
    }
    settings = Settings.model_validate(source)

    def decision(address):
        return preview(settings, Query(name="example.org", client_ip=address, qtype="A"), {})["decision"]

    assert decision("192.0.2.11")["action"] == "block"
    assert decision("192.0.2.10")["rule_name"] == "Для сотрудников"
    assert decision("192.0.2.10")["client_group"] == "Тестовый клиент"
    assert decision("198.51.100.1")["client_group"] is None
    assert decision("198.51.100.1")["action"] == "allow"
    source["client_groups"][1]["networks"] = ["192.0.2.0/24"]
    with pytest.raises(ValidationError, match="multiple groups"):
        Settings.model_validate(source)
