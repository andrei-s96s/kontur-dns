from types import SimpleNamespace
from unittest.mock import Mock

import dns.flags
import dns.message
import dns.rrset
import pytest
from fastapi import HTTPException

from dns_security_api import ad_zones


def entry(**attributes):
    return SimpleNamespace(entry_attributes_as_dict=attributes)


def test_catalog_deduplicates_and_keeps_partial_results():
    connection = SimpleNamespace()

    def search(base, *_args, **_options):
        connection.result = {"result": 0}
        if not base:
            connection.entries = [entry(
                namingContexts=["DC=example,DC=test", "DC=DomainDnsZones,DC=example,DC=test",
                                "CN=Configuration,DC=example,DC=test"],
                defaultNamingContext=["DC=example,DC=test"],
                configurationNamingContext=["CN=Configuration,DC=example,DC=test"],
            )]
        elif base.startswith("CN=MicrosoftDNS,DC=DomainDnsZones"):
            connection.entries = [entry(name=["example.test", "1.168.192.in-addr.arpa", "..TrustAnchors"])]
        else:
            connection.result = {"result": 4}
            connection.entries = [entry(name=["EXAMPLE.TEST", "_msdcs.example.test"])]

    connection.search = Mock(side_effect=search)
    assert ad_zones.directory_zones(connection) == (
        ["1.168.192.in-addr.arpa", "_msdcs.example.test", "example.test"], True,
    )
    assert connection.search.call_count == 3


def test_authority_requires_aa_and_exact_soa_owner(monkeypatch):
    def answer(request, *_args, **_kwargs):
        response = dns.message.make_response(request)
        assert not request.flags & dns.flags.RD
        if mode != "recursive":
            response.flags |= dns.flags.AA
        owner = "parent.test." if mode == "parent" else "example.test."
        response.answer.append(dns.rrset.from_text(
            owner, 300, "IN", "SOA", "ns.example.test. hostmaster.example.test. 1 600 60 3600 60",
        ))
        return response, False

    monkeypatch.setattr(ad_zones.dns.query, "udp_with_fallback", answer)
    for mode in ("recursive", "parent", "authoritative"):
        assert ad_zones.authoritative_soa("example.test", "192.0.2.53") == (mode == "authoritative")


def test_schedule_respects_interval_and_keeps_last_complete_catalog(monkeypatch, tmp_path):
    config = {"directory_revision": "test", "ldap": {"enabled": True, "directory_type": "active_directory"}}
    connection = SimpleNamespace(socket=SimpleNamespace(getpeername=lambda: ("192.0.2.53", 636)))
    bind = Mock(return_value=(None, connection))
    catalog = Mock(side_effect=[
        (["first.test", "removed.test"], False),
        (["first.test"], True),
        (["first.test", "new.test"], False),
    ])
    monkeypatch.setattr(ad_zones.storage, "STATE", tmp_path)
    monkeypatch.setattr(ad_zones.integrations, "read_config", lambda: config)
    monkeypatch.setattr(ad_zones.integrations, "_service_connection", bind)
    monkeypatch.setattr(ad_zones.integrations, "_close_directory", Mock())
    monkeypatch.setattr(ad_zones, "directory_zones", catalog)
    monkeypatch.setattr(ad_zones, "authoritative_soa", lambda *_: True)

    ad_zones.scheduled_scan()
    assert not bind.called
    ad_zones.write_state("ad-zone-schedule.json", {"interval_hours": 1})
    ad_zones.scheduled_scan()
    ad_zones.scheduled_scan()
    assert bind.call_count == 1
    assert ad_zones.schedule_status()["last_success"]
    assert not ad_zones.scan(config)["missing"]
    assert ad_zones.scan(config)["missing"] == ["removed.test"]
    assert ad_zones.schedule_status()["result"]["added"] == ["new.test"]

    bind.side_effect = OSError()
    with pytest.raises(HTTPException, match="ad_zone_catalog_unavailable"):
        ad_zones.scan(config)
    assert ad_zones.schedule_status()["result"]["missing"] == ["removed.test"]
