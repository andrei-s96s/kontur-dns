from types import SimpleNamespace
from unittest.mock import Mock

import dns.flags
import dns.message
import dns.rrset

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
