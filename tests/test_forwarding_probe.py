from types import SimpleNamespace

import dns.flags
import dns.message
import dns.rrset
import pytest
from pydantic import ValidationError

from dns_security_api import forwarding_probe as probe


def test_reverse_check_validates_target_and_queries_both_record_types(monkeypatch):
    rule = {"zone": "1.30.172.in-addr.arpa", "recursive": False,
            "servers": [{"address": "192.0.2.53", "port": 8053}]}
    with pytest.raises(ValidationError):
        probe.ForwardingCheck(rule=rule, ptr_address="172.30.2.250")
    monkeypatch.setattr(probe, "users", SimpleNamespace(principal_from_cookie=lambda _: object()))
    monkeypatch.setattr(probe.access_control, "require_permission", lambda *_: None)

    def answer(request, address, **options):
        assert address == "192.0.2.53" and options["port"] == 8053
        assert not request.flags & dns.flags.RD
        response = dns.message.make_response(request)
        response.flags |= dns.flags.AA
        name, kind = request.question[0].name, request.question[0].rdtype
        value = "dc.example.test." if kind == dns.rdatatype.PTR else "ns.example.test. hostmaster.example.test. 1 600 60 3600 60"
        response.answer.append(dns.rrset.from_text(name, 300, "IN", kind, value))
        return response, False

    monkeypatch.setattr(probe.dns.query, "udp_with_fallback", answer)
    result = probe.check_forwarding(probe.ForwardingCheck(rule=rule, ptr_address="172.30.1.250"))["results"][0]
    assert result["soa"]["authoritative"] is True
    assert result["ptr"]["records"] == ["dc.example.test."]
