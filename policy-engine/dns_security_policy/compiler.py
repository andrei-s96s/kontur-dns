from __future__ import annotations

from ipaddress import ip_address, ip_network
from typing import Iterable

from .models import Action, Decision, Match, Rule, TERMINAL_ACTIONS
from .normalize import domain_matches, normalize_domain


class PolicyEngine:
    """Deterministic in-memory evaluator for an immutable policy revision."""

    def __init__(self, rules: Iterable[Rule]) -> None:
        self._rules = tuple(sorted(rules, key=lambda rule: rule.position))
        positions = [rule.position for rule in self._rules]
        if len(set(positions)) != len(positions):
            raise ValueError("rule positions must be unique")

    def lookup(self, *, domain: str, client_ip: str, qtype: str) -> Decision:
        normalized_domain = normalize_domain(domain)
        normalized_qtype = qtype.upper()
        client = ip_address(client_ip)
        matches: list[Match] = []

        for rule in self._rules:
            if not rule.enabled or not self._matches(rule, normalized_domain, client, normalized_qtype):
                continue
            current_match = Match(rule.rule_id, rule.name, rule.action)
            matches.append(current_match)
            if rule.action in TERMINAL_ACTIONS:
                return Decision(
                    rule.action,
                    rule.rule_id,
                    rule.name,
                    tuple(matches),
                    normalized_domain,
                )

        return Decision(Action.ALLOW, None, "Default Allow", tuple(matches), normalized_domain)

    @staticmethod
    def _matches(rule: Rule, domain: str, client, qtype: str) -> bool:
        if rule.domains and not any(domain_matches(pattern, domain) for pattern in rule.domains):
            return False
        if rule.qtypes and qtype not in {item.upper() for item in rule.qtypes}:
            return False
        if rule.source_networks and not any(client in ip_network(network) for network in rule.source_networks):
            return False
        return True
