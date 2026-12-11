import unittest

from dns_security_policy import Action, PolicyEngine, Rule
from dns_security_policy.normalize import domain_matches, normalize_domain


class DomainNormalizationTests(unittest.TestCase):
    def test_normalizes_unicode_and_root_dot(self) -> None:
        self.assertEqual(normalize_domain(" Пример.РФ. "), "xn--e1afmkfd.xn--p1ai")

    def test_domain_patterns_respect_dns_label_boundaries(self) -> None:
        cases = (
            ("example.org", "example.org", True),
            ("example.org", "www.example.org", False),
            ("*.example.org", "www.example.org", True),
            ("*.example.org", "example.org", False),
            (".example.org", "example.org", True),
            (".example.org", "www.example.org", True),
            (".example.org", "notexample.org", False),
        )
        for pattern, domain, expected in cases:
            with self.subTest(pattern=pattern, domain=domain):
                self.assertIs(domain_matches(pattern, domain), expected)


class PolicyTests(unittest.TestCase):
    def test_first_terminal_match_wins(self) -> None:
        engine = PolicyEngine(
            [
                Rule("allow narrow", Action.ALLOW, 10, domains=("safe.example.org",)),
                Rule("block suffix", Action.BLOCK, 20, domains=(".example.org",)),
            ]
        )
        decision = engine.lookup(domain="safe.example.org", client_ip="192.0.2.1", qtype="A")
        self.assertIs(decision.action, Action.ALLOW)
        self.assertEqual(decision.final_rule_name, "allow narrow")

    def test_log_continue_does_not_bypass_following_block(self) -> None:
        engine = PolicyEngine(
            [
                Rule("observe", Action.LOG_CONTINUE, 10, domains=(".example.org",)),
                Rule("block", Action.BLOCK, 20, domains=("bad.example.org",)),
            ]
        )
        decision = engine.lookup(domain="bad.example.org", client_ip="192.0.2.1", qtype="AAAA")
        self.assertIs(decision.action, Action.BLOCK)
        self.assertEqual([match.rule_name for match in decision.matched_rules], ["observe", "block"])

    def test_default_allow_when_no_rule_matches(self) -> None:
        decision = PolicyEngine([]).lookup(
            domain="example.org", client_ip="2001:db8::1", qtype="MX"
        )
        self.assertIs(decision.action, Action.ALLOW)
        self.assertEqual(decision.final_rule_name, "Default Allow")


if __name__ == "__main__":
    unittest.main()
