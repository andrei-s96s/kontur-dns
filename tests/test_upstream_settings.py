"""API compatibility for default-upstream selection modes."""

import unittest

from pydantic import ValidationError

from dns_security_api.dns_settings import Settings, Snapshot


class UpstreamSettingsTests(unittest.TestCase):
    def test_single_label_forwarding_requires_parallel_default_upstreams(self):
        internal = {"address": "192.168.50.53"}
        for settings in ({}, {"upstream_mode": "parallel"}):
            with self.assertRaises(ValidationError):
                Settings.model_validate({**settings, "single_label_forwarder": internal})
        settings = Settings.model_validate({
            "upstream_mode": "parallel",
            "upstreams": [{"address": "192.0.2.53"}],
            "single_label_forwarder": internal,
        })
        self.assertEqual(settings.single_label_forwarder.port, 53)
        self.assertEqual(Settings.model_validate_json(settings.model_dump_json()), settings)

    def test_single_label_suffix_uses_matching_forward_zone(self):
        server = {"address": "192.168.50.53"}
        settings = {
            "upstream_mode": "parallel",
            "upstreams": [{"address": "192.0.2.53"}],
            "single_label_forwarder": server,
            "single_label_suffix": "CORP.EXAMPLE.",
        }
        with self.assertRaises(ValidationError):
            Settings.model_validate(settings)
        configured = Settings.model_validate({
            **settings, "forwarding": [{"zone": "corp.example", "servers": [server]}],
        })
        self.assertEqual(configured.single_label_suffix, "corp.example")

    def test_old_snapshot_keeps_native_balanced_selection(self):
        snapshot = Snapshot.model_validate({
            "revision": "before-upstream-modes",
            "settings": {"upstreams": [{"address": "192.0.2.53"}]},
        })
        self.assertEqual(snapshot.settings.upstream_mode, "balanced")
        self.assertEqual(snapshot.settings.upstreams[0].port, 53)
        self.assertEqual(snapshot.settings.upstreams[0].transport, "auto")
        self.assertEqual(snapshot.settings.upstreams[0].priority, "primary")

    def test_backup_needs_a_primary_and_parallel_mode(self):
        backup = {"address": "192.0.2.54", "priority": "backup"}
        with self.assertRaises(ValidationError):
            Settings.model_validate({"upstream_mode": "parallel", "upstreams": [backup]})
        with self.assertRaises(ValidationError):
            Settings.model_validate({"upstreams": [{"address": "192.0.2.53"}, backup]})
        settings = Settings.model_validate({
            "upstream_mode": "parallel", "upstreams": [{"address": "192.0.2.53"}, backup],
        })
        self.assertEqual([row.priority for row in settings.upstreams], ["primary", "backup"])

    def test_explicit_transports_require_parallel_mode_and_can_be_mixed(self):
        upstreams = [
            {"address": "192.0.2.53", "transport": "tcp"},
            {"address": "192.0.2.54", "transport": "udp_tcp_parallel"},
        ]
        with self.assertRaises(ValidationError):
            Settings.model_validate({"upstreams": upstreams})
        settings = Settings.model_validate({"upstream_mode": "parallel", "upstreams": upstreams})
        restored = Settings.model_validate_json(settings.model_dump_json())
        self.assertEqual([server.transport for server in restored.upstreams], ["tcp", "udp_tcp_parallel"])

    def test_encrypted_transports_can_share_address_and_port(self):
        settings = Settings.model_validate({
            "upstream_mode": "parallel",
            "upstreams": [
                {"address": "2001:db8::53", "transport": "dot"},
                {"address": "2001:db8::53", "transport": "doq", "tls_name": "RESOLVER.EXAMPLE."},
                {"address": "2001:db8::53", "transport": "doh", "doh_path": "/resolver"},
                {"address": "2001:db8::53", "transport": "udp"},
            ],
        })
        self.assertEqual([server.port for server in settings.upstreams], [853, 853, 443, 53])
        self.assertEqual(settings.upstreams[0].tls_name, "2001:db8::53")
        self.assertEqual(settings.upstreams[1].tls_name, "resolver.example")
        self.assertEqual(Settings.model_validate_json(settings.model_dump_json()), settings)
        with self.assertRaises(ValidationError):
            Settings.model_validate({
                "upstream_mode": "parallel",
                "upstreams": [{"address": "192.0.2.53", "transport": "doh", "doh_path": "/dns-query?x=1"}],
            })

    def test_modes_round_trip_without_changing_forwarding_zones(self):
        for mode in ("balanced", "parallel"):
            with self.subTest(mode=mode):
                settings = Settings.model_validate({
                    "upstream_mode": mode,
                    "upstreams": [{"address": "192.0.2.53"}, {"address": "2001:db8::53"}],
                    "forwarding": [{
                        "zone": "1.168.192.in-addr.arpa",
                        "servers": [{"address": "192.168.1.53"}],
                        "recursive": False,
                    }],
                })
                restored = Settings.model_validate_json(settings.model_dump_json())
                self.assertEqual(restored, settings)
                self.assertEqual(restored.forwarding[0].zone, "1.168.192.in-addr.arpa")
                self.assertFalse(restored.forwarding[0].recursive)

    def test_independent_recursion_preserves_saved_selection(self):
        settings = Settings(upstreams=[], upstream_mode="parallel")
        self.assertEqual(settings.upstreams, [])
        self.assertEqual(settings.upstream_mode, "parallel")

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValidationError):
            Settings(upstream_mode="fastest-ip")

    def test_duplicate_upstream_does_not_amplify_parallel_queries(self):
        with self.assertRaises(ValidationError):
            Settings(upstreams=[{"address": "192.0.2.53"}, {"address": "192.0.2.53", "port": 53}])


if __name__ == "__main__":
    unittest.main()
