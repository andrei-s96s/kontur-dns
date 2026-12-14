"""Offline checks for migration probes and private bootstrap preparation."""
import importlib.util
import json
from pathlib import Path
import socket
import struct
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dns_probe import name_wire, parse, query, read_name, receive_exact

spec = importlib.util.spec_from_file_location('prepare_host', Path(__file__).with_name('prepare-host.py'))
prepare_host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare_host)
spec_probe = importlib.util.spec_from_file_location('preflight', Path(__file__).with_name('preflight.py'))
preflight = importlib.util.module_from_spec(spec_probe)
spec_probe.loader.exec_module(preflight)
spec_client = importlib.util.spec_from_file_location('client_probe', Path(__file__).with_name('client-probe.py'))
client_probe = importlib.util.module_from_spec(spec_client)
spec_client.loader.exec_module(client_probe)
spec_sync = importlib.util.spec_from_file_location('node_sync_cli', Path(__file__).with_name('node-sync.py'))
node_sync_cli = importlib.util.module_from_spec(spec_sync)
spec_sync.loader.exec_module(node_sync_cli)


class NodeSyncCliTests(unittest.TestCase):
    def test_reconcile_does_not_republish_an_applied_source_or_overwrite_drift(self):
        status = {
            "last_peer_sequence": 1, "last_peer_state": "staged", "last_peer_source_revision": "initial",
            "last_peer_local_revision": "a" * 32, "local_revision": "a" * 32,
            "applied_revision": "a" * 32, "runtime_state": "running",
        }
        self.assertEqual(node_sync_cli.follow_status(status, "initial")["state"], "synchronized")
        self.assertIsNone(node_sync_cli.follow_status(status, "b" * 32))
        with self.assertRaisesRegex(ValueError, "locally"):
            node_sync_cli.follow_status({**status, "local_revision": "c" * 32}, "b" * 32)
        with self.assertRaisesRegex(ValueError, "not serving"):
            node_sync_cli.follow_status({**status, "runtime_state": "offline"}, "b" * 32)


class ProbeTests(unittest.TestCase):
    def test_client_watch_logs_failure_partial_recovery_and_recovery_once(self):
        report = {"resolver": "192.0.2.1", "port": 53, "time": "now", "checks": [
            {"case": "short", "name": "dc.", "transport": mode, "ok": ok}
            for mode, ok in (("udp", False), ("tcp", True))
        ]}
        with TemporaryDirectory() as directory, patch("builtins.print") as log:
            state = Path(directory) / "state.json"
            client_probe.transition(report, state)
            client_probe.transition(report, state)
            report["checks"][1]["ok"] = False
            client_probe.transition(report, state)
            report["checks"][0]["ok"] = True
            client_probe.transition(report, state)
            report["checks"][1]["ok"] = True
            client_probe.transition(report, state)
            client_probe.transition(report, state)
            events = [json.loads(call.args[0]) for call in log.call_args_list]
            self.assertEqual([event["event"] for event in events],
                             ["failure", "failure", "partial_recovery", "recovery"])
            self.assertEqual(events[2]["remaining_failures"], ["short/tcp"])
            self.assertEqual(events[3]["recovered"], ["short/tcp"])
            self.assertEqual(json.loads(state.read_text())["failed"], [])

    def test_client_probe_requires_the_expected_alias_and_address_without_tcp_fallback(self):
        records = [
            {"name": "dc.", "type": 5, "data": "dc.internal.", "section": "answer"},
            {"name": "dc.internal.", "type": 1, "data": "192.0.2.2", "section": "additional"},
            {"name": "other.internal.", "type": 1, "data": "192.0.2.2", "section": "answer"},
        ]
        response = {"rcode": 0, "truncated": False, "latency_ms": 1, "records": records}
        with patch.object(client_probe, "query", return_value=response) as send:
            def check(transport="udp"):
                return client_probe.check("192.0.2.1", 53, "dc.", transport, 2, "192.0.2.2", "dc.internal.")
            self.assertEqual(check()["error"], "unexpected_address")
            send.assert_called_once_with("192.0.2.1", 53, "dc.", tcp=False, timeout=2, tcp_fallback=False)
            records[1]["section"] = "answer"
            self.assertTrue(check("tcp")["ok"])
            response["truncated"] = True
            self.assertEqual(check()["error"], "truncated_response")
            response["truncated"] = False
            records[0]["data"] = "different.internal."
            self.assertEqual(check()["error"], "unexpected_cname")

    def test_preflight_requires_requested_records_not_only_noerror(self):
        args = SimpleNamespace(resolver='127.0.0.1', port=53, query='example.org', authoritative=True,
            bootstrap='192.0.2.53', zone='example.org', host=False)
        def reply(host, port, name, kind=1, **kwargs):
            if kind == 2:
                return {'records': [{'type': 2, 'data': 'ns.example.org.'}]}
            if name == 'ns.example.org.':
                return {'records': [{'type': 1, 'data': '192.0.2.54'}]}
            if kind == 6:
                return {'rcode': 0, 'aa': True, 'records': [], 'answers': 0}
            return {'rcode': 0, 'answers': 1, 'records': [{'type': 5, 'section': 'answer'}]}
        with patch.object(preflight, 'query', side_effect=reply), patch.object(preflight, 'route', return_value=[]):
            result = preflight.run(args)
        self.assertFalse(result['ready'])
        self.assertEqual([row['status'] for row in result['checks']], ['failed', 'failed', 'failed'])

    def response(self, name='example.org.', kind=1):
        question = name_wire(name) + struct.pack('!HH', kind, 1)
        return struct.pack('!6H', 42, 0x8180, 1, 1, 0, 0) + question + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('192.0.2.1')

    def test_valid_question_and_compressed_record(self):
        answer = parse(self.response(), 42, 'EXAMPLE.org', 1)
        self.assertEqual(answer['records'][0]['data'], '192.0.2.1')
        self.assertEqual(answer['records'][0]['name'], 'example.org.')
        self.assertEqual(parse(self.response('пример.рф.'), 42, 'пример.рф', 1)['answers'], 1)

    def test_malformed_and_mismatched_packets(self):
        packet = self.response()
        for args in [(packet, 43, 'example.org', 1), (packet, 42, 'different.org', 1),
                     (packet, 42, 'example.org', 28), (packet[:-1], 42, 'example.org', 1)]:
            with self.assertRaises(ValueError):
                parse(*args)
        with self.assertRaises(ValueError):
            read_name(b'\xc0\x00', 0)
        with self.assertRaises(ValueError):
            name_wire('a' * 64 + '.example')

    def test_tcp_partial_reads_and_eof(self):
        class Connection:
            chunks = [b'ab', b'cd', b'']
            def recv(self, count):
                return self.chunks.pop(0)
        connection = Connection()
        self.assertEqual(receive_exact(connection, 4), b'abcd')
        with self.assertRaises(OSError):
            receive_exact(connection, 1)

    def test_truncated_record_can_trigger_tcp_retry_but_wrong_opcode_is_rejected(self):
        packet = bytearray(self.response()[:-2])
        packet[2] |= 2
        self.assertTrue(parse(bytes(packet), 42, 'example.org', 1)['truncated'])
        packet[2] |= 8
        with self.assertRaises(ValueError):
            parse(bytes(packet), 42, 'example.org', 1)

    def test_probe_separates_blocked_socket_creation_from_dns_exchange(self):
        packet = self.response()
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                clock = [0.0]
                class Connection:
                    data = len(packet).to_bytes(2, 'big') + packet
                    reads = 0
                    def __enter__(self): return self
                    def __exit__(self, *args): pass
                    def settimeout(self, value): pass
                    def connect(self, address): clock[0] += .002
                    def send(self, payload): clock[0] += .001
                    sendall = send
                    def recv(self, count):
                        clock[0] += .004
                        self.reads += 1
                        if not tcp: return packet
                        chunk, self.data = self.data[:count], self.data[count:]
                        return chunk
                def create_socket(*args):
                    clock[0] += 7.5  # Host audit can block before a socket exists.
                    return Connection()
                with patch('dns_probe.monotonic', side_effect=lambda: clock[0]), \
                        patch('dns_probe.secrets.randbits', return_value=42), \
                        patch('dns_probe.socket.socket', side_effect=create_socket):
                    result = query('127.0.0.1', 5354, 'example.org', tcp=tcp)
                self.assertEqual(result['answers'], 1)
                self.assertEqual(result['socket_setup_ms'], 7500)
                self.assertEqual(result['dns_exchange_ms'], 9 if tcp else 5)
                self.assertEqual(result['latency_ms'], 7511 if tcp else 7507)


class PreparationTests(unittest.TestCase):
    def test_plan_writes_nothing_and_bad_addresses_rejected(self):
        with TemporaryDirectory() as root:
            output = Path(root) / 'private'
            plan = prepare_host.prepare('192.168.50.10', '192.168.50.0/24', 18741, output)
            self.assertFalse(plan['writes'])
            self.assertFalse(output.exists())
            for address, network in [('8.8.8.8', '8.8.8.0/24'), ('127.0.0.1', '127.0.0.0/8'), ('192.168.51.1', '192.168.50.0/24'),
                    ('0.0.0.0', '0.0.0.0/8'), ('192.168.50.0', '192.168.50.0/24'), ('192.168.50.255', '192.168.50.0/24'),
                    ('255.255.255.255', '255.255.255.255/32'), ('169.254.1.2', '169.254.0.0/16')]:
                with self.assertRaises(ValueError):
                    prepare_host.prepare(address, network, 18741, output)

    def test_write_private_files_and_refuse_overwrite(self):
        def openssl(args, **kwargs):
            Path(args[args.index('-keyout') + 1]).write_text('fixture private key')
            Path(args[args.index('-out') + 1]).write_text('fixture certificate')
            return type('Result', (), {'returncode': 0})()
        with TemporaryDirectory() as root, patch.object(prepare_host.shutil, 'which', return_value='/usr/bin/openssl'), patch.object(prepare_host.subprocess, 'run', side_effect=openssl):
            output = Path(root) / 'private'
            prepare_host.prepare('192.168.50.10', '192.168.50.0/24', 18741, output, write=True)
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            for filename in ('password', 'panel.key', 'operator.conf', 'host.env'):
                self.assertEqual((output / filename).stat().st_mode & 0o777, 0o600)
            original = (output / 'password').read_bytes()
            with self.assertRaises(ValueError):
                prepare_host.prepare('192.168.50.10', '192.168.50.0/24', 18741, output, write=True)
            self.assertEqual((output / 'password').read_bytes(), original)

    def test_link_uses_private_atomic_file_and_never_returns_token(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            (directory / 'host.env').write_text('fixture')
            (directory / 'operator.conf').write_text('old')
            result = type('Result', (), {'returncode': 0, 'stdout': 'Test_Secret-123\n'})()
            with patch.object(prepare_host.subprocess, 'run', return_value=result):
                response = prepare_host.link_panel(directory, directory)
            self.assertNotIn('Test_Secret', str(response))
            self.assertEqual((directory / 'operator.conf').stat().st_mode & 0o777, 0o600)
            result.stdout = 'invalid\nsecret'
            with patch.object(prepare_host.subprocess, 'run', return_value=result), self.assertRaises(ValueError):
                prepare_host.link_panel(directory, directory)
            self.assertIn('Test_Secret-123', (directory / 'operator.conf').read_text())


if __name__ == '__main__':
    unittest.main()
