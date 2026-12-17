"""ClickHouse role separation preserves old installations and checks grants."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pydantic import ValidationError

from dns_security_api import storage


class StorageRoleTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="dns-clickhouse-roles-")
        self.addCleanup(self.directory.cleanup)
        self.state = Path(self.directory.name)
        self.config = self.state / "clickhouse.json"
        self.state_patch = patch.multiple(storage, STATE=self.state, CONFIG=self.config)
        self.state_patch.start()
        self.addCleanup(self.state_patch.stop)
        storage._client_for.cache_clear()
        self.addCleanup(storage._client_for.cache_clear)

    def settings(self, **extra):
        return storage.ClickHouseSettings(host="clickhouse", port=8123, username="admin",
            password="admin-secret", secure=False, **extra)

    def test_old_single_account_remains_usable(self):
        settings = self.settings()
        storage.save_settings(settings)
        self.assertIsNone(json.loads(self.config.read_text())["reader_username"])
        with patch.object(storage.clickhouse_connect, "get_client", return_value=Mock()) as get:
            storage.client(); storage.write_client(); storage.admin_client()
            self.assertEqual([call.kwargs["username"] for call in get.call_args_list], ["admin"] * 3)
            storage.validate_role_clients(settings)
            self.assertEqual(get.call_count, 3)

    def test_reader_writer_use_distinct_credentials_and_verified_grants(self):
        settings = self.settings(reader_username="reader", reader_password="read-secret",
                                 writer_username="writer", writer_password="write-secret")
        clients = [Mock(), Mock(), Mock()]
        for client in clients:
            client.query.return_value = SimpleNamespace(result_rows=[[1]])
        with patch.object(storage.clickhouse_connect, "get_client", side_effect=clients) as get:
            storage.connect(settings)
            storage.validate_role_clients(settings)
            self.assertEqual([call.kwargs["username"] for call in get.call_args_list], ["admin", "reader", "writer"])
            self.assertEqual([call.kwargs["password"] for call in get.call_args_list],
                             ["admin-secret", "read-secret", "write-secret"])
            self.assertIn("SELECT", clients[1].query.call_args.args[0])
            self.assertIn("INSERT", clients[2].query.call_args.args[0])
            clients[1].close.assert_called_once()
            clients[2].close.assert_called_once()
        storage.save_settings(settings)
        for secret in ("admin-secret", "read-secret", "write-secret"):
            self.assertNotIn(secret, self.config.read_text())
        self.assertEqual(storage.connection_data()["writer_password"], "write-secret")
        self.assertEqual(storage.connection_data()["reader_password"], "read-secret")

    def test_partial_or_overprivileged_accounts_and_missing_grant_rejected(self):
        with self.assertRaises(ValidationError):
            self.settings(reader_username="reader", reader_password="secret")
        with self.assertRaises(ValidationError):
            self.settings(reader_username="admin", reader_password="secret",
                          writer_username="writer", writer_password="secret")
        settings = self.settings(reader_username="reader", reader_password="secret",
                                 writer_username="writer", writer_password="secret")
        reader = Mock()
        reader.query.return_value = SimpleNamespace(result_rows=[[0]])
        with patch.object(storage.clickhouse_connect, "get_client", return_value=reader):
            with self.assertRaises(ValueError):
                storage.validate_role_clients(settings)
        reader.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
