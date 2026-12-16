import unittest
from unittest.mock import Mock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from dns_security_api import main, storage


class RetentionTests(unittest.TestCase):
    def setUp(self):
        config = patch.object(storage, "CONFIG")
        config.start().exists.return_value = True
        self.addCleanup(config.stop)
        admin = patch.object(storage, "admin_client")
        self.client = admin.start().return_value
        self.addCleanup(admin.stop)

    def schema(self, *rules):
        self.client.query.side_effect = [
            Mock(result_rows=[(f"MergeTree ORDER BY timestamp TTL {rule} SETTINGS ttl_only_drop_parts = 1",)])
            for rule in rules
        ]

    def test_read_and_shorten(self):
        self.schema("timestamp + toIntervalDay(90)", "timestamp + INTERVAL 30 DAY DELETE")
        change = storage.RetentionChange(days=30, expected_days=90, confirm_shortening=True)
        self.assertEqual(main.retention_policy(change), {"days": 30})
        self.client.command.assert_called_once_with("ALTER TABLE dns_events MODIFY TTL timestamp + INTERVAL 30 DAY")

    def test_preserve_custom_stale_and_unconfirmed(self):
        for rule in ["timestamp + toIntervalDay(90) DELETE WHERE x", "timestamp + toIntervalDay(60)",
                     "timestamp + toIntervalDay(90)", "timestamp + toIntervalDay(90), timestamp + toIntervalDay(100)"]:
            self.schema(rule)
            with self.assertRaises(HTTPException) as error:
                main.retention_policy(storage.RetentionChange(days=30, expected_days=90))
            self.assertEqual(error.exception.status_code, 409)
        self.client.command.assert_not_called()

    def test_verify_extension(self):
        self.schema("timestamp + toIntervalDay(90)", "timestamp + toIntervalDay(90)")
        with self.assertRaises(HTTPException) as error:
            main.retention_policy(storage.RetentionChange(days=120, expected_days=90))
        self.assertEqual(error.exception.detail, "retention_unverified")

    def test_invalid(self):
        for value in (0, -1, True, 1.5, "30", 36501):
            with self.assertRaises(ValidationError):
                storage.RetentionChange(days=value, expected_days=90)

    def test_permission_and_audit(self):
        from fastapi.testclient import TestClient
        path = "/api/v1/settings/clickhouse/retention"
        api = TestClient(main.app, headers={"x-console-role": "administrator"})
        principal = {"username": "test", "role": "administrator"}
        with (patch.object(main.users, "principal_from_cookie", return_value=principal),
              patch.object(main.access_control, "role_catalog", return_value={"administrator": {}}),
              patch.object(main.access_control, "has_permission", return_value=False) as permission,
              patch.object(main.dns_settings, "require_setup_token") as token,
              patch.object(main.journals, "record") as audit):
            body = {"days": 120, "expected_days": 90}
            self.assertEqual(api.put(path, json=body).status_code, 403)
            permission.assert_called_with(principal, "clickhouse_manage")
            audit.assert_not_called()
            permission.return_value = True
            self.schema("timestamp + toIntervalDay(90)", "timestamp + toIntervalDay(120)")
            response = api.put(path, json=body, headers={"X-Setup-Token": "test"})
            self.assertEqual(response.json(), {"days": 120})
            token.assert_called_once_with("test")
            audit.assert_called_once_with("Изменение срока хранения DNS-событий", "test", 200)
