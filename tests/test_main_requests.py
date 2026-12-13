"""Non-API probes must not mutate session state outside the restore barrier."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
from dns_security_api import access_control, main, storage, users
from fastapi import HTTPException
from unittest.mock import Mock


class PublicProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_validation_does_not_echo_password_input(self):
        secret = 'PrivatePasswordFixture' * 60
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='https://test') as client:
            response = await client.post('/api/v1/auth/login', json={'username': 'admin', 'password': secret})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn('PrivatePasswordFixture', response.text)
        self.assertNotIn('input', response.json()['detail'][0])

    async def test_clickhouse_revoked_session_cannot_persist_after_connection_check(self):
        settings = storage.ClickHouseSettings(host='clickhouse', port=8443, username='fixture', password='fixture')
        with patch.object(main.dns_settings, 'require_setup_token'), patch.object(storage, 'connect', return_value=Mock()), patch.object(storage, 'initialize'), patch.object(storage, 'save_settings') as save, patch.object(users, 'require_current_session', side_effect=HTTPException(401, 'login_required')):
            with self.assertRaises(HTTPException) as error:
                main.configure_clickhouse(settings, x_setup_token='fixture', dns_console_session='revoked')
            self.assertEqual(error.exception.status_code, 401)
            save.assert_not_called()

    async def test_health_and_openapi_do_not_resolve_or_refresh_cookie(self):
        with patch.object(users, 'principal_from_cookie') as resolve:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='https://test') as client:
                for path in ('/healthz', '/openapi.json'):
                    response = await client.get(path, headers={'Cookie': 'dns_console_session=fixture'})
                    self.assertEqual(response.status_code, 200)
            resolve.assert_not_called()

    async def test_monitoring_distinguishes_running_pending_and_stale_dns(self):
        with TemporaryDirectory() as directory, \
                patch.object(main.dns_settings, "STATUS", Path(directory)), \
                patch.object(main.dns_settings, "settings", return_value=SimpleNamespace(revision="current")), \
                patch.object(users, "principal_from_cookie") as resolve:
            snapshot = Path(directory) / "status.json"
            status = {"state": "running", "revision": "current", "updated_at": time(),
                      "logs": ["private hostname"], "stats": {"questions": 7, "servfail-answers": 1},
                      "upstream_health": [{"state": "healthy", "address": "192.0.2.8"}, {"state": "unhealthy"}]}
            snapshot.write_text(json.dumps(status))
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
                self.assertEqual((await client.get("/readyz")).status_code, 200)
                response = await client.get("/metrics")
                self.assertIn("text/plain; version=0.0.4", response.headers["content-type"])
                self.assertIn("kontur_dns_queries_total 7\n", response.text)
                self.assertIn("kontur_dns_servfail_responses_total 1\n", response.text)
                self.assertIn("kontur_dns_upstreams_healthy 1\n", response.text)
                self.assertNotIn("192.0.2.8", response.text)
                self.assertNotIn("private hostname", response.text)
                status["revision"] = "previous"
                snapshot.write_text(json.dumps(status))
                response = await client.get("/readyz")
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.json()["status"], "dns_revision_pending")
                status["updated_at"] = time() - 60
                snapshot.write_text(json.dumps(status))
                self.assertEqual((await client.get("/healthz")).status_code, 200)
                self.assertEqual((await client.get("/readyz")).json()["status"], "resolver_unavailable")
                response = await client.get("/metrics")
                self.assertIn("kontur_dns_ready 0\n", response.text)
                self.assertNotIn("kontur_dns_queries_total", response.text)
            resolve.assert_not_called()
