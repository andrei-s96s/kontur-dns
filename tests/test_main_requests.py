"""Non-API probes must not mutate session state outside the restore barrier."""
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
