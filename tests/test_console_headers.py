"""Console privacy headers must preserve authentication and restore behavior."""
import unittest
from unittest.mock import patch

import httpx

from dns_security_api import main, users


class ConsoleHeaders(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main.app),
            base_url="https://test",
            cookies={"dns_console_session": "fixture"},
            headers={"X-Console-Role": "administrator"},
        )
        self.addAsyncCleanup(self.client.aclose)

    def check_headers(self, response, status):
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    async def test_authenticated_access_and_session(self):
        principal = {"role": "administrator", "id": "example", "username": "example"}
        with patch.object(users, "principal_from_cookie", return_value=principal):
            access = await self.client.get("/api/v1/settings/access")
            self.check_headers(access, 200)
            self.assertEqual(access.json()["username"], "example")
            session = await self.client.get("/api/v1/auth/session")
            self.check_headers(session, 204)
            self.assertEqual(session.headers["X-Console-Role"], "administrator")
            self.assertEqual(session.headers["X-Console-MFA-Enrollment"], "0")

    async def test_access_denied(self):
        with patch.object(users, "principal_from_cookie", return_value=None):
            self.check_headers(await self.client.get("/api/v1/settings/access"), 401)

    async def test_restore_retry(self):
        with patch.object(main.full_backup, "begin_mutation", return_value=False):
            response = await self.client.get("/api/v1/settings/access")
            self.check_headers(response, 503)
            self.assertEqual(response.headers["Retry-After"], "3")
