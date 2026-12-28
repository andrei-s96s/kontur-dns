"""Exercise restore safety and role enforcement against the real ASGI app.

All configuration, accounts, secrets and journals use temporary directories.
No production services, DNS requests or external storage are involved.
"""
import copy
from contextlib import ExitStack
from http.cookies import SimpleCookie
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import unittest
from unittest.mock import patch

import httpx

from dns_security_api import access_control, auth, dns_backups, dns_settings, journals, main, storage, users


class BackupAndAccessTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = TemporaryDirectory(prefix="kontur-api-test-")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.app_state, self.dns_state, self.status = (root / name for name in ("api", "dns", "status"))
        for directory in (self.app_state, self.dns_state, self.status):
            directory.mkdir()
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        for module, values in (
            (storage, {"STATE": self.app_state, "SETUP_TOKEN": self.app_state / "setup-token", "CONFIG": self.app_state / "clickhouse.json"}),
            (access_control, {"FILE": self.app_state / "access-control.json"}),
            (users, {"USERS_FILE": self.app_state / "users.json", "BOOTSTRAP_DISABLED": self.app_state / "bootstrap-disabled"}),
            (auth, {"PASSWORD_FILE": root / "bootstrap-password"}),
            (journals, {"AUDIT": self.app_state / "audit.json"}),
            (dns_settings, {"STATE": self.dns_state, "SNAPSHOT": self.dns_state / "settings.json", "STATUS": self.status,
                            "CACHE_REQUEST": self.dns_state / "cache-flush.json"}),
            (dns_backups, {"HISTORY": self.app_state / "dns-revisions"}),
        ):
            self.patches.enter_context(patch.multiple(module, **values))
        storage.ensure_setup_token()
        self.setup_token = storage.SETUP_TOKEN.read_text().strip()
        auth.PASSWORD_FILE.write_text("InitialPassword12!")
        initial = dns_settings.Settings.model_validate({"upstreams": [{"address": "192.0.2.53"}],
            "authoritative_zones": [{"name": "corp.example", "serial": 10,
                "records": [{"owner": "www", "kind": "A", "content": "192.0.2.10", "ttl": 300}]}]})
        self.initial = dns_settings.Snapshot(revision="a" * 32, settings=initial)
        dns_settings.publish(dns_settings.SNAPSHOT, self.initial)
        (self.status / "applied.json").write_text(self.initial.model_dump_json())
        (self.status / "status.json").write_text(json.dumps({"updated_at": time(), "state": "running",
            "revision": self.initial.revision, "attempted_revision": self.initial.revision, "error": None}))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="https://test")
        self.addAsyncCleanup(self.client.aclose)
        response = await self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "InitialPassword12!"})
        self.admin_token = self.cookie(response)

    @staticmethod
    def cookie(response):
        assert response.status_code in (200, 204), response.text
        cookie = SimpleCookie()
        cookie.load(response.headers["set-cookie"])
        return cookie[auth.COOKIE].value

    async def call(self, method, path, body=None, *, role="administrator", token=None, **options):
        headers = {"X-Setup-Token": self.setup_token, "X-Console-Role": role,
                   "Cookie": auth.COOKIE + "=" + (token or self.admin_token)}
        return await self.client.request(method, "/api/v1/" + path, json=body, headers=headers, **options)

    async def exported(self):
        response = await self.call("GET", "dns/backups/export")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def account(self, username, role):
        password = "StrongPassword12!"
        created = await self.call("POST", "users", {"username": username, "password": password, "role": role})
        self.assertEqual(created.status_code, 201, created.text)
        login = await self.client.post("/api/v1/auth/login", json={"username": username, "password": password})
        return created.json(), self.cookie(login)

    async def test_export_round_trip_has_no_account_or_connection_secrets(self):
        backup = await self.exported()
        self.assertEqual(set(backup), {"format", "version", "created_at", "source_revision", "settings", "checksum_sha256"})
        parsed, settings = dns_backups.checked_document(backup)
        self.assertEqual(settings, self.initial.settings)
        self.assertNotIn(self.setup_token, json.dumps(backup))
        before = dns_settings.SNAPSHOT.read_bytes()
        preview = await self.call("POST", "dns/backups/validate", backup)
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual(preview.json()["changes"], [])
        self.assertEqual(before, dns_settings.SNAPSHOT.read_bytes())

    async def test_corrupt_or_unsupported_files_never_change_settings(self):
        before = dns_settings.SNAPSHOT.read_bytes()
        backup = await self.exported()
        candidates = [copy.deepcopy(backup) for _ in range(3)]
        candidates[0]["settings"]["blocking_enabled"] = False
        candidates[1]["version"] = 99
        candidates[2]["unexpected"] = "ignored settings are unsafe"
        for candidate in candidates:
            response = await self.call("POST", "dns/backups/restore?expected_revision=" + self.initial.revision, candidate)
            self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(before, dns_settings.SNAPSHOT.read_bytes())

    async def test_restore_archives_both_versions_and_advances_soa_serial(self):
        backup = await self.exported()
        changed = self.initial.settings.model_copy(deep=True)
        changed.authoritative_zones[0].records[0].content = "192.0.2.20"
        saved = await self.call("PUT", "dns/settings", changed.model_dump(mode="json"))
        self.assertEqual(saved.status_code, 202, saved.text)
        new_revision = saved.json()["revision"]
        response = await self.call("POST", "dns/backups/restore?expected_revision=" + new_revision, backup)
        self.assertEqual(response.status_code, 202, response.text)
        zone = response.json()["settings"]["authoritative_zones"][0]
        self.assertEqual(zone["serial"], 12)
        self.assertEqual(zone["records"][0]["content"], "192.0.2.10")
        history = (await self.call("GET", "dns/revisions")).json()
        self.assertEqual(len(history["revisions"]), 3)
        self.assertEqual(history["revisions"][0]["source"], "restore")
        self.assertEqual(history["revisions"][0]["actor"], "admin")
        original = await self.call("GET", "dns/revisions/" + self.initial.revision)
        self.assertEqual(original.json()["settings"], backup["settings"])

    async def test_stale_preview_cannot_overwrite_a_concurrent_save(self):
        backup = await self.exported()
        changed = self.initial.settings.model_copy(update={"blocking_enabled": False})
        saved = await self.call("PUT", "dns/settings", changed.model_dump(mode="json"))
        self.assertEqual(saved.status_code, 202, saved.text)
        before = dns_settings.SNAPSHOT.read_bytes()
        response = await self.call("POST", "dns/backups/restore?expected_revision=" + self.initial.revision, backup)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["detail"], "dns_revision_changed")
        self.assertEqual(before, dns_settings.SNAPSHOT.read_bytes())

    async def test_archive_failure_leaves_current_dns_configuration_intact(self):
        before = dns_settings.SNAPSHOT.read_bytes()
        with patch.object(dns_backups, "archive", side_effect=OSError("disk full")):
            response = await self.call("PUT", "dns/settings", self.initial.settings.model_dump(mode="json"))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(before, dns_settings.SNAPSHOT.read_bytes())

    async def test_unknown_nested_settings_and_oversized_body_are_rejected(self):
        backup = await self.exported()
        backup["settings"]["cache"]["unsupported"] = True
        import hashlib
        backup["checksum_sha256"] = hashlib.sha256(dns_backups.canonical(backup["settings"])).hexdigest()
        rejected = await self.call("POST", "dns/backups/validate", backup)
        self.assertEqual(rejected.status_code, 422)
        self.assertEqual(rejected.json()["detail"], "backup_unknown_settings")
        with patch.object(dns_backups, "MAX_BYTES", 64):
            rejected = await self.call("POST", "dns/backups/validate", backup)
        self.assertEqual(rejected.status_code, 413)

    async def test_only_one_restore_can_use_the_same_preview_revision(self):
        import asyncio
        backup = await self.exported()
        endpoint = "dns/backups/restore?expected_revision=" + self.initial.revision
        responses = await asyncio.gather(self.call("POST", endpoint, backup), self.call("POST", endpoint, backup))
        self.assertEqual(sorted(response.status_code for response in responses), [202, 409])

    async def test_retention_keeps_last_working_revision_when_not_applied(self):
        for index in range(32):
            changed = self.initial.settings.model_copy(deep=True)
            changed.log_queries = bool(index % 2)
            dns_settings.stage_settings(changed, actor="test")
        history = (await self.call("GET", "dns/revisions")).json()
        self.assertEqual(len(history["revisions"]), dns_backups.HISTORY_LIMIT)
        ids = {row["revision"] for row in history["revisions"]}
        self.assertIn(self.initial.revision, ids)
        self.assertIn(dns_settings.settings().revision, ids)

    async def test_read_only_and_operator_permissions_are_enforced_by_api(self):
        backup = await self.exported()
        reader, reader_token = await self.account("reader", "read-only")
        operator, operator_token = await self.account("operator", "operator")
        self.assertEqual((await self.call("GET", "dns/backups/export", role="read-only", token=reader_token)).status_code, 200)
        for path in ("dns/backups/validate", "dns/backups/restore?expected_revision=" + self.initial.revision):
            self.assertEqual((await self.call("POST", path, backup, role="read-only", token=reader_token)).status_code, 403)
        self.assertEqual((await self.call("GET", "dns/revisions", role="administrator", token=reader_token)).status_code, 403)
        self.assertEqual((await self.call("POST", "dns/backups/validate", backup, role="operator", token=operator_token)).status_code, 200)
        self.assertEqual((await self.call("GET", "users", role="operator", token=operator_token)).status_code, 403)
        self.assertEqual((await self.call("PUT", "access/security-policy", {}, role="operator", token=operator_token)).status_code, 403)

    async def test_contacts_do_not_need_password_or_invalidate_current_session(self):
        account, token = await self.account("operator", "operator")
        updated = await self.call("PATCH", "users/me", {"full_name": "Иван Петров", "phone": "+375 29 1234567", "office": "312"}, role="operator", token=token)
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(updated.json()["full_name"], "Иван Петров")
        self.assertEqual((await self.call("GET", "users/me", role="operator", token=token)).status_code, 200)
        rejected = await self.call("PATCH", "users/me", {"password": "NewStrongPassword12!"}, role="operator", token=token)
        self.assertEqual(rejected.status_code, 422)
        changed = await self.call("PATCH", "users/me", {"password": "NewStrongPassword12!", "current_password": "StrongPassword12!"}, role="operator", token=token)
        self.assertEqual(changed.status_code, 200, changed.text)
        self.assertEqual(journals.read_audit()[0]["actor"], "operator")
        self.assertEqual((await self.call("GET", "users/me", role="operator", token=token)).status_code, 401)
        self.assertEqual((await self.call("GET", "users/me", role="operator", token=self.cookie(changed))).status_code, 200)

    async def test_custom_role_cannot_be_deleted_while_assigned_or_escalate_privileges(self):
        role = await self.call("POST", "access/roles", {"name": "Менеджер пользователей", "permissions": ["dns_read", "users_manage"]})
        self.assertEqual(role.status_code, 201, role.text)
        role_id = role.json()["id"]
        account, token = await self.account("manager", role_id)
        deleted = await self.call("DELETE", "access/roles/" + role_id)
        self.assertEqual(deleted.status_code, 409)
        escalated = await self.call("POST", "users", {"username": "newadmin", "password": "StrongPassword12!", "role": "administrator"}, role=role_id, token=token)
        self.assertEqual(escalated.status_code, 403)

    async def test_bootstrap_admin_can_set_password_and_become_managed_administrator(self):
        response = await self.call("PATCH", "users/me", {"username": "admin", "current_password": "InitialPassword12!", "password": "NewStrongPassword12!", "full_name": "Администратор"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["role"], "administrator")
        new_token = self.cookie(response)
        self.assertEqual((await self.call("GET", "users/me")).status_code, 401)
        roles = (await self.call("GET", "access/roles", token=new_token)).json()["roles"]
        self.assertEqual(next(role for role in roles if role["id"] == "administrator")["assigned_users"], 1)
        old_login = await self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "InitialPassword12!"})
        self.assertEqual(old_login.status_code, 401)
        new_login = await self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "NewStrongPassword12!"})
        self.assertEqual(new_login.status_code, 204)

    async def test_bootstrap_contacts_save_without_password_and_survive_migration(self):
        updated = await self.call("PATCH", "users/me", {"username": "admin", "full_name": "Иван Петров", "phone": "+375 29 1234567", "office": "312"})
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertTrue(updated.json()["bootstrap"])
        self.assertFalse(users.bootstrap_disabled())
        self.assertEqual(users._read_users(), [])
        current = await self.call("GET", "users/me")
        self.assertEqual(current.json()["full_name"], "Иван Петров")
        directory = (await self.call("GET", "users")).json()
        self.assertEqual(directory[0]["office"], "312")
        migrated = await self.call("PATCH", "users/me", {"username": "admin", "current_password": "InitialPassword12!", "password": "NewStrongPassword12!"})
        self.assertEqual(migrated.status_code, 200, migrated.text)
        self.assertEqual(migrated.json()["phone"], "+375 29 1234567")

    async def test_last_custom_administrator_cannot_remove_own_management_permissions(self):
        role = await self.call("POST", "access/roles", {"name": "Полный администратор", "permissions": ["dns_read", "dns_write", "users_manage", "roles_manage"]})
        role_id = role.json()["id"]
        account, token = await self.account("customadmin", role_id)
        migrated = await self.call("PATCH", "users/me", {"username": "admin", "current_password": "InitialPassword12!", "password": "NewStrongPassword12!"})
        self.assertEqual(migrated.status_code, 200, migrated.text)
        disabled = await self.call("PATCH", "users/" + migrated.json()["id"], {"active": False}, role=role_id, token=token)
        self.assertEqual(disabled.status_code, 200, disabled.text)
        removed = await self.call("PATCH", "access/roles/" + role_id, {"permissions": ["dns_read"]}, role=role_id, token=token)
        self.assertEqual(removed.status_code, 409, removed.text)
        self.assertEqual(removed.json()["detail"], "last_administrator_permissions_required")
        capabilities = await self.call("GET", "access/capabilities", role=role_id, token=token)
        self.assertTrue(capabilities.json()["capabilities"]["roles_manage"])

    async def test_role_deleted_during_password_hashing_cannot_leave_an_orphan_user(self):
        role = await self.call("POST", "access/roles", {"name": "Временная роль", "permissions": ["dns_read"]})
        role_id = role.json()["id"]
        original = users._hash_password
        def delete_role_while_hashing(password):
            access_control.delete_role(role_id, dns_console_session=self.admin_token)
            return original(password)
        with patch.object(users, "_hash_password", side_effect=delete_role_while_hashing):
            created = await self.call("POST", "users", {"username": "orphan", "password": "StrongPassword12!", "role": role_id})
        self.assertEqual(created.status_code, 422, created.text)
        self.assertFalse(any(user["username"] == "orphan" for user in users._read_users()))


if __name__ == "__main__":
    unittest.main()
