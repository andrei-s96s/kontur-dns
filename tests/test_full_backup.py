"""Full-backup safety checks. Every byte of state lives in a temporary directory."""
import asyncio
import copy
from datetime import UTC, datetime, timedelta
from contextlib import ExitStack
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException
import httpx
import pyotp

from dns_security_api import access_control, account_security, auth, dns_backups, dns_settings
from dns_security_api import maintenance, full_backup, integrations, journals, main, security_vault, session_store, storage, users


class FullBackupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = TemporaryDirectory(prefix="kontur-full-backup-test-")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.api, self.dns, self.runtime = (root / name for name in ("api", "dns", "runtime"))
        for directory in (self.api, self.dns, self.runtime):
            directory.mkdir()
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        for module, values in (
            (storage, {"STATE": self.api, "SETUP_TOKEN": self.api / "setup-token", "CONFIG": self.api / "clickhouse.json"}),
            (access_control, {"FILE": self.api / "access-control.json"}),
            (users, {"USERS_FILE": self.api / "users.json", "BOOTSTRAP_DISABLED": self.api / "bootstrap-disabled"}),
            (auth, {"PASSWORD_FILE": root / "bootstrap-password"}),
            (journals, {"AUDIT": self.api / "audit.json"}),
            (dns_settings, {"STATE": self.dns, "SNAPSHOT": self.dns / "settings.json", "STATUS": self.runtime}),
            (dns_backups, {"HISTORY": self.api / "dns-revisions"}),
            (full_backup, {"_writers": 0, "_restoring": False, "_recovery_blocked": False}),
        ):
            self.patches.enter_context(patch.multiple(module, **values))
        storage.ensure_setup_token()
        auth.PASSWORD_FILE.write_text("InitialPassword12!")
        self.password = "InitialPassword12!"
        self.passphrase = "Long archive password 123!"
        initial = dns_settings.Settings.model_validate({"upstreams": [{"address": "192.0.2.53"}],
            "authoritative_zones": [{"name": "corp.example", "serial": 10,
                "records": [{"owner": "www", "kind": "A", "content": "192.0.2.10", "ttl": 300}]}]})
        self.initial = dns_settings.Snapshot(revision="a" * 32, settings=initial)
        dns_settings.publish(dns_settings.SNAPSHOT, self.initial)
        self.applied(self.initial.revision)
        from dns_security_api import state_db
        state_db.initialize()
        session_store.initialize()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="https://test")
        self.addAsyncCleanup(self.client.aclose)
        login = await self.client.post("/api/v1/auth/login", json={"username": "admin", "password": self.password})
        self.assertEqual(login.status_code, 204, login.text)
        self.token = login.cookies[auth.COOKIE]

    def applied(self, revision):
        snapshot = dns_settings.settings()
        (self.runtime / "applied.json").write_text(snapshot.model_dump_json())
        (self.runtime / "status.json").write_text(json.dumps({"updated_at": time(), "state": "running",
            "revision": revision, "attempted_revision": revision, "error": None}))

    async def call(self, action, body=None, *, token=None, role="administrator", method="POST"):
        return await self.client.request(method, "/api/v1/backup/full/" + action, json=body,
            headers={"X-Setup-Token": storage.SETUP_TOKEN.read_text().strip(), "X-Console-Role": role,
                     "Cookie": auth.COOKIE + "=" + (token or self.token)})

    def payload(self):
        return full_backup.export_document()

    def state_bytes(self):
        # SQLite increments the file change counter on commit, including a
        # compensating transaction. Compare all schema and records, not page layout.
        def content(path):
            if path.name == "control.sqlite3":
                with closing(sqlite3.connect(path)) as db:
                    return sorted(db.iterdump())
            return path.read_bytes()
        return {str(path.relative_to(self.temporary.name)): content(path)
                for directory in (self.api, self.dns) for path in directory.rglob("*") if path.is_file()}

    async def archive(self):
        response = await self.call("export", {"passphrase": self.passphrase, "current_password": self.password})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def test_manual_release_check_is_master_only_and_does_not_install(self):
        from dns_security_api import releases, update_bridge
        with patch.object(maintenance.cluster, "load", return_value={"role": "replica"}):
            self.assertEqual((await self.call("maintenance/check")).status_code, 409)
        with patch.object(maintenance.cluster, "load", return_value={"role": "master"}), \
                patch.object(releases, "check") as check, \
                patch.object(releases, "summary", return_value={"available": "v0.8.0"}):
            self.assertEqual((await self.call("maintenance/check")).status_code, 200)
            check.assert_called_once_with(manual=True)
            self.assertIsNone(maintenance.status()["offer"])
            update_bridge.handle({"offer": None, "automatic": True})
            self.assertEqual(maintenance.status()["offer"], "v0.8.0")
            self.assertFalse(maintenance.read("update-job.json"))

    async def test_update_requires_offer_and_creates_verified_archive(self):
        from dns_security_api import update_bridge
        proof = {"current_password": self.password}
        command = {**proof, "action": "update", "target": "v0.8.0"}
        with patch.object(maintenance.cluster, "load", return_value={"role": "master", "peers": {"r": {}}}):
            self.assertEqual((await self.call("maintenance", command)).status_code, 409)
            response = await self.call("maintenance", {**proof, "action": "enable", "passphrase": self.passphrase})
            self.assertEqual(response.status_code, 200)
            self.assertEqual((await self.call("maintenance", command)).status_code, 409)
            update_bridge.handle({"offer": "v0.8.0"})
            response = await self.call("maintenance", command)
            self.assertEqual(response.json()["stage"], "queued")
            self.assertEqual(len(response.json()["files"]), 2)
            self.assertEqual((await self.call("maintenance", command)).status_code, 409)
            job = update_bridge.handle({"offer": "v0.8.0"})["job"]
            update_bridge.handle({"id": job["id"], "stage": "replica"})
            self.assertEqual((await self.call("maintenance", method="GET")).json()["stage"], "replica")

    async def test_daily_backup_verification_retention_and_disable(self):
        proof = {"current_password": self.password}
        body = {**proof, "action": "enable", "passphrase": self.passphrase, "keep": 2, "at": "03:15"}
        denied = await self.call("maintenance", {**body, "current_password": "wrong"})
        self.assertEqual(denied.status_code, 401)
        self.assertFalse(maintenance.archives())
        response = await self.call("maintenance", body)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(self.passphrase, (self.api / "schedule.json").read_text())
        self.assertNotIn("sealed", response.text)
        name = response.json()["files"][0]
        result = await self.call("maintenance", {**proof, "action": "download", "filename": name})
        self.assertEqual(full_backup.decrypt_document(result.json(), self.passphrase)["source_revision"], self.initial.revision)
        invalid = await self.call("maintenance", {**proof, "action": "download", "filename": "../schedule.json"})
        self.assertEqual(invalid.status_code, 404)
        due = (datetime.now(UTC) + timedelta(days=2)).replace(hour=3, minute=15)
        maintenance.tick(due)
        maintenance.tick(due + timedelta(minutes=1))
        self.assertEqual(len(maintenance.archives()), 2)
        with patch.object(full_backup, "decrypt_document", side_effect=ValueError("invalid")):
            with self.assertRaises(ValueError):
                maintenance.tick(due + timedelta(days=1))
        self.assertTrue((self.api / "scheduled" / name).exists())
        maintenance.tick(due + timedelta(days=1, minutes=16))
        self.assertEqual(len(maintenance.archives()), 2)
        self.assertFalse((self.api / "scheduled" / name).exists())
        disabled = await self.call("maintenance", {**proof, "action": "disable"})
        self.assertFalse(disabled.json()["enabled"])
        maintenance.tick(due + timedelta(days=3))
        self.assertEqual(disabled.json()["files"], [p.name for p in maintenance.archives()])

    async def test_mandatory_enrollment_session_cannot_access_protected_main_routes(self):
        data = access_control._load()
        data["security_policy"]["mfa_required"] = True
        access_control._save(data)
        headers = {"X-Setup-Token":storage.SETUP_TOKEN.read_text().strip(), "X-Console-Role":"administrator",
                   "Cookie":auth.COOKIE + "=" + self.token}
        before_dns = dns_settings.SNAPSHOT.read_bytes()
        updated_policy = copy.deepcopy(data["security_policy"])
        updated_policy["mfa_required"] = False
        for method, path, body in (
            ("GET", "dns/settings", None),
            ("PUT", "dns/settings", self.initial.settings.model_dump(mode="json")),
            ("PUT", "access/security-policy", updated_policy),
            ("POST", "backup/full/export", {"passphrase":self.passphrase,"current_password":self.password}),
        ):
            denied = await self.client.request(method, "/api/v1/" + path, headers=headers, json=body)
            self.assertEqual(denied.status_code, 403, (path, denied.text))
            self.assertEqual(denied.json()["detail"], "mfa_enrollment_required")
        self.assertEqual(dns_settings.SNAPSHOT.read_bytes(), before_dns)
        self.assertTrue(access_control.security_policy()["mfa_required"])
        status = await self.client.get("/api/v1/auth/security", headers=headers)
        self.assertEqual(status.status_code, 200, status.text)
        self.assertTrue(status.json()["enrollment_required"])
        setup = await self.client.post("/api/v1/auth/security/totp/setup", headers=headers, json={"current_password":self.password})
        self.assertEqual(setup.status_code, 200, setup.text)
        confirm = await self.client.post("/api/v1/auth/security/totp/confirm", headers=headers,
            json={"code":pyotp.TOTP(setup.json()["secret"]).now()})
        self.assertEqual(confirm.status_code, 200, confirm.text)
        self.token = confirm.cookies[auth.COOKIE]
        self.assertFalse(users.principal_from_cookie(self.token)["enrollment_only"])
        self.assertEqual((await self.call("status", method="GET")).status_code, 200)

    async def test_bootstrap_becomes_portable_local_admin_without_plaintext_password(self):
        payload = self.payload()
        admin = payload["users"][0]
        self.assertEqual(admin["username"], "admin")
        self.assertTrue(users._verify_password(self.password, admin))
        self.assertNotEqual(admin["id"], "bootstrap-admin")
        self.assertNotIn(self.password, json.dumps(payload))
        self.assertNotIn(storage.SETUP_TOKEN.read_text().strip(), json.dumps(payload))
        self.assertNotIn("sessions", payload)
        self.assertNotIn("login_failures", payload["access"])

    async def test_export_rechecks_session_after_reading_request_body(self):
        read_body = full_backup._body
        async def revoke_after_upload(request, model):
            body = await read_body(request, model)
            session_store.revoke(self.token)
            return body
        with patch.object(full_backup, "_body", side_effect=revoke_after_upload), patch.object(full_backup, "_portable_users") as snapshot:
            response = await self.call("export", {"passphrase": self.passphrase, "current_password": self.password})
        self.assertEqual(response.status_code, 401, response.text)
        snapshot.assert_not_called()

    async def test_restore_rechecks_revoked_session_after_body_and_decrypt(self):
        archive = await self.archive()
        preview = (await self.call("validate", {"archive": archive, "passphrase": self.passphrase})).json()
        body_reader = full_backup._body
        state_after_revocation = None
        async def revoke_after_upload(request, model):
            nonlocal state_after_revocation
            body = await body_reader(request, model)
            session_store.revoke(self.token)
            state_after_revocation = self.state_bytes()
            return body
        with patch.object(full_backup, "_body", side_effect=revoke_after_upload), patch.object(full_backup, "_prepare_transaction") as prepare:
            response = await self.call("restore", {"archive": archive, "passphrase": self.passphrase,
                "current_password": self.password, "expected_revision": preview["base_revision"],
                "expected_state": preview["expected_state"], "confirm": True})
        self.assertEqual(response.status_code, 401, response.text)
        prepare.assert_not_called()
        self.assertEqual(self.state_bytes(), state_after_revocation)
        self.assertEqual(full_backup._writers, 0)
        self.assertFalse(full_backup.restore_in_progress())

    async def test_authenticated_roundtrip_and_preview_do_not_expose_secrets(self):
        storage.save_settings(storage.ClickHouseSettings(
            host="clickhouse", port=8443, username="service", password="DatabaseSecret12!",
            reader_username="reader", reader_password="ReadSecret12!",
            writer_username="writer", writer_password="WriteSecret12!",
        ))
        ldap = integrations.LdapSettings(bind_password="BindSecret12!")
        integrations._write("integrations.json", {"revision": "test", "ldap": integrations._prepared_ldap(ldap),
            "siem": integrations.SiemSettings().model_dump(), "enabled_since": None})
        archive = await self.archive()
        serialized = json.dumps(archive)
        for secret in (self.password, self.passphrase, "DatabaseSecret12!", "ReadSecret12!", "WriteSecret12!", "BindSecret12!"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(archive["kdf"]["n"], 2 ** 17)
        decoded = full_backup.decrypt_document(archive, self.passphrase)
        self.assertEqual(decoded["clickhouse"]["password"], "DatabaseSecret12!")
        self.assertEqual(decoded["clickhouse"]["reader_password"], "ReadSecret12!")
        self.assertEqual(decoded["clickhouse"]["writer_password"], "WriteSecret12!")
        self.assertEqual(decoded["integrations"]["integrations"]["ldap"]["bind_password"], "BindSecret12!")
        before = self.state_bytes()
        response = await self.call("validate", {"archive": archive, "passphrase": self.passphrase})
        self.assertEqual(response.status_code, 200, response.text)
        for secret in (self.password, "DatabaseSecret12!", "ReadSecret12!", "WriteSecret12!", "BindSecret12!"):
            self.assertNotIn(secret, response.text)
        self.assertEqual(before, self.state_bytes())

    async def test_wrong_password_ciphertext_header_and_kdf_rejected_without_writes(self):
        archive = await self.archive()
        altered = []
        ciphertext = copy.deepcopy(archive)
        ciphertext["ciphertext"] = ("A" if ciphertext["ciphertext"][0] != "A" else "B") + ciphertext["ciphertext"][1:]
        altered.append((ciphertext, self.passphrase))
        nonce = copy.deepcopy(archive)
        nonce["nonce"] = "A" * 16
        altered.append((nonce, self.passphrase))
        oversized_kdf = copy.deepcopy(archive)
        oversized_kdf["kdf"]["n"] = 2 ** 30
        altered.append((oversized_kdf, self.passphrase))
        altered.append((archive, "incorrect password"))
        before = self.state_bytes()
        for document, password in altered:
            response = await self.call("validate", {"archive": document, "passphrase": password})
            self.assertEqual(response.status_code, 422, response.text)
            self.assertEqual(before, self.state_bytes())
            response = await self.call("restore", {"archive": document, "passphrase": password,
                "current_password": self.password, "expected_revision": self.initial.revision,
                "expected_state": full_backup.state_revision(), "confirm": True})
            self.assertEqual(response.status_code, 422, response.text)
            self.assertEqual(before, self.state_bytes())

    async def test_unknown_sections_missing_admin_and_unknown_roles_are_rejected(self):
        payload = self.payload()
        candidates = [copy.deepcopy(payload) for _ in range(4)]
        candidates[0]["vault_key"] = "must never import"
        candidates[1]["users"][0]["active"] = False
        candidates[2]["users"][0]["role"] = "missing"
        candidates[3]["dns"]["cache"]["unknown"] = True
        before = self.state_bytes()
        for value in candidates:
            with self.assertRaises(HTTPException) as failure:
                full_backup.checked_document(value)
            self.assertEqual(failure.exception.status_code, 422)
            self.assertEqual(before, self.state_bytes())

    async def test_restore_applies_dns_last_revokes_sessions_and_requires_new_login(self):
        archive = await self.archive()
        preview = await self.call("validate", {"archive": archive, "passphrase": self.passphrase})
        payload = preview.json()
        def accepted(revision):
            self.assertTrue(users.bootstrap_disabled())
            self.assertEqual(users._read_users()[0]["username"], "admin")
            self.assertEqual(session_store._load()["sessions"], {})
            self.assertEqual(dns_settings.settings().revision, revision)
            self.applied(revision)
        with patch.object(full_backup, "_await_applied", side_effect=accepted):
            response = await self.call("restore", {"archive": archive, "passphrase": self.passphrase,
                "current_password": self.password, "expected_revision": payload["base_revision"],
                "expected_state": payload["expected_state"], "confirm": True})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsNone(users.principal_from_cookie(self.token))
        self.assertFalse(full_backup._transaction_path().exists())
        self.assertNotIn("full-restore-pending", str(self.state_bytes()))
        login = await self.client.post("/api/v1/auth/login", json={"username": "admin", "password": self.password})
        self.assertEqual(login.status_code, 204, login.text)
        self.assertIsNotNone(users.principal_from_cookie(login.cookies[auth.COOKIE]))

    async def test_stale_user_or_dns_revision_prevents_restore(self):
        payload = self.payload()
        revision = full_backup.state_revision()
        policy = copy.deepcopy(access_control.DEFAULT_POLICY)
        policy["session_ttl_minutes"] = 30
        access_control._save({"roles": {}, "security_policy": policy, "login_failures": {}})
        before = self.state_bytes()
        with self.assertRaises(HTTPException) as failure:
            full_backup.restore_document(payload, expected_revision=self.initial.revision,
                expected_state=revision, principal=users.current_identity("bootstrap-admin"),
                current_password=self.password, code="")
        self.assertEqual(failure.exception.status_code, 409)
        self.assertEqual(before, self.state_bytes())

    async def test_dns_rejection_rolls_back_accounts_connections_sessions_and_serial(self):
        payload = self.payload()
        payload["dns"]["authoritative_zones"][0]["records"][0]["content"] = "192.0.2.99"
        before_sessions = session_store._load()
        principal = users.current_identity("bootstrap-admin")
        with patch.object(full_backup, "_await_applied", side_effect=HTTPException(503, "rejected")):
            with self.assertRaises(HTTPException) as failure:
                full_backup.restore_document(payload, expected_revision=self.initial.revision,
                    expected_state=full_backup.state_revision(), principal=principal,
                    current_password=self.password, code="")
        self.assertEqual(failure.exception.status_code, 503)
        self.assertEqual(users._read_users(), [])
        self.assertFalse(users.bootstrap_disabled())
        self.assertEqual(session_store._load(), before_sessions)
        zone = dns_settings.settings().settings.authoritative_zones[0]
        self.assertEqual(zone.records[0].content, "192.0.2.10")
        self.assertEqual(zone.serial, 12)
        self.assertFalse(full_backup._transaction_path().exists())
        self.assertIsNotNone(users.principal_from_cookie(self.token))

    async def test_interrupted_commit_recovers_idempotently_before_workers_start(self):
        previous = dns_settings.settings()
        changed = previous.settings.model_copy(deep=True)
        changed.authoritative_zones[0].records[0].content = "192.0.2.99"
        changed.authoritative_zones[0].serial = 11
        new = dns_settings.Snapshot(revision="b" * 32, settings=changed)
        files = {"bootstrap-disabled": b"disabled", "users.json": b"[]", "dns-settings": new.model_dump_json().encode()}
        transaction, data = full_backup._prepare_transaction(files, previous, new)
        data["phase"] = "dns-publishing"
        full_backup._manifest(transaction, data)
        for entry in data["entries"]:
            full_backup._install(transaction, entry)
        full_backup.recover_pending_restore()
        self.assertFalse(users.bootstrap_disabled())
        self.assertFalse(users.USERS_FILE.exists())
        zone = dns_settings.settings().settings.authoritative_zones[0]
        self.assertEqual(zone.serial, 12)
        self.assertEqual(zone.records[0].content, "192.0.2.10")
        snapshot = dns_settings.SNAPSHOT.read_bytes()
        full_backup.recover_pending_restore()
        self.assertEqual(snapshot, dns_settings.SNAPSHOT.read_bytes())

    async def test_partial_file_commit_is_reversed_and_failed_rollback_blocks_work(self):
        payload = self.payload()
        before = self.state_bytes()
        original_install = full_backup._install
        failed = False
        def fail_after_user_commit(transaction, entry, *, original=False):
            nonlocal failed
            if entry["name"] == "access-control.json" and not original and not failed:
                failed = True
                raise OSError("test disk failure")
            return original_install(transaction, entry, original=original)
        with patch.object(full_backup, "_install", side_effect=fail_after_user_commit):
            with self.assertRaises(HTTPException):
                full_backup.restore_document(payload, expected_revision=self.initial.revision,
                    expected_state=full_backup.state_revision(), principal=users.current_identity("bootstrap-admin"),
                    current_password=self.password, code="")
        after = self.state_bytes()
        # DNS revision history is append-only and may retain the attempted version.
        self.assertEqual({key: value for key, value in before.items() if "dns-revisions/" not in key},
                         {key: value for key, value in after.items() if "dns-revisions/" not in key})
        self.assertFalse(full_backup._transaction_path().exists())
        with patch.object(full_backup, "_install", side_effect=OSError("test unavailable disk")):
            with self.assertRaises(HTTPException) as failure:
                full_backup.restore_document(payload, expected_revision=self.initial.revision,
                    expected_state=full_backup.state_revision(), principal=users.current_identity("bootstrap-admin"),
                    current_password=self.password, code="")
        self.assertEqual(failure.exception.detail, "full_restore_recovery_required")
        self.assertFalse(full_backup.begin_mutation())
        self.assertTrue(full_backup._transaction_path().exists())
        full_backup.recover_pending_restore()
        self.assertTrue(full_backup.begin_mutation())
        full_backup.end_mutation()

    async def test_actual_wait_is_bounded_and_resolver_failure_is_detected(self):
        with patch.object(full_backup, "sleep"), patch.object(full_backup, "monotonic", side_effect=[0, 0, 31]):
            with self.assertRaises(HTTPException) as failure:
                full_backup._await_applied("never", timeout=100)
        self.assertEqual(failure.exception.detail, "full_restore_dns_timeout")
        with patch.object(dns_settings, "read_status", return_value={"attempted_revision": "bad", "error": "config failed"}):
            with self.assertRaises(HTTPException) as failure:
                full_backup._await_applied("bad")
        self.assertEqual(failure.exception.detail, "full_restore_dns_rejected")

    async def test_barrier_drains_registered_requests_and_rejects_new_work(self):
        self.assertTrue(full_backup.begin_mutation())
        entered, released = Event(), Event()
        def exclusive():
            with full_backup.exclusive_restore():
                entered.set()
                released.wait(2)
        thread = Thread(target=exclusive)
        thread.start()
        for _ in range(100):
            if full_backup.restore_in_progress():
                break
            await asyncio.sleep(.001)
        self.assertFalse(entered.is_set())
        self.assertFalse(full_backup.begin_mutation())
        # Reads may refresh the session registry too, so status/auth requests
        # participate in the barrier just like configuration writes.
        response = await self.call("status", method="GET")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.headers.get("Retry-After"), "3")
        response = await self.client.post("/api/v1/auth/login", json={"username": "admin", "password": self.password})
        self.assertEqual(response.status_code, 503)
        full_backup.end_mutation()
        self.assertTrue(await asyncio.to_thread(entered.wait, 2))
        released.set()
        await asyncio.to_thread(thread.join, 2)
        self.assertFalse(thread.is_alive())
        self.assertTrue(full_backup.begin_mutation())
        full_backup.end_mutation()

    async def test_size_limits_and_export_stepup_permissions_are_enforced(self):
        response = await self.call("export", {"passphrase": self.passphrase, "current_password": "wrong"})
        self.assertEqual(response.status_code, 401)
        with patch.object(full_backup, "MAX_FILE_BYTES", 32):
            response = await self.call("validate", {"archive": {}, "passphrase": "a" * 40})
        self.assertEqual(response.status_code, 413)
        with patch.object(full_backup, "MAX_DECODED_BYTES", 16):
            with self.assertRaises(HTTPException) as failure:
                full_backup.encrypt_document(self.payload(), self.passphrase)
        self.assertEqual(failure.exception.status_code, 413)
        salt, digest = users._hash_password("OperatorPassword12!")
        row = {"id": "c" * 32, "username": "viewer", "role": "read-only", "active": True,
            "token_version": 1, "password_salt": salt, "password_hash": digest}
        users._write_users([row])
        token = users.issue_session(row["id"])
        response = await self.call("export", {"passphrase": self.passphrase, "current_password": "OperatorPassword12!"},
            token=token, role="read-only")
        self.assertEqual(response.status_code, 403)

    async def test_portable_mfa_bootstrap_remap_and_used_recovery_codes_never_return(self):
        secret = account_security.pyotp.random_base32()
        account_security._save({"version": 1, "accounts": {"bootstrap-admin": {
            "enabled": True, "secret": security_vault.encrypt_secret(secret, "mfa:bootstrap-admin"),
            "generation": 1, "last_step": int(time()) // 30, "enabled_at": int(time()),
            "recovery_hashes": ["a" * 64]}}})
        payload = self.payload()
        new_id = payload["users"][0]["id"]
        self.assertIn(new_id, payload["mfa"]["accounts"])
        self.assertNotIn("bootstrap-admin", payload["mfa"]["accounts"])
        prepared = account_security.prepare_backup_restore(payload["mfa"], {new_id})
        imported = prepared["accounts"][new_id]
        self.assertEqual(imported["recovery_hashes"], [])
        self.assertEqual(security_vault.decrypt_secret(imported["secret"], "mfa:" + new_id), secret)
        fingerprint = full_backup.state_revision()
        original = account_security._load()
        original["accounts"]["bootstrap-admin"]["last_step"] += 1
        original["accounts"]["bootstrap-admin"]["recovery_hashes"] = []
        account_security._save(original)
        self.assertEqual(fingerprint, full_backup.state_revision())

    async def test_directory_profiles_revision_and_mfa_are_portable_without_directory_passwords(self):
        directory_id = "a" * 16 + ":" + "b" * 64
        identity = {"id": "ldap:" + directory_id, "directory_id": directory_id,
                    "directory_revision": "c" * 32, "auth_source": "ldap", "username": "directory.user",
                    "role": "read-only", "active": True, "token_version": 2,
                    "full_name": "Тест каталога", "email": "user@example.test"}
        storage.write_private(self.api / "directory-users.json", json.dumps([identity]))
        secret = account_security.pyotp.random_base32()
        account_security._save({"version": 1, "accounts": {identity["id"]: {
            "enabled": True, "secret": security_vault.encrypt_secret(secret, "mfa:" + identity["id"]),
            "generation": 1, "last_step": -1, "enabled_at": int(time()), "recovery_hashes": []}}})
        payload = self.payload()
        self.assertEqual(payload["directory_users"][0], identity)
        self.assertIn(identity["id"], payload["mfa"]["accounts"])
        self.assertNotIn("password_hash", payload["directory_users"][0])
        full_backup.checked_document(payload)


if __name__ == "__main__":
    unittest.main()
