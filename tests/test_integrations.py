"""Directory and Syslog checks with temporary state and loopback-only receivers."""
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import httpx
from fastapi import FastAPI
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from dns_security_api import access_control, alerts, dns_settings, full_backup, integrations, journals, storage, users


class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = TemporaryDirectory(prefix="kontur-integrations-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.status = self.root / "status"
        self.status.mkdir()
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        for module, values in (
            (storage, {"STATE": self.root, "CONFIG": self.root / "clickhouse.json"}),
            (access_control, {"FILE": self.root / "access-control.json"}),
            (dns_settings, {"STATUS": self.status}),
            (journals, {"AUDIT": self.root / "audit.json"}),
            (integrations, {"_capture_failure": {"capture_failures": 0, "capture_failed_events": 0, "capture_error": None}}),
        ):
            self.patches.enter_context(patch.multiple(module, **values))
        self.patches.enter_context(patch.object(users, "principal_from_cookie", side_effect=lambda token:
            {"id": token, "username": token, "role": token} if token in access_control.SYSTEM_ROLES else None))
        app = FastAPI()
        app.include_router(integrations.router)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")
        self.addAsyncCleanup(self.client.aclose)

    async def call(self, method, path="", body=None, role="administrator"):
        return await self.client.request(method, "/api/v1/integrations" + path, json=body,
            headers={"Cookie": "dns_console_session=" + role})

    def config(self, *, ldap=False, siem=True):
        data = integrations.read_config()
        data["ldap"].update({"enabled": ldap, "host": "directory.example", "base_dn": "dc=example", "bind_dn": "cn=reader,dc=example",
            "groups": [{"group_dn": "cn=operators,dc=example", "role": "operator"}]})
        data["siem"].update({"enabled": siem, "host": "127.0.0.1", "transport": "udp", "port": 1514})
        integrations._write("integrations.json", data)
        return data

    async def test_full_siem_defers_alert_without_consuming_id(self):
        self.config()
        with patch.object(integrations, "MAX_QUEUE_FILES", 0):
            with self.assertRaises(BufferError):
                integrations.enqueue("alert", "incident", [{"kind": "alert"}])
        self.assertTrue(integrations.enqueue("alert", "incident", [{"kind": "alert"}]))
        self.assertEqual(len(list((self.root / "siem-spool").glob("*.json"))), 1)

    async def test_defaults_disabled_and_permission_enforced(self):
        with patch.object(integrations, "send_messages") as send, patch.object(integrations, "_service_connection") as connect:
            integrations.capture_sources()
            self.assertFalse(integrations.deliver_one())
            self.assertIsNone(integrations.authenticate_directory("somebody", "password"))
            send.assert_not_called()
            connect.assert_not_called()
        self.assertEqual((await self.call("GET", role="read-only")).status_code, 403)
        self.assertEqual((await self.call("GET", role="")).status_code, 401)
        public = (await self.call("GET")).json()
        self.assertFalse(public["ldap"]["enabled"])
        self.assertFalse(public["siem"]["enabled"])
        self.assertIn("read-only", [role["id"] for role in public["roles"]])

    def security_manager(self):
        data = access_control._load()
        data["roles"]["security-only"] = {"name":"Security policy manager", "description":"Password and session policy", "permissions":["security_policy_manage"]}
        access_control._save(data)
        return patch.object(users, "principal_from_cookie", side_effect=lambda token:
            {"id":token,"username":token,"role":token} if token in {*access_control.SYSTEM_ROLES, "security-only"} else None)

    def ldap_request(self, role="read-only", secret="StoredBindPassword12!"):
        payload = integrations.LdapSettings(enabled=True, host="directory.example", base_dn="dc=example", bind_dn="cn=reader,dc=example",
            bind_password=secret, groups=[{"group_dn":"cn=members,dc=example", "role":role}]).model_dump(mode="json")
        payload["bind_password"] = secret
        return payload

    async def test_security_policy_manager_cannot_assign_privileged_ldap_roles(self):
        # Explicit secrets are already known by the caller but do not authorize
        # creating a new provider that grants administrator permissions.
        request = self.ldap_request("administrator")
        request["bind_password"] = "CallerOwnedPassword12!"
        with self.security_manager():
            denied = await self.call("PUT", body={"expected_revision":"initial", "ldap":request, "siem":{}}, role="security-only")
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertEqual(denied.json()["detail"], "roles_manage_required_for_privileged_ldap")
        self.assertFalse((self.root / "integrations.json").exists())
        self.assertFalse((self.root / "security-vault.key").exists())
        allowed = await self.call("PUT", body={"expected_revision":"initial", "ldap":request, "siem":{}})
        self.assertEqual(allowed.status_code, 200, allowed.text)
        config = integrations.read_config()
        unchanged_ldap = allowed.json()["ldap"]
        unchanged_ldap.pop("password_set")
        with self.security_manager():
            siem_only = await self.call("PUT", body={"expected_revision":allowed.json()["revision"], "ldap":unchanged_ldap,
                "siem":{"host":"receiver.example","enabled":False}}, role="security-only")
        self.assertEqual(siem_only.status_code, 200, siem_only.text)
        self.assertEqual(config["directory_revision"], integrations.read_config()["directory_revision"])

    async def test_stored_ldap_secret_cannot_be_redirected_but_explicit_secret_can_be_tested(self):
        saved = await self.call("PUT", body={"expected_revision":"initial", "ldap":self.ldap_request(), "siem":{}})
        self.assertEqual(saved.status_code, 200, saved.text)
        request = saved.json()["ldap"]
        request.pop("password_set")
        request["host"] = "other-directory.example"
        settings = integrations.LdapSettings.model_validate(request)
        connection = Mock(result={"result":0}, entries=[SimpleNamespace(entry_dn="dc=example")])
        with self.security_manager(), patch.object(integrations, "_service_connection", return_value=(settings, connection)) as connect:
            denied = await self.call("POST", "/ldap/test", request, role="security-only")
            self.assertEqual(denied.status_code, 403, denied.text)
            self.assertEqual(denied.json()["detail"], "roles_manage_required_for_ldap_secret_reuse")
            connect.assert_not_called()
            denied_save = await self.call("PUT", body={"expected_revision":saved.json()["revision"], "ldap":request, "siem":{}}, role="security-only")
            self.assertEqual(denied_save.status_code, 403, denied_save.text)
            redirected = {**request, "host": "directory.example", "backup_hosts": ["other-directory.example"]}
            denied_preview = await self.call("POST", "/ldap/inspect", {
                "ldap": redirected, "action": "groups", "query": "ops"}, role="security-only")
            self.assertEqual(denied_preview.status_code, 403)
            connect.assert_not_called()
            request["bind_password"] = "CallerOwnedPassword12!"
            allowed = await self.call("POST", "/ldap/test", request, role="security-only")
            self.assertEqual(allowed.status_code, 200, allowed.text)
            from dns_security_api import security_vault
            used_password = security_vault.decrypt_secret(connect.call_args.args[0]["bind_password_encrypted"], integrations.VAULT_CONTEXT)
            self.assertEqual(used_password, "CallerOwnedPassword12!")
        self.assertEqual(integrations.read_config()["ldap"]["host"], "directory.example")

    async def test_integration_write_rechecks_revoked_actor_before_persist(self):
        original = integrations._principal
        checked = False
        def revoke_after_first(cookie, permission):
            nonlocal checked
            principal = original(cookie, permission)
            if not checked:
                checked = True
                self.patches.enter_context(patch.object(users, "principal_from_cookie", return_value=None))
            return principal
        with patch.object(integrations, "_principal", side_effect=revoke_after_first):
            denied = await self.call("PUT", body={"expected_revision":"initial", "ldap":{}, "siem":{}})
        self.assertEqual(denied.status_code, 401, denied.text)
        self.assertFalse((self.root / "integrations.json").exists())

    async def test_secret_encrypted_omitted_preserved_and_explicitly_cleared(self):
        public = (await self.call("GET")).json()
        ldap = public["ldap"]
        ldap.pop("password_set")
        ldap.update({"bind_password": "OnlyInEncryptedVault12!", "host": "dc.example", "bind_dn": "cn=reader,dc=example"})
        body = {"expected_revision": public["revision"], "ldap": ldap, "siem": public["siem"]}
        response = await self.call("PUT", body=body)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn("OnlyInEncryptedVault12!", response.text)
        self.assertTrue(response.json()["ldap"]["password_set"])
        persisted = (self.root / "integrations.json").read_text()
        self.assertNotIn("OnlyInEncryptedVault12!", persisted)
        encrypted = json.loads(persisted)["ldap"]["bind_password_encrypted"]
        self.assertEqual((self.root / "integrations.json").stat().st_mode & 0o777, 0o600)
        body["expected_revision"] = response.json()["revision"]
        body["ldap"]["bind_password"] = ""
        body["ldap"]["host"] = "new-dc.example"
        preserved = await self.call("PUT", body=body)
        self.assertEqual(preserved.status_code, 200, preserved.text)
        self.assertEqual(integrations.read_config()["ldap"]["bind_password_encrypted"], encrypted)
        self.assertEqual((await self.call("PUT", body=body)).status_code, 409)
        body["expected_revision"] = preserved.json()["revision"]
        body["ldap"]["clear_bind_password"] = True
        cleared = await self.call("PUT", body=body)
        self.assertFalse(cleared.json()["ldap"]["password_set"])
        self.assertNotIn("bind_password_encrypted", integrations.read_config()["ldap"])

    async def test_validation_rejects_protocol_injection_ca_and_unknown_role(self):
        for model, data in ((integrations.LdapSettings, {"host": "dc.example\r\nattack"}),
                            (integrations.SiemSettings, {"host": "udp://receiver.example"}),
                            (integrations.LdapSettings, {"ca_pem": "invalid PEM"}),
                            (integrations.SiemSettings, {"ca_pem": "invalid PEM"}),
                            (integrations.LdapSettings, {"search_filter": "(uid=*)"})):
            with self.assertRaises(ValueError):
                model.model_validate(data)
        with self.assertRaises(Exception) as failure:
            integrations._prepared_ldap(integrations.LdapSettings(groups=[{"group_dn": "cn=bad", "role": "nonexistent"}]))
        self.assertEqual(failure.exception.detail, "ldap_unknown_role")

    async def test_directory_escapes_filter_selects_group_and_stable_id(self):
        self.config(ldap=True)
        settings = integrations.LdapSettings.model_validate(integrations.read_config()["ldap"])
        entry = SimpleNamespace(entry_dn="cn=someone,dc=example", entry_attributes_as_dict={
            "sAMAccountName": ["someone"], "entryUUID": ["stable-uuid"], "memberOf": ["CN=OPERATORS,DC=EXAMPLE"], "displayName": ["Directory User"]})
        service = Mock(entries=[entry], result={"result": 0})
        user_connection = Mock()
        user_connection.bind.return_value = True
        with patch.object(integrations, "_service_connection", return_value=(settings, service)), \
                patch.object(integrations, "_ldap_connection", return_value=user_connection):
            first = integrations.authenticate_directory("*)(uid=*)", "user-password")
            self.assertIn(r"\2a\29\28uid=\2a\29", service.search.call_args.args[1])
            self.assertEqual(first["role"], "operator")
            entry.entry_dn = "cn=renamed,dc=example"
            second = integrations.authenticate_directory("someone", "user-password")
            self.assertEqual(first["directory_id"], second["directory_id"])
            qualified = integrations.authenticate_directory("someone@corp.example", "user-password")
            self.assertEqual(service.search.call_args.args[1], "(userPrincipalName=someone@corp.example)")
            self.assertEqual(qualified["directory_id"], first["directory_id"])
            self.assertEqual(qualified["username"], "someone")
            entry.entry_attributes_as_dict["memberOf"] = []
            self.assertIsNone(integrations.authenticate_directory("someone@corp.example", "user-password"))
            entry.entry_attributes_as_dict["memberOf"] = ["CN=OPERATORS,DC=EXAMPLE"]
            user_connection.bind.return_value = False
            self.assertIsNone(integrations.authenticate_directory("someone", "wrong"))
            service.unbind.assert_called()
        self.assertTrue(integrations.directory_enabled(first["directory_id"]))
        self.assertFalse(integrations.directory_enabled("different-provider:abc"))
        self.assertTrue(integrations.directory_enabled(first["directory_id"], first["directory_revision"]))
        self.assertFalse(integrations.directory_enabled(first["directory_id"], "old-configuration"))
        with patch.object(integrations, "authenticate_directory", return_value=first):
            self.assertTrue(integrations.verify_directory_password({**first, "id": "ldap:" + first["directory_id"]}, "password"))
            self.assertFalse(integrations.verify_directory_password({**first, "directory_id": "different"}, "password"))

    async def test_ad_primary_group_matches_full_domain_sid(self):
        self.config(ldap=True)
        settings = integrations.LdapSettings.model_validate(integrations.read_config()["ldap"])
        sid = bytes.fromhex("010500000000000515000000010000000200000003000000e9030000")
        expected = r"(&(objectClass=group)(objectSid=\01\05\00\00\00\00\00\05\15\00\00\00\01\00\00\00\02\00\00\00\03\00\00\00\00\02\00\00))"
        entry = SimpleNamespace(entry_dn="cn=someone,dc=example", entry_attributes_as_dict={
            "sAMAccountName": ["someone"], "primaryGroupID": [512],
        }, entry_raw_attributes={"objectSid": [sid]})
        service = Mock(result={"result": 0})

        def search(base, query, **kwargs):
            if base == settings.base_dn:
                self.assertIn("primaryGroupID", kwargs["attributes"])
                self.assertIn("objectSid", kwargs["attributes"])
                service.entries = [entry]
                return
            self.assertEqual(base, settings.groups[0].group_dn)
            service.entries = [Mock()] if query == expected else []

        service.search.side_effect = search
        with patch.object(integrations, "_service_connection", return_value=(settings, service)), \
                patch.object(integrations, "_ldap_connection", return_value=Mock()):
            principal = integrations.authenticate_directory("someone@corp.example", "user-password")
            self.assertEqual(principal["role"], "operator")
            entry.entry_raw_attributes["objectSid"] = [sid[:20] + b"\x04" + sid[21:]]
            self.assertIsNone(integrations.authenticate_directory("someone@corp.example", "user-password"))

    async def test_ldap_connection_check_reports_stage_without_provider_details(self):
        request = self.ldap_request()
        for provider_error, detail in (
            (integrations.DirectoryUnavailable("ldap_service_bind_failed"), "ldap_service_bind_failed"),
            (integrations.DirectoryUnavailable("ldap_starttls_failed"), "ldap_starttls_failed"),
            (OSError("private directory details"), "ldap_connection_failed"),
        ):
            with self.subTest(detail=detail), patch.object(
                integrations, "_service_connection", side_effect=provider_error
            ):
                response = await self.call("POST", "/ldap/test", request)
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.json(), {"detail": detail})

    async def test_directory_inspection_is_read_only_and_scoped(self):
        request = {"ldap": self.ldap_request(), "action": "groups", "query": "ops*("}
        entry = SimpleNamespace(entry_dn="cn=ops,dc=example", entry_attributes_as_dict={
            "memberOf": ["CN=MEMBERS,DC=EXAMPLE"]})
        service = Mock(entries=[entry] * 21, result={"result": 0})
        settings = integrations.LdapSettings(**request["ldap"])
        with patch.object(integrations, "_service_connection", return_value=(settings, service)) as connect, \
                patch.object(integrations, "_ldap_connection") as user_bind:
            denied = await self.call("POST", "/ldap/inspect", request, role="read-only")
            self.assertEqual(denied.status_code, 403)
            connect.assert_not_called()
            result = await self.call("POST", "/ldap/inspect", request)
            self.assertEqual(result.json(), {"groups": [entry.entry_dn] * 20, "more": True})
            self.assertIn(r"ops\2a\28", service.search.call_args.args[1])
            request.update(action="role", query="user")
            ambiguous = await self.call("POST", "/ldap/inspect", request)
            self.assertEqual(ambiguous.status_code, 422)
            service.entries = [entry]
            result = await self.call("POST", "/ldap/inspect", request)
            self.assertEqual(result.json(), {"role": "read-only", "group_dn": "cn=members,dc=example"})
            entry.entry_attributes_as_dict.clear()
            result = await self.call("POST", "/ldap/inspect", request)
            self.assertEqual(result.json(), {"role": None, "group_dn": None})
            user_bind.assert_not_called()
            self.assertEqual(service.unbind.call_count, 4)
        self.assertEqual(integrations.read_config()["revision"], "initial")

    async def test_controller_selection_and_failover(self):
        request = {**self.ldap_request(), "backup_hosts": ["DC2.example"]}
        raw = integrations._prepared_ldap(integrations.LdapSettings(**request))
        connection = Mock(result={"result": 0}, entries=[Mock()])
        with patch.object(integrations, "_ldap_connection", side_effect=[OSError(), connection]):
            selected, _ = integrations._service_connection(raw)
            self.assertEqual(selected.host, "dc2.example")
        with patch.object(integrations, "_ldap_connection", return_value=connection) as connect:
            result = await self.call("POST", "/ldap/test?controller=1", request)
            self.assertEqual(result.json()["host"], "dc2.example")
            self.assertEqual(connect.call_args.args[0].host, "dc2.example")
            connection.bind.return_value = False
            connect.reset_mock()
            with self.assertRaisesRegex(integrations.DirectoryUnavailable, "ldap_service_bind_failed"):
                integrations._service_connection(raw)
            connect.assert_called_once()
        with self.assertRaises(ValueError):
            integrations.LdapSettings(host="dc.example", backup_hosts=["DC.EXAMPLE"])

    async def test_plain_ldap_requires_explicit_selection(self):
        self.assertEqual(integrations.LdapSettings().tls, "ldaps")
        self.assertEqual(integrations.LdapSettings().port, 636)
        self.assertEqual(integrations.LdapSettings(tls="ldap", port=1389).port, 1389)
        for directory in ("active_directory", "ldap"):
            settings = integrations.LdapSettings(host="dc.example", tls="ldap", directory_type=directory)
            connection = Mock(closed=False)
            with patch("ldap3.Connection", return_value=connection), patch("ldap3.Server") as server:
                integrations._ldap_connection(settings, "cn=reader", "password")
                self.assertEqual(server.call_args.kwargs["port"], 389)
                self.assertFalse(server.call_args.kwargs["use_ssl"])
                self.assertIsNone(server.call_args.kwargs["tls"])
                connection.open.assert_called_once()
                connection.start_tls.assert_not_called()

    async def test_starttls_before_bind_and_certificate_policy(self):
        from ldap3.core.exceptions import LDAPStartTLSError

        connection = Mock(closed=False)
        connection.start_tls.return_value = True
        with patch("ldap3.Connection", return_value=connection), patch("ldap3.Server") as server:
            settings = integrations.LdapSettings(host="dc.example", tls="starttls", port=389)
            returned = integrations._ldap_connection(settings, "cn=reader", "password")
            self.assertIs(returned, connection)
            self.assertEqual(connection.method_calls[:2], [unittest.mock.call.open(), unittest.mock.call.start_tls()])
            connection.bind.assert_not_called()
            tls = server.call_args.kwargs["tls"]
            self.assertEqual(tls.validate, ssl.CERT_REQUIRED)
            self.assertEqual(tls.valid_names, ["dc.example"])
            self.assertEqual(tls.sni, "dc.example")
            connection.start_tls.return_value = False
            with self.assertRaisesRegex(integrations.DirectoryUnavailable, "^ldap_starttls_failed$"):
                integrations._ldap_connection(settings, "cn=reader", "password")
            connection.start_tls.side_effect = LDAPStartTLSError("startTLS rejected")
            with self.assertRaisesRegex(integrations.DirectoryUnavailable, "^ldap_starttls_failed$"):
                integrations._ldap_connection(settings, "cn=reader", "password")
            connection.bind.assert_not_called()

    async def test_failed_directory_address_fallback_closes_every_socket(self):
        first, second = Mock(), Mock()
        connection = Mock(closed=True)
        sockets = iter((first, second))
        def fail_candidate(*args, **kwargs):
            connection.socket = next(sockets)
            raise OSError("unreachable address")
        connection.strategy._open_socket.side_effect = fail_candidate
        def try_addresses():
            for candidate in (1, 2):
                try:
                    connection.strategy._open_socket(candidate)
                except OSError:
                    pass
            raise OSError("all addresses failed")
        connection.open.side_effect = try_addresses
        with patch("ldap3.Connection", return_value=connection), patch("ldap3.Server"):
            with self.assertRaises(OSError):
                integrations._ldap_connection(integrations.LdapSettings(host="directory.example"), "cn=reader", "password")
        first.close.assert_called_once()
        second.close.assert_called_once()

    async def test_generic_ldap_group_without_memberof(self):
        self.config(ldap=True)
        settings = integrations.LdapSettings.model_validate({**integrations.read_config()["ldap"], "directory_type": "ldap", "username_attribute": "uid", "search_filter": "(uid={username})"})
        entry = SimpleNamespace(entry_dn="uid=someone,dc=example", entry_attributes_as_dict={"uid": ["someone"], "entryUUID": ["stable"]})
        service = Mock(result={"result": 0})
        def search(*args, **kwargs):
            service.entries = [entry] if args[0] == settings.base_dn else [SimpleNamespace(entry_dn=args[0])]
            return True
        service.search.side_effect = search
        with patch.object(integrations, "_service_connection", return_value=(settings, service)), \
                patch.object(integrations, "_ldap_connection", return_value=Mock(bind=Mock(return_value=True))):
            identity = integrations.authenticate_directory("someone", "password")
        self.assertEqual(identity["role"], "operator")
        self.assertEqual(service.search.call_args.args[1], "(|(member=uid=someone,dc=example)(uniqueMember=uid=someone,dc=example)(memberUid=someone))")

    async def test_queue_retry_and_no_duplicates_after_cursor_write_failure(self):
        self.config()
        event = integrations._event("dns", "event-1", {"name": "example.test", "time": datetime.now(UTC).isoformat()})
        original_write = integrations._write
        def failed_cursor(name, value):
            if name == "siem-cursor.json":
                raise OSError("simulated disk fault")
            original_write(name, value)
        with patch.object(integrations, "_write", side_effect=failed_cursor):
            with self.assertRaises(OSError):
                integrations.enqueue("dns", "batch-1", [event])
        self.assertEqual(len(list((self.root / "siem-spool").glob("*.json"))), 1)
        integrations.enqueue("dns", "batch-1", [event])
        self.assertEqual(len(list((self.root / "siem-spool").glob("*.json"))), 1)
        with patch.object(integrations, "send_messages", side_effect=OSError("receiver unavailable")):
            with self.assertRaises(OSError):
                integrations.deliver_one()
        self.assertEqual(len(list((self.root / "siem-spool").glob("*.json"))), 1)
        with patch.object(integrations, "send_messages") as send:
            self.assertTrue(integrations.deliver_one())
            send.assert_called_once()
        self.assertEqual(integrations._cursor()["sent"], 1)
        self.assertFalse(integrations.deliver_one())

    async def test_worker_retries_dns_and_audit_to_real_tcp_receiver(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(3)
            config = self.config()
            config["siem"].update(port=listener.getsockname()[1], transport="tcp")
            integrations._write("integrations.json", config)
            spool = self.status / "analytics-spool"
            spool.mkdir()
            (spool / "batch.json").write_text(json.dumps([
                {"time": datetime.now(UTC).isoformat(), "name": "example.test", "qtype": "A"},
            ]))
            journals.record("Проверка доставки", "test-operator", 200)

            with self.assertRaises(ConnectionRefusedError):
                integrations.cycle()
            self.assertEqual(len(list((self.root / "siem-spool").glob("*.json"))), 2)

            listener.listen(2)
            received = {}
            for _ in range(2):
                self.assertTrue(integrations.cycle())
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(3)
                    with connection.makefile("rb") as stream:
                        length, message = stream.read().split(b" ", 1)
                self.assertEqual(int(length), len(message))
                header = message.split(b" ", 7)
                self.assertEqual(header[:1], [b"<134>1"])
                self.assertEqual(header[3], b"kontur-dns")
                received[header[5]] = json.loads(header[7])

        self.assertEqual(received[b"DNS"]["name"], "example.test")
        self.assertEqual(received[b"AUDIT"]["actor"], "test-operator")
        self.assertNotEqual(received[b"DNS"]["event_id"], received[b"AUDIT"]["event_id"])
        self.assertFalse(integrations.cycle())
        self.assertEqual(integrations._cursor()["sent"], 2)

    async def test_queue_bound_persistent_drop_and_subscription_change(self):
        config = self.config()
        integrations.enqueue("audit", "audit-1", [{"kind": "audit"}])
        config["siem"]["dns_events"] = False
        integrations._write("integrations.json", config)
        with patch.object(integrations, "send_messages") as send:
            self.assertTrue(integrations.deliver_one())
            send.assert_called_once()
        with patch.object(integrations, "MAX_QUEUE_FILES", 0):
            self.assertTrue(integrations.enqueue("audit", "audit-overflow", [{"kind": "audit"}]))
            self.assertTrue(integrations.enqueue("audit", "audit-overflow", [{"kind": "audit"}]))
        self.assertEqual(integrations._cursor()["dropped"], 1)
        self.assertEqual(integrations._cursor()["last_drop_reason"], "queue_full")

    async def test_audit_dedup_independent_of_dns_traffic(self):
        self.config()
        integrations.enqueue("audit", "audit-event", [{"kind": "audit"}])
        with patch.object(integrations, "MAX_SEEN", 2), patch.object(integrations, "MAX_QUEUE_FILES", 0):
            for index in range(5):
                integrations.enqueue("dns", str(index), [{"kind": "dns"}])
        before = len(list((self.root / "siem-spool").glob("*.json")))
        integrations.enqueue("audit", "audit-event", [{"kind": "audit"}])
        self.assertEqual(len(list((self.root / "siem-spool").glob("*.json"))), before)

    async def test_dns_capture_before_delete_and_visible_degradation(self):
        config = self.config()
        config["enabled_since"] = "2026-12-01T00:00:00+00:00"
        integrations._write("integrations.json", config)
        events = [{"time": "2026-12-01T00:00:01Z", "name": "example.test"}, {"time": "2026-11-30T23:59:59Z"}]
        self.assertTrue(integrations.capture_dns_batch(Path("batch.json"), events))
        paths = list((self.root / "siem-spool").glob("*.json"))
        self.assertEqual(len(json.loads(paths[0].read_text())["events"]), 1)
        with patch.object(integrations, "_write", side_effect=OSError("read-only")):
            integrations.record_capture_failure(2, OSError("no space"))
        status = await self.call("GET", "/status")
        self.assertEqual(status.json()["capture"]["capture_failed_events"], 2)

    async def test_workers_skip_restore_and_balance_counter_on_error(self):
        with patch.object(full_backup, "begin_mutation", return_value=False), \
                patch.object(full_backup, "end_mutation") as end, patch.object(integrations, "capture_sources") as capture:
            self.assertFalse(integrations.cycle())
            capture.assert_not_called()
            end.assert_not_called()
        with patch.object(full_backup, "begin_mutation", return_value=True), \
                patch.object(full_backup, "end_mutation") as end, patch.object(integrations, "capture_sources", side_effect=OSError("fault")):
            with self.assertRaises(OSError):
                integrations.cycle()
            end.assert_called_once()

    def certificate(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(UTC)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
        pem = certificate.public_bytes(serialization.Encoding.PEM)
        cert_path, key_path = self.root / "test-cert.pem", self.root / "test-key.pem"
        cert_path.write_bytes(pem)
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return pem.decode(), cert_path, key_path

    async def test_webhook_retries_real_https_for_audit_and_alerts(self):
        from dns_security_api.security_vault import decrypt_secret

        original_secret = "test-webhook-secret-123456"
        pem, cert_path, key_path = self.certificate()
        requests = []
        response_status = 503

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                requests.append((self.path, dict(self.headers), data))
                self.send_response(response_status)
                self.end_headers()

            def log_message(self, *_):
                pass

        with HTTPServer(("127.0.0.1", 0), Receiver) as receiver:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_path, key_path)
            receiver.socket = context.wrap_socket(receiver.socket, server_side=True)
            worker = Thread(target=receiver.serve_forever, daemon=True)
            worker.start()
            try:
                config = self.config(siem=False)
                config["ldap"].pop("password_set", None)
                body = {"expected_revision": config["revision"], "ldap": config["ldap"], "siem": config["siem"],
                        "webhook": {"enabled": True, "url": f"https://localhost:{receiver.server_port}/hook",
                                    "secret": original_secret, "ca_pem": pem}}
                self.assertEqual((await self.call("PUT", body=body, role="read-only")).status_code, 403)
                updated = await self.call("PUT", body=body)
                self.assertEqual(updated.status_code, 200, updated.text)
                self.assertTrue(updated.json()["webhook"]["secret_set"])
                self.assertNotIn(original_secret, updated.text)
                self.assertNotIn(original_secret, (self.root / "integrations.json").read_text())
                self.assertEqual(decrypt_secret(integrations.read_config()["webhook"]["secret_encrypted"],
                                                integrations.WEBHOOK_VAULT_CONTEXT), original_secret)
                exported = integrations.export_portable_config()
                prepared = integrations.prepare_backup_restore(exported)["integrations.json"]["webhook"]
                self.assertEqual(decrypt_secret(prepared["secret_encrypted"], integrations.WEBHOOK_VAULT_CONTEXT),
                                 original_secret)
                with self.assertRaisesRegex(ValueError, "webhook_destination_disallowed"):
                    integrations._webhook_address("127.0.0.1", receiver.server_port, True)

                journals.record("Настройки изменены", "operator", 200)
                with patch.object(dns_settings, "read_status", return_value={"state": "error"}):
                    alerts.evaluate_once()
                with patch.object(integrations, "_webhook_address", return_value="127.0.0.1"):
                    with self.assertRaisesRegex(RuntimeError, "webhook_receiver_rejected"):
                        integrations.webhook_cycle()
                    failed = (await self.call("GET", "/status")).json()["webhook"]
                    self.assertEqual(failed["queued"], 2)
                    self.assertEqual(failed["sent"], 0)
                    response_status = 204
                    self.assertTrue(integrations.webhook_cycle())
                    self.assertTrue(integrations.webhook_cycle())
                    self.assertFalse(integrations.webhook_cycle())
                delivered = (await self.call("GET", "/status")).json()["webhook"]
                self.assertEqual((delivered["queued"], delivered["sent"], delivered["error"]), (0, 2, None))
                self.assertEqual(len(requests), 3)
                self.assertEqual(requests[0][2], requests[1][2])
                events = {}
                for path, headers, body in requests:
                    self.assertEqual(path, "/hook")
                    signature = hmac.new(original_secret.encode(), headers["X-Kontur-Timestamp"].encode() + b"." + body,
                                         hashlib.sha256).hexdigest()
                    self.assertEqual(headers["X-Kontur-Signature"], "sha256=" + signature)
                    event = json.loads(body)
                    self.assertEqual(headers["X-Kontur-Event-ID"], event["event_id"])
                    events[event["kind"]] = event
                self.assertEqual(events["audit"]["actor"], "operator")
                self.assertEqual(events["alert"]["state"], "active")

                journals.record("Проверка смены адреса", "operator", 200)
                with patch.object(integrations, "send_webhook", side_effect=TimeoutError):
                    with self.assertRaises(TimeoutError):
                        integrations.webhook_cycle()
                body = {"expected_revision": updated.json()["revision"], "ldap": config["ldap"], "siem": config["siem"],
                        "webhook": {"enabled": True, "url": "https://receiver.example/new",
                                    "secret": "replacement-secret-123456", "ca_pem": pem}}
                changed = await self.call("PUT", body=body)
                self.assertEqual(changed.status_code, 200, changed.text)
                with patch.object(integrations, "send_webhook") as send:
                    self.assertTrue(integrations.webhook_cycle())
                    send.assert_not_called()
                self.assertEqual((await self.call("GET", "/status")).json()["webhook"]["last_drop_reason"],
                                 "destination_changed")
            finally:
                receiver.shutdown()
                worker.join(5)

    async def test_real_loopback_udp_tcp_tls_framing_and_tls_rejections(self):
        event = {"kind": "audit", "event_id": "stable", "action": "injection\r\n<0>1 forged", "password": "excluded upstream"}
        # Production capture allowlists fields before the RFC 5424 encoder.
        safe = integrations._event("audit", "stable", event)
        message = integrations.syslog_message(safe)
        self.assertTrue(message.startswith(b"<134>1 "))
        self.assertNotIn(b"\n", message)
        self.assertNotIn(b"excluded upstream", message)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(3)
        integrations.send_messages(integrations.SiemSettings(host="127.0.0.1", port=udp.getsockname()[1], transport="udp"), [safe])
        self.assertIn(b'"event_id":"stable"', udp.recv(20000))
        pem, cert_path, key_path = self.certificate()
        def receiver(tls):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            received = []
            def accept():
                try:
                    with listener:
                        connection, _ = listener.accept()
                        with connection:
                            connection.settimeout(3)
                            if tls:
                                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                                context.load_cert_chain(cert_path, key_path)
                                connection = context.wrap_socket(connection, server_side=True)
                            with connection:
                                received.append(connection.recv(20000))
                except (ssl.SSLError, ConnectionError, OSError):
                    pass
            thread = Thread(target=accept, daemon=True)
            thread.start()
            return listener.getsockname()[1], received, thread
        for transport in ("tcp", "tls"):
            port, received, thread = receiver(transport == "tls")
            integrations.send_messages(integrations.SiemSettings(host="localhost", port=port, transport=transport, ca_pem=pem), [safe])
            thread.join(5)
            frame = received[0]
            length, content = frame.split(b" ", 1)
            self.assertEqual(int(length), len(content))
            self.assertTrue(content.startswith(b"<134>1 "))
        for host, ca in (("127.0.0.1", pem), ("localhost", "")):
            port, _, thread = receiver(True)
            with self.assertRaises(ssl.SSLCertVerificationError):
                integrations.send_messages(integrations.SiemSettings(host=host, port=port, transport="tls", ca_pem=ca), [safe])
            thread.join(5)

    async def test_real_ldaps_and_starttls_verify_server_name(self):
        from ldap3.protocol.rfc4511 import LDAPMessage
        from pyasn1.codec.ber import decoder, encoder
        pem, cert_path, key_path = self.certificate()
        for transport in ("ldaps", "starttls"):
            for host, accepted in (("localhost", True), ("127.0.0.1", False)):
                listener = socket.socket()
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(5)
                port = listener.getsockname()[1]
                observed = []
                def receive():
                    try:
                        with listener:
                            connection, _ = listener.accept()
                            with connection:
                                connection.settimeout(3)
                                if transport == "starttls":
                                    request, _ = decoder.decode(connection.recv(10000), asn1Spec=LDAPMessage())
                                    observed.append(request["protocolOp"].getName())
                                    reply = LDAPMessage()
                                    reply["messageID"] = request["messageID"]
                                    reply["protocolOp"]["extendedResp"]["resultCode"] = 0
                                    reply["protocolOp"]["extendedResp"]["matchedDN"] = ""
                                    reply["protocolOp"]["extendedResp"]["diagnosticMessage"] = ""
                                    connection.sendall(encoder.encode(reply))
                                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                                context.load_cert_chain(cert_path, key_path)
                                with context.wrap_socket(connection, server_side=True) as secured:
                                    observed.append("tls")
                                    secured.recv(10000)
                    except (ssl.SSLError, ConnectionError, OSError):
                        pass
                thread = Thread(target=receive, daemon=True)
                thread.start()
                settings = integrations.LdapSettings(host=host, port=port, tls=transport, ca_pem=pem)
                if accepted:
                    connection = integrations._ldap_connection(settings, "cn=reader", "password")
                    self.assertFalse(connection.closed)
                    connection.unbind()
                else:
                    with self.assertRaisesRegex(integrations.DirectoryUnavailable, "^ldap_certificate_failed$"):
                        integrations._ldap_connection(settings, "cn=reader", "password")
                thread.join(5)
                self.assertFalse(thread.is_alive())
                if transport == "starttls":
                    self.assertEqual(observed[0], "extendedReq")
                if accepted:
                    self.assertIn("tls", observed)


if __name__ == "__main__":
    unittest.main()
