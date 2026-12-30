"""Security state transitions against real routers, isolated in temporary storage."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from http.cookies import SimpleCookie
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Barrier
from time import time
import unittest
from unittest.mock import patch

from fastapi import FastAPI, HTTPException
import httpx
import pyotp

from dns_security_api import access_control, account_security as security, auth, session_store, storage, users


class AccountSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory(prefix="kontur-security-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(patch.multiple(storage, STATE=self.root, SETUP_TOKEN=self.root / "setup-token"))
        self.patches.enter_context(patch.multiple(access_control, FILE=self.root / "access-control.json"))
        self.patches.enter_context(patch.object(auth, "PASSWORD_FILE", self.root / "bootstrap-password"))
        storage.ensure_setup_token()
        auth.PASSWORD_FILE.write_text("InitialPassword12!")
        session_store.initialize()
        self.clock = int(time())
        self.patches.enter_context(patch.object(security, "time", lambda: self.clock))
        app = FastAPI()
        for router in (auth.router, users.router, security.router, access_control.router):
            app.include_router(router)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")
        self.addAsyncCleanup(self.client.aclose)
        self.token = self.cookie(await self.login())

    @staticmethod
    def cookie(response):
        assert response.status_code in (200, 202, 204), response.text
        cookie = SimpleCookie()
        cookie.load(response.headers["set-cookie"])
        return cookie[auth.COOKIE].value

    async def login(self, username="admin", password="InitialPassword12!"):
        return await self.client.post("/api/v1/auth/login", json={"username": username, "password": password})

    async def call(self, method, path, body=None, token=None):
        return await self.client.request(method, "/api/v1/" + path, json=body,
                                         headers={"Cookie": auth.COOKIE + "=" + (token or self.token)})

    def otp(self, secret):
        return pyotp.TOTP(secret).at(self.clock)

    async def enroll(self):
        setup = await self.call("POST", "auth/security/totp/setup", {"current_password": "InitialPassword12!"})
        self.assertEqual(setup.status_code, 200, setup.text)
        secret = setup.json()["secret"]
        confirmed = await self.call("POST", "auth/security/totp/confirm", {"code": self.otp(secret)})
        self.assertEqual(confirmed.status_code, 200, confirmed.text)
        previous = self.token
        self.token = self.cookie(confirmed)
        return secret, confirmed.json()["recovery_codes"], previous

    def require_mfa(self):
        data = access_control._load()
        data["security_policy"]["mfa_required"] = True
        access_control._save(data)

    async def local_account(self, username="target", role="read-only"):
        created = await self.call("POST", "users", {"username":username, "password":"InitialPassword12!", "role":role})
        self.assertEqual(created.status_code, 201, created.text)
        return created.json()

    async def test_mandatory_mfa_restricts_existing_and_new_password_sessions(self):
        self.require_mfa()
        self.assertTrue(users.principal_from_cookie(self.token)["enrollment_only"])
        denied = await self.call("GET", "users")
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertEqual(denied.json()["detail"], "mfa_enrollment_required")
        capabilities = (await self.call("GET", "access/capabilities")).json()
        self.assertTrue(capabilities["mfa_enrollment_required"])
        self.assertEqual(capabilities["permissions"], [])
        signed = await self.login()
        self.assertEqual(signed.status_code, 202, signed.text)
        self.assertTrue(signed.json()["mfa_enrollment_required"])
        self.assertNotIn("challenge", signed.json())
        token = self.cookie(signed)
        row = session_store.resolve(token)
        self.assertTrue(row["enrollment_only"])
        self.assertLessEqual(row["expires_at"] - row["created_at"], 600)
        session = await self.call("GET", "auth/session", token=token)
        self.assertEqual(session.headers["X-Console-MFA-Enrollment"], "1")
        self.assertTrue((await self.call("GET", "users/me", token=token)).json()["mfa_enrollment_required"])
        direct = users.issue_session("bootstrap-admin", mfa_verified=True)
        self.assertTrue(users.principal_from_cookie(direct)["enrollment_only"])

    async def test_mandatory_mfa_enrollment_rotates_into_verified_full_session(self):
        self.require_mfa()
        self.token = self.cookie(await self.login())
        _, codes, restricted = await self.enroll()
        self.assertIsNone(users.principal_from_cookie(restricted))
        principal = users.principal_from_cookie(self.token)
        self.assertFalse(principal["enrollment_only"])
        self.assertTrue(principal["mfa_verified"])
        self.assertEqual((await self.call("GET", "users")).status_code, 200)
        denied = await self.call("POST", "auth/security/totp/disable", {"current_password":"InitialPassword12!", "code":codes[0]})
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(denied.json()["detail"], "mfa_required_by_policy")
        self.assertTrue(security.is_enabled("bootstrap-admin"))
        status = (await self.call("GET", "auth/security")).json()
        self.assertTrue(status["required"])
        self.assertFalse(status["enrollment_required"])

    async def test_managed_sessions_are_scoped_and_require_confirmation(self):
        target = await self.local_account()
        first = self.cookie(await self.login("target"))
        second = self.cookie(await self.login("target"))
        path = f"users/{target['id']}/sessions"
        self.assertEqual((await self.call("GET", "users/bootstrap-admin/sessions")).status_code, 409)
        self.assertEqual((await self.call("GET", "users/bootstrap-admin/sessions", token=first)).status_code, 403)
        listing = await self.call("GET", path)
        self.assertEqual(len(listing.json()["sessions"]), 2)
        self.assertNotIn(first, listing.text)
        actor_id = users.principal_from_cookie(self.token)["session_id"]
        proof = {"current_password": "InitialPassword12!"}
        cross = await self.call("POST", f"{path}/{actor_id}/revoke", proof)
        self.assertEqual(cross.status_code, 404)
        first_id = users.principal_from_cookie(first)["session_id"]
        denied = await self.call("POST", f"{path}/all/revoke", {"current_password": "IncorrectPassword!"})
        self.assertEqual(denied.status_code, 401)
        result = await self.call("POST", f"{path}/{first_id}/revoke", proof)
        self.assertEqual(result.status_code, 200)
        self.assertIsNone(users.principal_from_cookie(first))
        self.assertIsNotNone(users.principal_from_cookie(second))
        self.assertEqual((await self.call("POST", f"{path}/all/revoke", proof)).status_code, 200)
        self.assertIsNone(users.principal_from_cookie(second))
        self.assertIsNotNone(users.principal_from_cookie(self.token))

    async def test_revoke_sessions_preserves_mfa_and_requires_actor_factor(self):
        _, codes, _ = await self.enroll()
        actor = self.token
        target = await self.local_account()
        self.token = self.cookie(await self.login("target"))
        await self.enroll()
        target_token, self.token = self.token, actor
        path = f"users/{target['id']}/sessions/all/revoke"
        proof = {"current_password": "InitialPassword12!"}
        self.assertEqual((await self.call("POST", path, proof)).status_code, 401)
        self.assertIsNotNone(users.principal_from_cookie(target_token))
        proof["code"] = codes[0]
        self.assertEqual((await self.call("POST", path, proof)).status_code, 200)
        self.assertIsNone(users.principal_from_cookie(target_token))
        self.assertTrue(security.is_enabled(target["id"]))

    async def test_administrator_resets_another_factor_and_revokes_all_target_access(self):
        actor_token = self.token
        target = await self.local_account()
        self.token = self.cookie(await self.login("target"))
        _, target_codes, _ = await self.enroll()
        target_token = self.token
        self.token = actor_token
        reset = await self.call("POST", f"users/{target['id']}/mfa/reset", {"current_password":"InitialPassword12!"})
        self.assertEqual(reset.status_code, 200, reset.text)
        self.assertFalse(security.is_enabled(target["id"]))
        self.assertIsNone(users.principal_from_cookie(target_token))
        with self.assertRaises(HTTPException):
            security.verify_factor(target["id"], target_codes[0])
        self.assertEqual((await self.login("target")).status_code, 204)

    async def test_administrator_reset_requires_stepup_and_blocks_self_reset(self):
        target = await self.local_account()
        actor_token = self.token
        self.token = self.cookie(await self.login("target"))
        await self.enroll()
        self.token = actor_token
        wrong = await self.call("POST", f"users/{target['id']}/mfa/reset", {"current_password":"WrongPassword12!"})
        self.assertEqual(wrong.status_code, 401, wrong.text)
        self.assertTrue(security.is_enabled(target["id"]))
        denied = await self.call("POST", "users/bootstrap-admin/mfa/reset", {"current_password":"InitialPassword12!"})
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(denied.json()["detail"], "edit_own_mfa_in_security")

    async def test_user_manager_cannot_reset_privileged_bootstrap_factor(self):
        await self.enroll()
        data = access_control._load()
        data["roles"]["user-manager"] = {"name":"User manager", "description":"User administration", "permissions":["users_manage"]}
        access_control._save(data)
        salt, digest = users._hash_password("InitialPassword12!")
        manager = {"id":"d" * 32,"username":"manager","role":"user-manager","active":True,"token_version":1,
                   "password_salt":salt,"password_hash":digest}
        users._write_users([manager])
        manager_token = users.issue_session(manager["id"])
        sessions = await self.call("GET", "users/bootstrap-admin/sessions", token=manager_token)
        self.assertEqual(sessions.status_code, 403)
        denied = await self.call("POST", "users/bootstrap-admin/mfa/reset", {"current_password":"InitialPassword12!"}, token=manager_token)
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertTrue(security.is_enabled("bootstrap-admin"))

    async def test_admin_reset_requires_actor_factor_and_forces_target_reenrollment(self):
        _, actor_codes, _ = await self.enroll()
        target = await self.local_account()
        actor_token = self.token
        self.token = self.cookie(await self.login("target"))
        await self.enroll()
        target_token = self.token
        self.token = actor_token
        self.require_mfa()
        denied = await self.call("POST", f"users/{target['id']}/mfa/reset", {"current_password":"InitialPassword12!", "code":"invalid"})
        self.assertEqual(denied.status_code, 401, denied.text)
        self.assertTrue(security.is_enabled(target["id"]))
        data = access_control._load()
        data["login_failures"]["target"] = {"count":5, "locked_until":int(time()) + 900, "last_attempt_at":int(time())}
        access_control._save(data)
        reset = await self.call("POST", f"users/{target['id']}/mfa/reset", {"current_password":"InitialPassword12!", "code":actor_codes[0]})
        self.assertEqual(reset.status_code, 200, reset.text)
        self.assertTrue(reset.json()["mfa_required"])
        self.assertIsNone(users.principal_from_cookie(target_token))
        self.assertFalse(access_control.login_locked("target"))
        signed = await self.login("target")
        self.assertEqual(signed.status_code, 202, signed.text)
        self.assertTrue(signed.json()["mfa_enrollment_required"])
        self.assertTrue(users.principal_from_cookie(self.cookie(signed))["enrollment_only"])

    async def test_other_full_administrator_can_reset_active_bootstrap_factor(self):
        await self.local_account("second-admin", "administrator")
        await self.enroll()
        bootstrap_token = self.token
        self.token = self.cookie(await self.login("second-admin"))
        reset = await self.call("POST", "users/bootstrap-admin/mfa/reset", {"current_password":"InitialPassword12!"})
        self.assertEqual(reset.status_code, 200, reset.text)
        self.assertFalse(security.is_enabled("bootstrap-admin"))
        self.assertIsNone(users.principal_from_cookie(bootstrap_token))

    async def test_admin_mfa_reset_rechecks_session_after_stepup(self):
        target = await self.local_account()
        actor_token = self.token
        self.token = self.cookie(await self.login("target"))
        await self.enroll()
        self.token = actor_token
        original = security.verify_sensitive_action
        def revoke_after_proof(principal, password, code=""):
            generation = original(principal, password, code)
            session_store.revoke(actor_token)
            return generation
        with patch.object(security, "verify_sensitive_action", side_effect=revoke_after_proof):
            denied = await self.call("POST", f"users/{target['id']}/mfa/reset", {"current_password":"InitialPassword12!"})
        self.assertEqual(denied.status_code, 401, denied.text)
        self.assertTrue(security.is_enabled(target["id"]))

    async def test_concurrent_primary_password_budget_is_reserved_before_verification(self):
        with ThreadPoolExecutor(max_workers=16) as pool:
            attempts = list(pool.map(lambda _: access_control.reserve_login_attempt("target"), range(32)))
        self.assertEqual(sum(value is not None for value in attempts), 5)
        self.assertEqual(access_control._load()["login_failures"]["target"]["count"], 5)
        self.assertTrue(access_control.login_locked("target"))

    async def test_late_service_error_never_refunds_a_newer_password_budget(self):
        old_epoch = access_control.reserve_login_attempt("target")
        access_control.record_login_attempt("target", True)
        new_epoch = access_control.reserve_login_attempt("target")
        self.assertNotEqual(old_epoch, new_epoch)
        access_control.cancel_login_attempt("target", old_epoch)
        self.assertEqual(access_control._load()["login_failures"]["target"]["count"], 1)
        access_control.cancel_login_attempt("target", new_epoch)
        self.assertNotIn("target", access_control._load()["login_failures"])

    async def test_directory_outage_does_not_charge_password_budget(self):
        from dns_security_api import integrations
        with patch.object(integrations, "authenticate_directory", side_effect=integrations.DirectoryUnavailable("unavailable")):
            result = await self.login("directory-user", "Password12!")
        self.assertEqual(result.status_code, 503, result.text)
        self.assertNotIn("directory-user", access_control._load()["login_failures"])

    async def test_username_spray_cannot_reset_active_or_partial_lockout(self):
        now = int(time())
        data = access_control._load()
        data["login_failures"] = {"admin":{"count":5,"locked_until":now + 900,"last_attempt_at":now},
                                  "target":{"count":2,"locked_until":0,"last_attempt_at":now}}
        data["login_failures"].update({f"spray-{index}":{"count":1,"locked_until":0,"last_attempt_at":now} for index in range(998)})
        access_control._save(data)
        access_control.record_login_attempt("overflow-name", False)
        self.assertTrue(access_control.login_locked("admin"))
        self.assertTrue(access_control.login_locked("new-name"))
        self.assertEqual(access_control._load()["login_failures"]["target"]["count"], 2)
        self.assertLessEqual(len(access_control._load()["login_failures"]), 1000)

    async def test_null_role_patch_never_corrupts_the_permission_store(self):
        created = await self.call("POST", "access/roles", {"name":"Custom role", "description":"Original description", "permissions":["dns_read"]})
        self.assertEqual(created.status_code, 201, created.text)
        role_id = created.json()["id"]
        patched = await self.call("PATCH", "access/roles/" + role_id, {"name":None, "description":None, "permissions":None})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(patched.json()["name"], "Custom role")
        self.assertEqual(patched.json()["description"], "Original description")
        self.assertEqual(patched.json()["permissions"], ["dns_read"])
        self.assertEqual((await self.call("GET", "auth/session")).status_code, 204)

    async def test_demoted_actor_cannot_create_privileged_user_after_password_hash(self):
        salt, digest = users._hash_password("ActorPassword12!")
        actor = {"id":"a" * 32, "username":"delegated-admin", "role":"administrator", "active":True,
                 "token_version":1, "password_salt":salt, "password_hash":digest}
        users._write_users([actor])
        actor_token = users.issue_session(actor["id"])
        original_hash = users._hash_password
        def demote_during_hash(password):
            result = original_hash(password)
            actor["role"] = "operator"
            actor["token_version"] += 1
            users._write_users([actor])
            return result
        with patch.object(users, "_hash_password", side_effect=demote_during_hash):
            result = await self.call("POST", "users", {"username":"attacker-admin", "password":"AttackerPassword12!", "role":"administrator"}, token=actor_token)
        self.assertEqual(result.status_code, 401, result.text)
        self.assertEqual([row["username"] for row in users._read_users()], ["delegated-admin"])

    async def test_concurrent_bootstrap_migrations_create_only_one_administrator(self):
        ready = Barrier(2)
        original_hash = users._hash_password
        def synchronize_hashes(password):
            result = original_hash(password)
            ready.wait(timeout=5)
            return result
        with patch.object(users, "_hash_password", side_effect=synchronize_hashes):
            results = await asyncio.gather(*[self.call("PATCH", "users/me", {
                "username":name, "password":"ReplacementPassword12!", "current_password":"InitialPassword12!"})
                for name in ("first-admin", "second-admin")])
        self.assertEqual(sorted(response.status_code for response in results), [200, 401])
        self.assertEqual(len(users._read_users()), 1)

    async def test_revoked_session_cannot_confirm_prepared_mfa(self):
        setup = await self.call("POST", "auth/security/totp/setup", {"current_password":"InitialPassword12!"})
        original = security._principal
        resolved = False
        def revoke_after_initial_resolution(cookie):
            nonlocal resolved
            principal = original(cookie)
            if not resolved:
                resolved = True
                session_store.revoke(cookie)
            return principal
        with patch.object(security, "_principal", side_effect=revoke_after_initial_resolution):
            result = await self.call("POST", "auth/security/totp/confirm", {"code":self.otp(setup.json()["secret"])})
        self.assertEqual(result.status_code, 401, result.text)
        self.assertFalse(security.is_enabled("bootstrap-admin"))

    async def test_role_mutation_rechecks_session_after_initial_authorization(self):
        original = access_control._admin
        resolved = False
        def revoke_after_initial_resolution(cookie):
            nonlocal resolved
            principal = original(cookie)
            if not resolved:
                resolved = True
                session_store.revoke(cookie)
            return principal
        with patch.object(access_control, "_admin", side_effect=revoke_after_initial_resolution):
            result = await self.call("POST", "access/roles", {"name":"Unauthorized role", "permissions":["users_manage"]})
        self.assertEqual(result.status_code, 401, result.text)
        self.assertEqual(access_control._load()["roles"], {})

    async def test_directory_bind_result_cannot_override_new_local_shadow(self):
        from dns_security_api import integrations
        identity = {"directory_id":"provider:employee-id", "directory_revision":"revision1", "username":"employee", "role":"read-only"}
        def create_local_during_bind(username, password):
            salt, digest = users._hash_password("DifferentLocalPassword12!")
            users._write_users([{"id":"b" * 32, "username":"employee", "role":"read-only", "active":False,
                                 "token_version":1, "password_salt":salt, "password_hash":digest}])
            return identity
        with patch.object(integrations, "authenticate_directory", side_effect=create_local_during_bind), patch.object(integrations, "directory_enabled", return_value=True):
            result = await self.login("employee", "DirectoryPassword12!")
        self.assertEqual(result.status_code, 401, result.text)
        self.assertFalse((self.root / "directory-users.json").exists())

    async def test_opaque_session_stores_only_hash_and_logout_revokes(self):
        self.assertTrue(self.token.startswith("s2."))
        raw = (self.root / "sessions.json").read_text()
        self.assertNotIn(self.token, raw)
        self.assertIn(hashlib.sha256(self.token.encode()).hexdigest(), raw)
        self.assertIsNotNone(users.principal_from_cookie(self.token))
        await self.call("POST", "auth/logout")
        self.assertIsNone(users.principal_from_cookie(self.token))

    async def test_enrollment_requires_confirmation_and_encrypts_secret(self):
        setup = await self.call("POST", "auth/security/totp/setup", {"current_password": "InitialPassword12!"})
        self.assertFalse(security.is_enabled("bootstrap-admin"))
        secret = setup.json()["secret"]
        self.assertNotIn(secret, (self.root / "account-security.json").read_text())
        self.assertTrue((self.root / "security-vault.key").exists())
        self.assertNotEqual((self.root / "security-vault.key").read_bytes(), storage.SETUP_TOKEN.read_bytes())
        bad = await self.call("POST", "auth/security/totp/confirm", {"code": "abc123"})
        self.assertEqual(bad.status_code, 401)
        self.assertFalse(security.is_enabled("bootstrap-admin"))
        good = await self.call("POST", "auth/security/totp/confirm", {"code": self.otp(secret)})
        self.assertEqual(len(good.json()["recovery_codes"]), security.RECOVERY_COUNT)

    async def test_enabled_mfa_never_issues_cookie_before_factor(self):
        secret, codes, previous = await self.enroll()
        self.assertIsNone(users.principal_from_cookie(previous))
        first = await self.login()
        self.assertEqual(first.status_code, 202, first.text)
        self.assertNotIn("set-cookie", first.headers)
        self.clock += 30
        second = await self.client.post("/api/v1/auth/mfa/login", json={"challenge": first.json()["challenge"], "code": self.otp(secret)})
        self.assertEqual(second.status_code, 204, second.text)
        self.assertTrue(users.principal_from_cookie(self.cookie(second))["mfa_verified"])
        replay = await self.client.post("/api/v1/auth/mfa/login", json={"challenge": first.json()["challenge"], "code": codes[0]})
        self.assertEqual(replay.status_code, 401)

    async def test_recovery_code_is_hashed_single_use_and_otp_cannot_replay(self):
        secret, codes, _ = await self.enroll()
        raw = (self.root / "account-security.json").read_text()
        self.assertNotIn(codes[0], raw)
        security.verify_factor("bootstrap-admin", codes[0])
        with self.assertRaises(HTTPException):
            security.verify_factor("bootstrap-admin", codes[0])
        with self.assertRaises(HTTPException):
            security.verify_factor("bootstrap-admin", self.otp(secret))
        self.clock += 30
        security.verify_factor("bootstrap-admin", self.otp(secret))

    async def test_concurrent_recovery_consumption_succeeds_only_once(self):
        _, codes, _ = await self.enroll()
        def consume():
            try:
                security.verify_factor("bootstrap-admin", codes[0])
                return True
            except HTTPException:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: consume(), range(2)))
        self.assertEqual(sum(results), 1)

    async def test_mfa_brute_force_locks_account_and_expires_challenge(self):
        _, codes, _ = await self.enroll()
        challenge = (await self.login()).json()["challenge"]
        for _ in range(5):
            response = await self.client.post("/api/v1/auth/mfa/login", json={"challenge": challenge, "code": "invalid"})
            self.assertEqual(response.status_code, 401)
        new = (await self.login()).json()["challenge"]
        locked = await self.client.post("/api/v1/auth/mfa/login", json={"challenge": new, "code": codes[0]})
        self.assertEqual(locked.status_code, 429)
        self.clock += 301
        expired = await self.client.post("/api/v1/auth/mfa/login", json={"challenge": new, "code": codes[0]})
        self.assertEqual(expired.status_code, 401)

    async def test_setup_confirmation_is_bound_to_initiating_session(self):
        setup = await self.call("POST", "auth/security/totp/setup", {"current_password": "InitialPassword12!"})
        other = self.cookie(await self.login())
        response = await self.call("POST", "auth/security/totp/confirm", {"code": self.otp(setup.json()["secret"])}, token=other)
        self.assertEqual(response.status_code, 409)

    async def test_session_list_revoke_one_and_others_enforces_ownership(self):
        other = self.cookie(await self.login())
        listing = (await self.call("GET", "auth/sessions")).json()["sessions"]
        self.assertEqual(len(listing), 2)
        self.assertEqual(sum(row["current"] for row in listing), 1)
        current = next(row for row in listing if row["current"])
        self.assertIn("ip", current)
        self.assertIn("user_agent", current)
        missing = await self.call("DELETE", "auth/sessions/unknown")
        self.assertEqual(missing.status_code, 404)
        await self.call("POST", "auth/sessions/revoke-others")
        self.assertIsNone(users.principal_from_cookie(other))
        self.assertIsNotNone(users.principal_from_cookie(self.token))
        await self.call("DELETE", "auth/sessions/" + current["id"])
        self.assertIsNone(users.principal_from_cookie(self.token))

    def legacy_cookie(self):
        payload = f"{int(time()) + 3600}.{secrets.token_hex(16)}"
        return payload + "." + auth.sign(payload)

    async def test_legacy_cookies_have_bounded_grace_and_revoke(self):
        legacy = self.legacy_cookie()
        self.assertIsNotNone(users.principal_from_cookie(legacy))
        session_store.revoke(legacy)
        self.assertIsNone(users.principal_from_cookie(legacy))
        never_registered = self.legacy_cookie()
        session_store.revoke(never_registered)
        self.assertIsNone(users.principal_from_cookie(never_registered))
        with patch.object(session_store, "time", return_value=time() + 901):
            self.assertIsNone(users.principal_from_cookie(self.legacy_cookie()))

    async def test_legacy_cookie_cannot_bypass_mfa(self):
        legacy = self.legacy_cookie()
        await self.enroll()
        self.assertIsNone(users.principal_from_cookie(legacy))

    async def test_profile_only_edit_needs_no_password_and_keeps_session(self):
        result = await self.call("PATCH", "users/me", {"full_name": "Test Administrator"})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotIn("set-cookie", result.headers)
        self.assertIsNotNone(users.principal_from_cookie(self.token))

    async def test_bootstrap_migration_preserves_mfa_and_revokes_old_sessions(self):
        secret, codes, previous = await self.enroll()
        changed = await self.call("PATCH", "users/me", {"username": "localadmin", "password": "DifferentPassword12!", "current_password": "InitialPassword12!", "code": codes[0]})
        self.assertEqual(changed.status_code, 200, changed.text)
        identity = users.principal_from_cookie(self.cookie(changed))
        self.assertTrue(security.is_enabled(identity["id"]))
        self.assertFalse(security.is_enabled("bootstrap-admin"))
        self.assertIsNone(users.principal_from_cookie(self.token))
        self.assertEqual((await self.login()).status_code, 401)
        self.assertEqual((await self.login("localadmin", "DifferentPassword12!")).status_code, 202)

    async def test_failed_bootstrap_migration_persists_mfa_before_account_write(self):
        _, codes, _ = await self.enroll()
        original_write = storage.write_private
        def fail_disabled_marker(path, value):
            if path.name == "bootstrap-disabled":
                raise OSError("simulated disk failure")
            return original_write(path, value)
        with patch.object(storage, "write_private", side_effect=fail_disabled_marker):
            with self.assertRaises(OSError):
                await self.call("PATCH", "users/me", {"username":"localadmin", "password":"DifferentPassword12!", "current_password":"InitialPassword12!", "code":codes[0]})
        local = users._read_users()[0]
        self.assertTrue(security.is_enabled(local["id"]))
        self.assertTrue(security.is_enabled("bootstrap-admin"))
        self.assertEqual((await self.login("localadmin", "DifferentPassword12!")).status_code, 202)
        self.assertEqual((await self.login()).status_code, 202)

    async def test_password_change_revokes_existing_and_legacy_sessions(self):
        changed = await self.call("PATCH", "users/me", {"username": "localadmin", "password": "DifferentPassword12!", "current_password": "InitialPassword12!"})
        self.token = self.cookie(changed)
        old = self.token
        second = self.cookie(await self.login("localadmin", "DifferentPassword12!"))
        changed = await self.call("PATCH", "users/me", {"password": "AnotherPassword12!", "current_password": "DifferentPassword12!"})
        self.assertEqual(changed.status_code, 200, changed.text)
        self.assertIsNone(users.principal_from_cookie(old))
        self.assertIsNone(users.principal_from_cookie(second))
        self.assertIsNotNone(users.principal_from_cookie(self.cookie(changed)))

    async def test_local_namespace_never_falls_through_to_ldap(self):
        salt, digest = users._hash_password("StrongPassword12!")
        users._write_users([{"id":"local", "username":"employee", "role":"read-only", "active":False, "token_version":1, "password_salt":salt, "password_hash":digest}])
        with patch.object(users, "authenticate_directory", side_effect=AssertionError("must not call LDAP")):
            self.assertEqual((await self.login("employee", "StrongPassword12!")).status_code, 401)
            self.assertEqual((await self.login("ADMIN", "wrong")).status_code, 401)

    async def test_directory_login_uses_stable_identity_and_never_persists_password(self):
        from dns_security_api import integrations
        identity = {"directory_revision":"revision1", "directory_id":"provider:employee-id", "username":"employee", "role":"read-only", "full_name":"Directory Employee"}
        with patch.object(integrations, "authenticate_directory", return_value=identity), patch.object(integrations, "directory_enabled", return_value=True):
            logged = await self.login("employee", "DirectoryPassword12!")
            self.assertEqual(logged.status_code, 204, logged.text)
            token = self.cookie(logged)
            principal = users.principal_from_cookie(token)
            self.assertEqual(principal["id"], "ldap:provider:employee-id")
            self.assertEqual(principal["source"], "ldap")
            self.assertNotIn("DirectoryPassword12!", (self.root / "directory-users.json").read_text())
            profile = await self.call("GET", "users/me", token=token)
            self.assertEqual(profile.json()["auth_source"], "ldap")
            blocked_edit = await self.call("PATCH", "users/me", {"full_name":"New name"}, token=token)
            self.assertEqual(blocked_edit.status_code, 409)
            with patch.object(integrations, "directory_enabled", return_value=False):
                self.assertIsNone(users.principal_from_cookie(token))
            identity["role"] = "operator"
            relogin = await self.login("employee", "DirectoryPassword12!")
            self.assertEqual(relogin.status_code, 204, relogin.text)
            self.assertIsNone(users.principal_from_cookie(token))

    async def test_disable_and_regenerate_rotate_sessions_and_recovery_codes(self):
        _, codes, _ = await self.enroll()
        old = self.token
        regenerated = await self.call("POST", "auth/security/recovery-codes", {"current_password":"InitialPassword12!", "code":codes[0]})
        self.assertEqual(regenerated.status_code, 200, regenerated.text)
        self.assertIsNone(users.principal_from_cookie(old))
        self.token = self.cookie(regenerated)
        with self.assertRaises(HTTPException):
            security.verify_factor("bootstrap-admin", codes[1])
        disabled = await self.call("POST", "auth/security/totp/disable", {"current_password":"InitialPassword12!", "code":regenerated.json()["recovery_codes"][0]})
        self.assertEqual(disabled.status_code, 200, disabled.text)
        self.assertFalse(security.is_enabled("bootstrap-admin"))
        self.assertIsNone(users.principal_from_cookie(self.token))

    async def test_portable_restore_cannot_resurrect_recovery_codes_or_otp(self):
        secret, codes, _ = await self.enroll()
        backup = security.export_backup_state()
        security.verify_factor("bootstrap-admin", codes[0])
        self.clock += 30
        security.verify_factor("bootstrap-admin", self.otp(secret))
        before_generation = security.generation("bootstrap-admin")
        prepared = security.prepare_backup_restore(backup, {"bootstrap-admin"})
        restored = prepared["accounts"]["bootstrap-admin"]
        self.assertEqual(restored["recovery_hashes"], [])
        self.assertGreater(restored["generation"], before_generation)
        security._save(prepared)
        self.assertIsNone(users.principal_from_cookie(self.token))
        with self.assertRaises(HTTPException):
            security.verify_factor("bootstrap-admin", codes[0])
        with self.assertRaises(HTTPException):
            security.verify_factor("bootstrap-admin", self.otp(secret))
        self.clock += 30
        challenge = (await self.login()).json()["challenge"]
        completed = await self.client.post("/api/v1/auth/mfa/login", json={"challenge": challenge, "code": self.otp(secret)})
        self.token = self.cookie(completed)
        self.assertTrue((await self.call("GET", "auth/security")).json()["recovery_codes_need_regeneration"])

    async def test_portable_bootstrap_remap_preserves_live_replay_counter(self):
        secret, codes, _ = await self.enroll()
        portable = security.export_backup_state()
        portable["accounts"]["new-portable-id"] = portable["accounts"].pop("bootstrap-admin")
        self.clock += 30
        security.verify_factor("bootstrap-admin", pyotp.TOTP(secret).at(self.clock + 30))
        prepared = security.prepare_backup_restore(portable, {"new-portable-id"})
        self.assertEqual(prepared["accounts"]["new-portable-id"]["last_step"], self.clock // 30 + 1)
        self.assertEqual(prepared["accounts"]["new-portable-id"]["recovery_hashes"], [])

    async def test_portable_restore_rejects_future_live_same_secret_before_writes(self):
        _, _, _ = await self.enroll()
        portable = security.export_backup_state()
        portable["accounts"]["new-portable-id"] = portable["accounts"].pop("bootstrap-admin")
        live = security._load()
        live["accounts"]["bootstrap-admin"]["last_step"] = self.clock // 30 + 120
        security._save(live)
        before = {path.name: path.read_bytes() for path in self.root.iterdir() if path.is_file()}
        with self.assertRaises(HTTPException) as failed:
            security.prepare_backup_restore(portable, {"new-portable-id"})
        self.assertEqual(failed.exception.status_code, 409)
        self.assertEqual(failed.exception.detail, "full_backup_mfa_clock_out_of_range")
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.root.iterdir() if path.is_file()})

    async def test_portable_restore_different_secret_does_not_inherit_future_counter(self):
        _, _, _ = await self.enroll()
        portable = security.export_backup_state()
        portable["accounts"]["bootstrap-admin"]["secret"] = pyotp.random_base32()
        live = security._load()
        live["accounts"]["bootstrap-admin"]["last_step"] = self.clock // 30 + 120
        security._save(live)
        prepared = security.prepare_backup_restore(portable, {"bootstrap-admin"})
        self.assertLessEqual(prepared["accounts"]["bootstrap-admin"]["last_step"], self.clock // 30 + 1)

    async def test_challenge_bound_to_user_agent_and_number_is_bounded(self):
        _, codes, _ = await self.enroll()
        identity = users.current_identity("bootstrap-admin")
        for _ in range(8):
            security.create_challenge(identity, identity["version"])
        first = await self.login()
        self.assertEqual(len(security._challenges()), 5)
        wrong_client = await self.client.post("/api/v1/auth/mfa/login", json={"challenge":first.json()["challenge"], "code":codes[0]}, headers={"User-Agent":"different-browser"})
        self.assertEqual(wrong_client.status_code, 401)

    async def test_stale_factor_proof_cannot_issue_session_after_mfa_change(self):
        _, codes, _ = await self.enroll()
        identity = users.current_identity("bootstrap-admin")
        first = security.create_challenge(identity, identity["version"])
        principal = security.consume_challenge(first["challenge"], codes[0])
        data = security._load()
        data["accounts"]["bootstrap-admin"]["generation"] += 1
        security._save(data)
        with self.assertRaises(HTTPException):
            auth._login_response(principal, None, mfa_verified=True)

    async def test_missing_vault_key_and_corrupt_registry_fail_closed(self):
        await self.enroll()
        (self.root / "security-vault.key").unlink()
        with self.assertRaises(RuntimeError):
            security.verify_factor("bootstrap-admin", "123456")
        (self.root / "sessions.json").write_text("[]")
        self.assertIsNone(users.principal_from_cookie(self.token))


if __name__ == "__main__":
    unittest.main()
