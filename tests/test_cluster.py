import asyncio
import json
import unittest
from contextlib import ExitStack
from pathlib import Path

from fastapi import HTTPException
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from dns_security_api import (
    auth,
    cluster,
    cluster_access,
    dns_backups,
    dns_settings,
    ingest,
    journals,
    storage,
    users,
)
from dns_security_api import cluster_tls as tls


class ClusterTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(TemporaryDirectory()))
        for module, key, value in [
            (storage, "STATE", root), (storage, "CONFIG", root / "clickhouse.json"),
            (ingest, "NODE_ID", root / "analytics-node-id"), (auth, "PASSWORD_FILE", root / "password"),
            (cluster, "address", lambda raw: "127.0.0.1"), (journals, "record", lambda *args: None),
            (dns_settings, "applied_snapshot", dns_settings.initial), (cluster, "assets", dict),
        ]:
            stack.enter_context(patch.object(module, key, value))
        auth.PASSWORD_FILE.write_text("test-only-password")
        self.packet = cluster.decode(cluster.invite("127.0.0.1"))
        data = cluster.load()
        ctx = tls.context(data["ca"]["cert"], data, server=True)
        server = await asyncio.start_server(cluster.handle, "127.0.0.1", 0, ssl=ctx)
        self.addAsyncCleanup(server.wait_closed)
        self.addAsyncCleanup(self.close_server, server)
        stack.enter_context(patch.object(cluster, "PORT", server.sockets[0].getsockname()[1]))
        self.node = {"id": uuid4().hex, "key": tls.keypair(), "address": "127.0.0.1", "ca": self.packet["ca"]}

    async def close_server(self, server):
        server.close()

    async def request(self, action, **body):
        return await asyncio.to_thread(cluster.call, self.node, action, body, bootstrap=action == "enroll")

    async def enroll(self):
        result = await self.request("enroll", token=self.packet["token"], public=tls.public(self.node["key"]))
        self.node["cert"] = result["cert"]

    async def test_tls_enrollment_renewal_and_revocation(self):
        await self.enroll()
        with self.assertRaises(ValueError):
            await self.enroll()
        sync = {"applied": "", "local": "", "queued": 0, "source": "", "assets": {}, "renew": True}
        result = await self.request("sync", **sync)
        self.assertNotEqual(result["cert"], self.node["cert"])
        self.assertEqual(result["dns"]["source_revision"], "initial")
        directory = cluster_access.prepare(result["directory"])
        self.assertTrue(users._verify_password(auth.PASSWORD_FILE.read_text(), directory["users"][0]))
        self.assertNotIn("clickhouse", result)
        self.assertNotIn("secret", json.dumps(directory["factors"]))
        self.node["cert"] = result["cert"]
        await self.request("sync", **sync)
        data = cluster.load()
        data["peers"].clear()
        cluster.save(data)
        with self.assertRaises(ValueError):
            await self.request("sync", **sync)

    async def test_events_retry_and_node_binding(self):
        await self.enroll()
        token = uuid4().hex
        batches = [{"id": uuid4().hex, "events": [{"tags": [], "client": "192.168.1.1",
                    "revision": "initial", "name": "example.org.", "qtype": "A", "rcode": "NOERROR",
                    "cache_hit": False, "latency_ms": 1, "time": "2026-12-15T12:00:00+00:00"}]}]
        with self.assertRaises(ValueError):
            await self.request("events", token=token, batches=batches)
        storage.CONFIG.touch()
        with patch.object(storage, "write_client") as db, \
                patch.object(cluster.integrations, "capture_dns_batch", side_effect=OSError) as capture, \
                patch.object(cluster.integrations, "record_capture_failure") as failure:
            for _ in range(2):
                self.assertEqual(await self.request("events", token=token, batches=batches), {"ack": token})
            db.return_value.insert.assert_called_once()
            capture.assert_called_once()
            failure.assert_called_once()

            self.assertEqual(db.return_value.insert.call_args.args[1][0][2].hex, self.node["id"])

    async def test_sync_recovers_only_a_recorded_dns_revision(self):
        root = storage.STATE
        initial = dns_settings.initial()
        master = initial.model_copy(update={"revision": uuid4().hex})
        replica = {"role": "replica", "master": "replica-test", "ca": "test", "cert": "test",
                   "local": initial.revision, "source": ""}
        save = cluster.save

        def interrupt(data):
            if data.get("source") == master.revision:
                raise OSError("test interruption before cluster bookkeeping")
            save(data)

        with patch.multiple(dns_settings, STATE=root, SNAPSHOT=root / "settings.json"), \
                patch.object(dns_backups, "HISTORY", root / "history"), \
                patch.multiple(cluster.node_monitor, counters=dict, info=lambda _: {}), \
                patch.object(tls, "due", return_value=False), \
                patch.object(cluster, "call", side_effect=[{"dns": dns_backups.document(master)}, {}]) as call:
            save(replica)
            with patch.object(cluster, "save", side_effect=interrupt), self.assertRaises(OSError):
                cluster.sync()
            snapshot = dns_settings.settings()
            self.assertEqual(cluster.load()["dns_pending"]["revision"], snapshot.revision)
            self.assertEqual(cluster.load()["source"], "")
            cluster.sync()
            self.assertEqual(call.call_args.args[2]["source"], master.revision)
            self.assertEqual(cluster.load()["local"], snapshot.revision)
            self.assertNotIn("dns_pending", cluster.load())
            dns_settings.stage_settings(initial.settings, actor="local edit")
            with self.assertRaises(HTTPException) as error:
                cluster.sync()
            self.assertEqual(error.exception.status_code, 409)
            self.assertEqual(call.call_count, 2)

    async def test_expired_token_and_wrong_ca(self):
        data = cluster.load()
        data["invitation"]["expires"] = 0
        cluster.save(data)
        with self.assertRaises(ValueError):
            await self.enroll()
        self.node["ca"] = tls.authority("other")["cert"]
        with self.assertRaises(OSError):
            await self.enroll()

    async def test_master_renewal_preserves_trust(self):
        original = cluster.load()
        with patch.object(tls, "due", side_effect=lambda pem, days=30: days == 30):
            new = cluster.maintain()
        self.assertNotEqual(new["key"], original["key"])
        self.assertEqual(new["ca"], original["ca"])
        self.assertEqual(cluster.path().stat().st_mode & 0o777, 0o600)
        self.assertNotIn("PRIVATE KEY", cluster.path().read_text())

    async def test_directory_admin_can_inspect_but_not_change_cluster(self):
        from fastapi import HTTPException, Response
        principal = {"role": "administrator", "source": "ldap", "username": "directory-admin"}
        with patch.object(users, "principal_from_cookie", return_value=principal), patch.object(
                dns_settings, "require_setup_token"):
            result = cluster.status(Response(), "session")
            self.assertEqual(result["role"], "master")
            self.assertFalse(result["can_manage"])
            self.assertNotIn("key", result)
            with self.assertRaises(HTTPException) as denied:
                cluster.configure(cluster.Command(action="invite"), Response(), "session", "token")
            self.assertEqual(denied.exception.status_code, 403)
            principal["role"] = "viewer"
            with self.assertRaises(HTTPException) as denied:
                cluster.status(Response(), "session")
            self.assertEqual(denied.exception.status_code, 403)


def test_master_reconciles_delivery_after_lost_ack(tmp_path, monkeypatch):
    from copy import deepcopy

    monkeypatch.setattr(storage, "CONFIG", tmp_path / "clickhouse.json")
    storage.CONFIG.touch()
    node = uuid4().hex
    token = uuid4().hex
    data = {"peers": {node: {}}}
    body = {"token": token, "batches": [{"id": uuid4().hex, "events": [{}]}]}
    saved = []
    with patch.object(cluster, "save", side_effect=lambda state: saved.append(deepcopy(state))), \
         patch.object(ingest, "row_for"), \
         patch.object(ingest, "insert_rows", side_effect=[TimeoutError, None]) as insert, \
         patch.object(cluster.integrations, "capture_dns_batch"):
        try:
            cluster.receive_events(data, node, body)
        except TimeoutError:
            pass
        else:
            raise AssertionError("expected a delivery timeout")
        assert saved[-1]["peers"][node]["pending_delivery"] == token
        assert cluster.receive_events(saved[-1], node, body) == {"ack": token}
        assert "pending_delivery" not in saved[-1]["peers"][node]
        assert cluster.receive_events(saved[-1], node, body) == {"ack": token}
    assert [call.kwargs["retry"] for call in insert.call_args_list] == [False, True]
