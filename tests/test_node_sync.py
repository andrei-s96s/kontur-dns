"""Signed node rollout and rollback, isolated from the live DNS volumes."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx

from dns_security_api import dns_backups, dns_settings, journals, main, node_sync, storage


class NodeSyncTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = TemporaryDirectory(prefix="node-sync-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.peer_file = self.root / "peers.json"
        self.key = bytes.fromhex("ab" * 32)
        self.peer_file.write_text(json.dumps({"peers": {"controller": self.key.hex()}}))
        self.peer_file.chmod(0o600)
        self.env = patch.dict(os.environ, {"DNS_SECURITY_NODE_ID": "follower",
            "DNS_SECURITY_NODE_PEERS_FILE": str(self.peer_file)}, clear=False)
        self.env.start(); self.addCleanup(self.env.stop)
        self.patches = [
            patch.multiple(dns_settings, STATE=self.root / "dns-config", STATUS=self.root / "dns-status",
                           SNAPSHOT=self.root / "dns-config" / "settings.json"),
            patch.multiple(storage, STATE=self.root / "api-state"),
            patch.object(dns_backups, "HISTORY", self.root / "history"),
            patch.object(journals, "AUDIT", self.root / "api-state" / "audit.json"),
        ]
        for current in self.patches:
            current.start(); self.addCleanup(current.stop)
        (self.root / "api-state").mkdir()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="https://follower.test")
        self.addAsyncCleanup(self.client.aclose)

    def headers(self, body=b"", *, method="POST", path="/node-sync/v1/apply", sequence=1,
                target="follower", stamp=None):
        stamp = str(int(time()) if stamp is None else stamp)
        nonce = uuid4().hex
        number = str(sequence)
        signature = node_sync.signature(self.key, method, path, "controller", target, number, stamp, nonce, body)
        return {"X-DNS-Node": "controller", "X-DNS-Target": target, "X-DNS-Sequence": number,
                "X-DNS-Timestamp": stamp, "X-DNS-Nonce": nonce, "X-DNS-Signature": signature}

    def payload(self, *, operation="apply", expected="initial"):
        source = dns_settings.initial()
        return json.dumps({"operation": operation, "expected_local_revision": expected,
                           "backup": dns_backups.document(source)}, separators=(",", ":")).encode()

    async def send(self, body, **headers):
        return await self.client.post("/node-sync/v1/apply", content=body, headers=self.headers(body, **headers))

    async def test_disabled_without_local_key(self):
        with patch.dict(os.environ, {"DNS_SECURITY_NODE_PEERS_FILE": ""}):
            response = await self.client.get("/node-sync/v1/status", headers=self.headers(method="GET", path="/node-sync/v1/status", sequence=0))
        self.assertEqual(response.status_code, 404)
        self.assertFalse((self.root / "dns-config" / "settings.json").exists())

    async def test_signed_status_rollout_replay_and_rollback(self):
        status = await self.client.get("/node-sync/v1/status", headers=self.headers(method="GET", path="/node-sync/v1/status", sequence=0))
        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["local_revision"], "initial")
        body = self.payload()
        rollout = await self.send(body)
        self.assertEqual(rollout.status_code, 202, rollout.text)
        revision = rollout.json()["local_revision"]
        self.assertEqual(dns_settings.settings().revision, revision)
        replay = await self.send(body)
        self.assertEqual(replay.status_code, 409, replay.text)
        self.assertEqual(replay.json()["detail"], "node_sync_replayed_sequence")
        self.assertEqual(dns_settings.settings().revision, revision)
        status = await self.client.get("/node-sync/v1/status", headers=self.headers(method="GET", path="/node-sync/v1/status", sequence=0))
        self.assertEqual(status.json()["last_peer_sequence"], 1)
        self.assertEqual(status.json()["last_peer_source_revision"], "initial")
        rollback = await self.send(self.payload(operation="rollback", expected=revision), sequence=2)
        self.assertEqual(rollback.status_code, 202, rollback.text)
        self.assertEqual(rollback.json()["operation"], "rollback")
        self.assertNotEqual(rollback.json()["local_revision"], revision)
        self.assertEqual(len(list((self.root / "history").glob("*.json"))), 3)

    async def test_signature_target_time_cas_and_checksum_fail_closed(self):
        body = self.payload()
        tampered = self.headers(body)
        response = await self.client.post("/node-sync/v1/apply", content=body + b" ", headers=tampered)
        self.assertEqual(response.status_code, 403)
        self.assertEqual((await self.send(body, target="other")).status_code, 403)
        self.assertEqual((await self.send(body, stamp=int(time()) - 200)).status_code, 403)
        wrong = json.loads(body)
        wrong["expected_local_revision"] = "f" * 32
        encoded = json.dumps(wrong).encode()
        self.assertEqual((await self.send(encoded)).status_code, 409)
        bad = json.loads(body)
        bad["backup"]["settings"]["blacklist"].append("changed.example")
        encoded = json.dumps(bad).encode()
        self.assertEqual((await self.send(encoded)).status_code, 422)
        self.assertFalse((self.root / "dns-config" / "settings.json").exists())
        self.assertFalse((self.root / "api-state" / "node-sync" / "controller.json").exists())

    async def test_claimed_sequence_remains_consumed_after_stage_failure(self):
        body = self.payload()
        with patch.object(dns_settings, "stage_settings", side_effect=RuntimeError("simulated disk error")):
            with self.assertRaises(RuntimeError):
                await self.send(body)
        ledger = json.loads((self.root / "api-state" / "node-sync" / "controller.json").read_text())
        self.assertEqual(ledger["sequence"], 1)
        self.assertEqual(ledger["state"], "accepted")
        self.assertEqual((await self.send(body)).status_code, 409)


if __name__ == "__main__":
    unittest.main()
