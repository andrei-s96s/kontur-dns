"""Operational alerts: temporary state, synthetic observations, no external sends."""
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import httpx
from fastapi import FastAPI

from dns_security_api import access_control, alerts, dns_settings, feeds, full_backup, integrations, journals, main, storage, users


class AlertTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = TemporaryDirectory(prefix="kontur-alerts-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.status = self.root / "status"
        self.status.mkdir()
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        for module, values in (
            (storage, {"STATE": self.root, "CONFIG": self.root / "clickhouse.json"}),
            (access_control, {"FILE": self.root / "access-control.json"}),
            (dns_settings, {"STATUS": self.status, "SNAPSHOT": self.root / "dns-settings.json"}),
            (feeds, {"STATE_FILE": self.root / "feeds.json"}),
        ):
            self.patches.enter_context(patch.multiple(module, **values))
        self.patches.enter_context(patch.object(users, "principal_from_cookie", side_effect=lambda token:
            {"id": token, "username": token, "role": token} if token in access_control.SYSTEM_ROLES else None))
        self.patches.enter_context(patch.object(dns_settings, "settings", return_value=SimpleNamespace(settings=SimpleNamespace(feeds=[], categories=[]))))
        app = FastAPI()
        app.include_router(alerts.router)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")
        self.addAsyncCleanup(self.client.aclose)
        self.now = datetime.now(UTC)

    async def call(self, method, path="", body=None, role="administrator"):
        return await self.client.request(method, "/api/v1/alerts" + path, json=body,
            headers={"Cookie": "dns_console_session=" + role})

    def metrics(self, count=50, latency=100, ratio=0):
        return {"samples": count, "latency_p95_ms": latency, "servfail_percent": ratio,
            "source": "journal", "window_minutes": 5, "partial": True}

    async def test_security_manager_without_dns_read_can_load_and_save_thresholds(self):
        principal = {"id": "security-only", "username": "security-only", "role": "security-only"}
        with patch.object(users, "principal_from_cookie", return_value=principal), patch.object(access_control, "has_permission", side_effect=lambda actor, permission: permission == "security_policy_manage"), patch.object(access_control, "role_catalog", return_value={"security-only": {}}), patch.object(journals, "AUDIT", self.root / "audit.json"):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="https://test", headers={"X-Console-Role": "security-only", "Cookie": "dns_console_session=fixture"}) as client:
                response = await client.get("/api/v1/alerts/settings")
                self.assertEqual(response.status_code, 200, response.text)
                settings = response.json()
                settings["latency_p95_ms"] = 600
                response = await client.put("/api/v1/alerts/settings", json=settings)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual((await client.get("/api/v1/alerts")).status_code, 403)

    async def test_thresholds_sample_floor_and_disabled_settings(self):
        settings = alerts.AlertSettings()
        running = {"state": "running", "updated_at": self.now.timestamp()}
        self.assertEqual(alerts.conditions(settings, running, self.metrics(1, 1000, 100), {}, self.now), {})
        found = alerts.conditions(settings, running, self.metrics(100, 1000, 10), {}, self.now)
        self.assertEqual(set(found), {"latency", "servfail"})
        settings.enabled = False
        self.assertEqual(alerts.conditions(settings, {"state": "error"}, self.metrics(100, 1000, 100), {}, self.now), {})
        invalid = settings.model_dump()
        invalid["evaluation_interval_seconds"] = 1
        self.assertEqual((await self.call("PUT", "/settings", invalid)).status_code, 422)

    async def test_metrics_need_positive_recovery_evidence(self):
        values = [self.metrics(50, 900, 30), self.metrics(0), self.metrics(19), self.metrics(20)]
        with patch.object(dns_settings, "read_status", return_value={}), patch.object(
                alerts, "_recent_metrics", side_effect=values):
            for expected in ("active", "active", "active", "resolved"):
                alerts.evaluate_once()
                self.assertEqual([e["state"] for e in alerts._state()["events"]], [expected] * 2)

    async def test_backlog_and_independent_delivery(self):
        alerts._save(dict(events=[], pending_exports=[
            dict(identity=str(n), event={}) for n in range(400)]))
        with patch.object(dns_settings, "read_status", return_value={"state": "error"}), patch.object(
                alerts, "_recent_metrics", return_value=self.metrics()), patch.object(
                integrations, "enqueue", side_effect=BufferError()), patch.object(
                integrations, "enqueue_webhook") as webhook:
            alerts.evaluate_once()
            alerts.evaluate_once()
            pending = alerts._state()["pending_exports"]
            self.assertEqual(len(pending), 401)
            self.assertEqual(pending[0]["identity"], "0")
            self.assertEqual(webhook.call_count, 2 * alerts.EXPORT_BATCH)

    async def test_runtime_error_immediate_offline_and_startup_grace(self):
        settings = alerts.AlertSettings()
        self.assertIn("dns", alerts.conditions(settings, {"state": "error"}, self.metrics(), {}, self.now))
        self.assertIn("dns", alerts.conditions(settings, {"state": "offline", "error": "failed config"}, self.metrics(), {}, self.now))
        self.assertNotIn("dns", alerts.conditions(settings, {"state": "starting"}, self.metrics(), {}, self.now))
        stale = {"state": "offline", "updated_at": (self.now - timedelta(seconds=31)).timestamp()}
        self.assertIn("dns", alerts.conditions(settings, stale, self.metrics(), {}, self.now))
        with patch.object(dns_settings, "read_status", return_value={"state": "starting"}), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics()):
            alerts.evaluate_once()
            self.assertEqual(alerts._state()["events"], [])
            state = alerts._state()
            state["unavailable_since"] = (self.now - timedelta(seconds=35)).timestamp()
            alerts._save(state)
            alerts.evaluate_once()
        self.assertEqual(alerts._state()["events"][0]["key"], "dns")

    async def test_active_resolved_reopened_dedup_and_idempotent_ack(self):
        runtime = {"state": "running"}
        with patch.object(dns_settings, "read_status", return_value=runtime), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics(50, 1000)):
            alerts.evaluate_once()
            alerts.evaluate_once()
        rows = (await self.call("GET")).json()["events"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["occurrences"], 1)
        identifier = rows[0]["id"]
        self.assertEqual((await self.call("POST", "/" + identifier + "/ack", role="read-only")).status_code, 403)
        first = await self.call("POST", "/" + identifier + "/ack", role="operator")
        second = await self.call("POST", "/" + identifier + "/ack", role="administrator")
        self.assertEqual(first.json()["acknowledged_at"], second.json()["acknowledged_at"])
        self.assertEqual(second.json()["acknowledged_by"], "operator")
        with patch.object(dns_settings, "read_status", return_value=runtime), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics()):
            alerts.evaluate_once()
        self.assertEqual(alerts._state()["events"][0]["state"], "resolved")
        self.assertEqual((await self.call("POST", "/" + identifier + "/ack")).status_code, 409)
        with patch.object(dns_settings, "read_status", return_value=runtime), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics(50, 1000)):
            alerts.evaluate_once()
        reopened = alerts._state()["events"][0]
        self.assertEqual(reopened["id"], identifier)
        self.assertEqual(reopened["occurrences"], 2)
        self.assertIsNone(reopened["acknowledged_at"])

    async def test_feed_errors_only_for_enabled_configured_sources(self):
        configured = SimpleNamespace(feeds=[SimpleNamespace(enabled=True, url="https://feed.example/list", name="Feed")], categories=[])
        with patch.object(dns_settings, "settings", return_value=SimpleNamespace(settings=configured)):
            found = alerts.conditions(alerts.AlertSettings(), {"state": "running"}, self.metrics(),
                {"https://feed.example/list": {"error": "timeout"}, "https://removed.example/list": {"error": "timeout"}}, self.now)
            self.assertEqual(len(found), 1)
            self.assertIn("Feed", next(iter(found.values()))["message"])
            configured.feeds[0].enabled = False
            self.assertEqual(alerts.conditions(alerts.AlertSettings(), {"state": "running"}, self.metrics(),
                {"https://feed.example/list": {"error": "timeout"}}, self.now), {})

    async def test_recent_metrics_local_window_p95_and_servfail(self):
        rows = [{"time": (self.now - timedelta(seconds=1)).isoformat(), "latency_ms": index, "rcode": "SERVFAIL" if index % 10 == 0 else "NOERROR"} for index in range(1, 101)]
        rows.extend([{"time": (self.now - timedelta(minutes=6)).isoformat(), "latency_ms": 9999, "rcode": "SERVFAIL"},
                     {"time": "invalid", "latency_ms": 9999}, {"time": (self.now + timedelta(seconds=2)).isoformat(), "latency_ms": 9999}])
        (self.status / "queries.json").write_text(json.dumps({"events": rows}))
        result = alerts._recent_metrics(alerts.AlertSettings(), self.now)
        self.assertEqual(result["samples"], 100)
        self.assertEqual(result["latency_p95_ms"], 95)
        self.assertEqual(result["servfail_percent"], 10)
        self.assertTrue(result["partial"])

    async def test_external_send_disabled_and_retry_outbox_after_storage_error(self):
        with patch.object(dns_settings, "read_status", return_value={"state": "error"}), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics()), \
                patch.object(integrations, "send_messages") as send:
            alerts.evaluate_once()
            send.assert_not_called()
        self.assertFalse(alerts._state().get("pending_exports"))
        (self.root / "alerts.json").unlink()
        with patch.object(dns_settings, "read_status", return_value={"state": "error"}), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics()), \
                patch.object(integrations, "enqueue", side_effect=OSError("disk full")):
            alerts.evaluate_once()
        self.assertEqual(len(alerts._state()["pending_exports"]), 1)
        with patch.object(dns_settings, "read_status", return_value={"state": "error"}), \
                patch.object(alerts, "_recent_metrics", return_value=self.metrics()), \
                patch.object(integrations, "enqueue", return_value=True) as enqueue:
            alerts.evaluate_once()
            enqueue.assert_called_once()
        self.assertFalse(alerts._state().get("pending_exports"))

    async def test_permissions_and_restore_barrier(self):
        self.assertEqual((await self.call("GET", role="read-only")).status_code, 200)
        self.assertEqual((await self.call("PUT", "/settings", alerts.AlertSettings().model_dump(), role="operator")).status_code, 403)
        with patch.object(full_backup, "begin_mutation", return_value=False), \
                patch.object(full_backup, "end_mutation") as end, patch.object(alerts, "evaluate_once") as evaluate:
            self.assertEqual(alerts.cycle(), 10)
            evaluate.assert_not_called()
            end.assert_not_called()
        with patch.object(full_backup, "begin_mutation", return_value=True), \
                patch.object(full_backup, "end_mutation") as end, patch.object(alerts, "evaluate_once", side_effect=ValueError("bad source")):
            with self.assertRaises(ValueError):
                alerts.cycle()
            end.assert_called_once()
        self.assertEqual(alerts._state()["evaluation_error"], "ValueError")


if __name__ == "__main__":
    unittest.main()
