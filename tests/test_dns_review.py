"""Settings validation and worker restore safety, without live DNS state."""
import asyncio
import json
from contextlib import nullcontext
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from dns_security_api import dns_settings, feeds, full_backup, storage, users


class DnsReviewTests(unittest.TestCase):
    def test_feed_names_cannot_break_lua_or_overflow_policy_tags(self):
        for name in ("  ", "source\x00name", "source\nname", "я" * 64):
            with self.subTest(name=name), self.assertRaises(ValueError):
                dns_settings.BlocklistFeed(name=name, url="https://feed.example/list")
        self.assertEqual(dns_settings.BlocklistFeed(name="  Корпоративный список  ", url="https://feed.example/list").name, "Корпоративный список")

    def test_relative_record_owner_keeps_ascii_validation_after_lowercasing(self):
        with self.assertRaises(ValueError):
            dns_settings.ZoneRecord(owner="İ", kind="A", content="192.0.2.1")
        self.assertEqual(dns_settings.ZoneRecord(owner="_SIP._TCP", kind="SRV", content="0 1 5060 sip.example").owner, "_sip._tcp")

    def test_invalid_cname_zones_rejected_before_staging(self):
        records = [
            [{"owner": "@", "kind": "CNAME", "content": "elsewhere.example"}],
            [{"owner": "www", "kind": "CNAME", "content": "one.example"}, {"owner": "www", "kind": "CNAME", "content": "two.example"}],
            [{"owner": "ns1", "kind": "CNAME", "content": "elsewhere.example"}],
            [{"owner": ".".join(["a" * 63] * 3), "kind": "A", "content": "192.0.2.1"}],
        ]
        for rows in records:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                dns_settings.Settings(authoritative_zones=[{"name": "b" * 63 + ".example", "records": rows}])
        valid = dns_settings.Settings(authoritative_zones=[{"name": "corp.example", "records": [
            {"owner": "www", "kind": "CNAME", "content": "one.example"}]}])
        self.assertEqual(valid.authoritative_zones[0].records[0].owner, "www")

    def test_oversized_feed_keeps_last_successful_snapshot(self):
        url = "https://feed.example/list"
        snapshot = dns_settings.Snapshot(revision="test", settings=dns_settings.Settings(
            feeds=[{"name": "Fixture", "url": url}]))
        previous = {"updated_at": 1, "count": 1, "error": None}
        retained = {"sources": {url: ["old.example"]}}
        with (
            patch.object(dns_settings, "settings", return_value=snapshot),
            patch.object(feeds, "MAX_DOMAINS", 2),
            patch.object(feeds, "read_json", side_effect=[retained, {url: previous}, {url: previous}]),
            patch.object(feeds, "download", return_value=b"one.example\ntwo.example\nthree.example\n"),
            patch.object(dns_settings, "publish") as publish,
            patch.object(storage, "write_private") as write,
        ):
            feeds.refresh({url}, update_geo=False)
        publish.assert_not_called()
        status = json.loads(write.call_args.args[1])[url]
        self.assertEqual(status["updated_at"], previous["updated_at"])
        self.assertEqual(status["count"], previous["count"])
        self.assertEqual(status["error"], "list exceeds 2 unique domains")

    def test_combined_feed_budget_keeps_previous_source_when_update_does_not_fit(self):
        first = "https://feed.example/first"
        second = "https://feed.example/second"
        snapshot = dns_settings.Snapshot(revision="test", settings=dns_settings.Settings(feeds=[
            {"name": "First", "url": first}, {"name": "Second", "url": second},
        ]))
        sources = {first: ["retained.example"], second: ["previous.example"]}
        previous = {url: {"attempted_at": 1, "updated_at": 1, "count": 1} for url in sources}
        budget = len(json.dumps(feeds.FeedDomains(sources=sources).model_dump_json()).encode())
        with (
            patch.object(dns_settings, "settings", return_value=snapshot),
            patch.object(feeds, "FEED_WIRE_BUDGET", budget),
            patch.object(feeds, "read_json", side_effect=[{"sources": sources}, previous, previous]),
            patch.object(feeds, "download", return_value=b"much-longer-replacement.example\n"),
            patch.object(feeds.time, "time", return_value=60),
            patch.object(dns_settings, "publish") as publish,
            patch.object(storage, "write_private") as write,
        ):
            feeds.refresh({second}, update_geo=False)
        publish.assert_not_called()
        status = json.loads(write.call_args.args[1])
        self.assertEqual(status[first], previous[first])
        self.assertEqual(status[second]["updated_at"], previous[second]["updated_at"])
        self.assertIn("cluster budget", status[second]["error"])

    def test_feed_worker_skips_restore_and_balances_registration(self):
        with patch.object(full_backup, "begin_mutation", return_value=False), patch.object(full_backup, "end_mutation") as end, patch.object(feeds, "refresh") as refresh:
            self.assertFalse(feeds.refresh_registered())
            refresh.assert_not_called()
            end.assert_not_called()
        with patch.object(full_backup, "begin_mutation", return_value=True), patch.object(full_backup, "end_mutation") as end, patch.object(feeds, "refresh", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                feeds.refresh_registered()
            end.assert_called_once()

    def test_feed_refresh_rechecks_revoked_session_before_publishing(self):
        settings = dns_settings.Snapshot(revision="test", settings=dns_settings.Settings(feeds=[
            {"name": "Fixture", "url": "https://feed.example/list"}]))
        authorized = [True]
        def current_session(cookie):
            if not authorized[0]:
                raise HTTPException(401, "login_required")
            return {"id": "operator", "role": "operator", "username": "operator"}
        def download(url):
            authorized[0] = False  # Revocation while the external download runs.
            return b"blocked.example\n"
        with patch.object(dns_settings, "require_setup_token"), patch.object(dns_settings, "settings", return_value=settings), \
                patch.object(feeds, "read_json", return_value={}), patch.object(feeds, "download", side_effect=download), \
                patch.object(users, "security_transaction", side_effect=nullcontext), \
                patch.object(users, "require_current_session", side_effect=current_session) as recheck, \
                patch.object(dns_settings, "publish") as publish, patch.object(storage, "write_private") as write:
            with self.assertRaises(HTTPException) as failure:
                asyncio.run(feeds.refresh_feed(feeds.RefreshRequest(url="https://feed.example/list"), "setup", "cookie"))
            self.assertEqual(failure.exception.status_code, 401)
            self.assertEqual(recheck.call_count, 2)
            publish.assert_not_called()
            write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
