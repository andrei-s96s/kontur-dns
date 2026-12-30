import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from dns_security_api import releases


def release(tag):
    names = ["SHA256SUMS", f"kontur-dns-{tag}-linux-amd64.tar.gz",
             f"kontur-dns-{tag}-images-linux-amd64.tar.gz"]
    return dict(tag_name=tag, draft=False, prerelease=False, body="changes",
                assets=[dict(name=name, state="uploaded") for name in names])


class ReleaseCheck(TestCase):
    def test_complete_stable_only(self):
        rows = [release("v0.9.0"), release("v0.10.0"), release("v1.0.0-rc"),
                dict(release("v1.0.0"), draft=True), dict(release("v1.1.0"), prerelease=True),
                dict(release("v2.0.0"), assets=[])]
        self.assertEqual([item["tag"] for item in releases.catalog(rows)], ["v0.10.0", "v0.9.0"])

    def test_daily_manual_failure_and_recovery(self):
        def response():
            return io.BytesIO(json.dumps([release("v0.10.0")]).encode())
        with TemporaryDirectory() as tmp, patch.object(releases.storage, "STATE", Path(tmp)), \
                patch.dict(os.environ, DNS_SECURITY_BUILD="v0.9.0"), \
                patch.object(releases, "time", return_value=100000) as clock, \
                patch.object(releases, "urlopen", side_effect=[response(), OSError(), response()]) as get:
            releases.check()
            releases.check(manual=True)
            self.assertEqual(releases.summary()["available"], "v0.10.0")
            clock.return_value += 60
            releases.check()
            self.assertEqual(get.call_count, 1)
            releases.check(manual=True)
            self.assertIsNone(releases.summary()["available"])
            self.assertEqual(releases.summary()["checked"], 100000)
            self.assertEqual(releases.summary()["check_error"], "network")
            clock.return_value += 3601
            releases.check()
            self.assertEqual(releases.summary()["available"], "v0.10.0")
            with patch.dict(os.environ, DNS_SECURITY_BUILD="v0.10.0"):
                self.assertIsNone(releases.summary()["available"])
            clock.return_value += 90001
            self.assertIsNone(releases.summary()["available"])
