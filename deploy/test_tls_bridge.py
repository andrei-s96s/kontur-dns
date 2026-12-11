"""Check that failed HTTPS activation restores the previous certificate."""
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

BRIDGE = Path(__file__).resolve().parents[1] / "frontend" / "tls_bridge.py"
spec = importlib.util.spec_from_file_location("tls_bridge_test", BRIDGE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class TlsBridgeTests(unittest.TestCase):
    def test_failed_probe_restores_previous_certificate_and_reports_verified_rollback(self):
        old = {"revision": "bootstrap", "certificate_pem": "old", "sha256": "oldhash"}
        new = {"revision": "a" * 32, "certificate_pem": "new", "sha256": "newhash"}
        changes = []
        reports = []
        with TemporaryDirectory() as root, patch.object(bridge, "RUNTIME", Path(root)), \
             patch.object(bridge, "stage", return_value=new), \
             patch.object(bridge, "switch", side_effect=changes.append), \
             patch.object(bridge, "command"), \
             patch.object(bridge, "probe", side_effect=[False, True]), \
             patch.object(bridge, "publish", side_effect=lambda *a, **k: reports.append((a, k))):
            result = bridge.apply({"request_id": "b" * 32, "revision": new["revision"]}, old)
        self.assertIs(result, old)
        self.assertEqual(changes, [new["revision"], "bootstrap"])
        self.assertTrue(reports[-1][1]["rollback_verified"])
        self.assertEqual(reports[-1][1]["error"], "tls_probe_failed")


if __name__ == "__main__":
    unittest.main()
