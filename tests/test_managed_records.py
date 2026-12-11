"""Managed authoritative record validation and status boundary."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pydantic import ValidationError
from dns_security_api import dns_settings


class ManagedRecordSettingsTests(unittest.TestCase):
    def test_only_short_ttl_address_rrsets_can_be_health_checked(self):
        zone = {"name": "corp.example", "records": [
            {"owner": "app", "kind": "A", "content": "192.0.2.10", "ttl": 30, "health_check_port": 443},
            {"owner": "app", "kind": "A", "content": "192.0.2.11", "ttl": 30, "health_check_port": 443}]}
        configured = dns_settings.Settings(authoritative_zones=[zone])
        self.assertEqual(configured.authoritative_zones[0].records[0].health_check_port, 443)
        with self.assertRaises(ValidationError):
            dns_settings.Settings(authoritative_zones=[{"name":"corp.example","records":[
                {"owner":"app","kind":"A","content":"192.0.2.10","ttl":300,"health_check_port":443}]}])
        with self.assertRaises(ValidationError):
            dns_settings.ZoneRecord(owner="app", kind="CNAME", content="target.example", health_check_port=443)

    def test_status_reports_stale_data_without_changing_dns(self):
        with TemporaryDirectory() as root:
            path = Path(root) / "managed-records.json"
            path.write_text(json.dumps({"updated_at": 1, "records": [{"address":"192.0.2.10","healthy":False}]}))
            with patch.object(dns_settings, "MANAGED_STATUS", path):
                result = dns_settings.managed_records_status()
            self.assertEqual(result["state"], "stale")
            self.assertEqual(result["records"][0]["address"], "192.0.2.10")


if __name__ == "__main__":
    unittest.main()
