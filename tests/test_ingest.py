"""Ensure optional SIEM failures preserve analytics and restore drains delivery."""
from contextlib import ExitStack
from datetime import UTC, datetime
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from time import time
from uuid import UUID

from dns_security_api import full_backup, ingest, integrations, storage


class IngestTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.spool = self.root / 'spool'
        self.spool.mkdir()
        self.config = self.root / 'clickhouse.json'
        self.config.write_text('{}')
        self.batch = self.spool / 'batch-00000000000000000000000000000001.json'
        self.batch.write_text(json.dumps([{'time': '2026-12-06T00:00:00Z'}]))
        self.age_batch()
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(patch.multiple(ingest, SPOOL=self.spool, NODE_ID=self.root / 'node-id'))
        self.patches.enter_context(patch.multiple(storage, STATE=self.root, CONFIG=self.config))
        self.client = Mock()
        self.patches.enter_context(patch.object(storage, 'write_client', return_value=self.client))
        self.reader = Mock()
        self.reader.query.return_value.result_rows = []
        self.patches.enter_context(patch.object(storage, 'client', return_value=self.reader))
        self.patches.enter_context(patch.object(
            ingest, 'row_for', side_effect=lambda event, event_id, node_id: (
                event_id, datetime.fromisoformat(event['time']), node_id, 'powerdns-test',
            ),
        ))

    def test_corrupt_batch_does_not_stall_delivery(self):
        other = self.spool / 'batch-00000000000000000000000000000002.json'
        other.write_bytes(self.batch.read_bytes())
        self.batch.write_text('{')
        self.age_batch()
        with patch.object(integrations, "capture_dns_batch"):
            self.assertTrue(ingest.send_batch())
        self.client.insert.assert_called_once()
        self.assertFalse(other.exists())
        self.assertEqual(next((self.spool / "quarantine").iterdir()).read_text(), "{")

    def age_batch(self):
        before = time() - ingest.MAX_INSERT_DELAY_SECONDS - 1
        os.utime(self.batch, (before, before))

    def test_recent_batches_wait_and_retry_preserves_the_original_group(self):
        fresh = time()
        os.utime(self.batch, (fresh, fresh))
        self.assertFalse(ingest.send_batch())
        self.client.insert.assert_not_called()
        self.age_batch()
        second = self.spool / 'batch-00000000000000000000000000000002.json'
        second.write_text(self.batch.read_text())
        self.client.insert.side_effect = [OSError('lost acknowledgement'), None, None]
        with patch.object(integrations, 'capture_dns_batch'):
            with self.assertRaises(OSError):
                ingest.send_batch()
            self.assertTrue(self.batch.exists() and second.exists())
            third = self.spool / 'batch-00000000000000000000000000000003.json'
            third.write_text(self.batch.read_text())
            self.assertTrue(ingest.send_batch())
            self.assertTrue(third.exists())
            self.assertFalse(self.batch.exists() or second.exists())
        first, retry = self.client.insert.call_args_list
        self.assertEqual(first.args, retry.args)
        self.assertEqual(first.kwargs["settings"], retry.kwargs["settings"])
        self.assertEqual(len(retry.args[1]), 2)

    def test_retry_inserts_only_rows_missing_from_clickhouse(self):
        rows = [(UUID(int=i), datetime(2026, 12, 6, tzinfo=UTC), UUID(int=10), 'powerdns-test')
                for i in (1, 2)]
        token = UUID(int=3).hex
        self.reader.query.return_value.result_rows = [(str(rows[0][0]),)]
        ingest.insert_rows(rows, token, retry=True)
        insert = self.client.insert.call_args
        self.assertEqual(insert.args[1], rows[1:])
        self.assertNotEqual(insert.kwargs['settings']['insert_deduplication_token'], token)

        self.reader.query.return_value.result_rows.append((str(rows[1][0]),))
        ingest.insert_rows(rows, token, retry=True)
        self.client.insert.assert_called_once()

    def test_siem_capture_precedes_analytics_and_batch_removal(self):
        order = []
        def capture(batch, events):
            self.assertTrue(batch.exists())
            order.append('siem')
            return True
        def insert(*args, **kwargs):
            self.assertTrue(self.batch.exists())
            order.append('clickhouse')
        self.client.insert.side_effect = insert
        with patch.object(integrations, 'capture_dns_batch', side_effect=capture):
            self.assertTrue(ingest.send_batch())
        self.assertEqual(order, ['siem', 'clickhouse'])
        self.assertFalse(self.batch.exists())

    def test_disk_spool_failure_is_recorded_without_stopping_clickhouse(self):
        error = OSError('fixture disk failure')
        with patch.object(integrations, 'capture_dns_batch', side_effect=error), patch.object(integrations, 'record_capture_failure') as record:
            self.assertTrue(ingest.send_batch())
        record.assert_called_once_with(1, error)
        self.client.insert.assert_called_once()
        self.assertFalse(self.batch.exists())

    def test_background_delivery_obeys_restore_barrier_and_releases_on_failure(self):
        with patch.object(full_backup, 'begin_mutation', return_value=False), patch.object(ingest, 'send_batch') as send, patch.object(full_backup, 'end_mutation') as end:
            self.assertFalse(ingest.send_registered_batch())
            send.assert_not_called()
            end.assert_not_called()
        with patch.object(full_backup, 'begin_mutation', return_value=True), patch.object(ingest, 'send_batch', side_effect=OSError('fixture')), patch.object(full_backup, 'end_mutation') as end:
            with self.assertRaises(OSError):
                ingest.send_registered_batch()
            end.assert_called_once()


if __name__ == '__main__':
    unittest.main()
