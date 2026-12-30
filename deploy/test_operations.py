import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import operations as ops


class HostOperations(unittest.TestCase):
    def test_arbiter_must_confirm_same_pair_and_nonce(self):
        policy = {"master": "m", "id": "r", "ca": "a"}
        request = {**policy, "seen": 123}
        with patch.object(ops.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                ops.authorize(policy, {**request, "id": "other"})
            run.assert_not_called()
            run.return_value.stdout = json.dumps({"fenced": request})
            with self.assertRaises(ValueError):
                ops.authorize(policy, request)
            run.side_effect = lambda *a, **kw: Mock(stdout=json.dumps({"fenced": json.loads(kw["input"])}))
            ops.authorize(policy, request)

    def test_no_promotion_on_timeout_or_missing_policy(self):
        report = {"candidate": {"id": "peer"}, "role": "replica", "problems": {}}
        with patch.object(ops, "bridge", return_value=report) as bridge, \
                patch.object(ops, "authorize", side_effect=TimeoutError) as authorize:
            self.assertTrue(ops.cycle({"container": "test"}, {}))
            authorize.assert_not_called()
            self.assertFalse(ops.cycle({"container": "test", "failover": {"id": "peer"}}, {}))
            self.assertNotIn("fenced", [c.args[1] for c in bridge.call_args_list])

    def test_channels_retry_independently_and_send_recovery(self):
        state = {}
        config = {"container": "test", "email": {"to": "a"}, "telegram": {"chat": 1}}
        with patch.object(ops, "telegram") as telegram, patch.object(ops, "email") as email:
            email.side_effect = [OSError(), None, None]
            for events in ({"dns": "bad"}, {"dns": "bad"}, {}):
                ops.notify(config, state, events, {})
            self.assertEqual(telegram.call_count, 2)
            self.assertEqual(email.call_count, 3)
            self.assertIn("устранены", email.call_args.args[1])

    @unittest.skipUnless(shutil.which("rclone"), "rclone not installed")
    def test_roundtrip_and_no_reupload(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ops, "ROOT", Path(tmp)), \
                patch.object(ops, "bridge", return_value=b"encrypted") as bridge:
            (ops.ROOT / "rclone.conf").write_text("[test]\ntype = local\n")
            name = "kontur-20261230T120000000000Z.encrypted.json"
            state = {}
            for _ in range(2):
                ops.mirror("node", ["test:" + tmp + "/remote"], [name], state)
            self.assertEqual((ops.ROOT / "remote" / name).read_bytes(), b"encrypted")
            bridge.assert_called_once()
