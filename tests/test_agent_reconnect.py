"""M3.19 outbound agent retry behavior. No live credentials or server actions."""
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import agent


class Stopped(Exception):
    pass


class FakeClient:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []
    def request(self, method, route, **kwargs):
        self.calls.append(route)
        result = next(self.replies)
        if isinstance(result, Exception):
            raise result
        return result


class AgentRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.identity = Path(self.tmp.name) / "identity.json"
        self.identity.write_text(json.dumps({
            "credential": "test-not-real-private-token-123456789",
            "device_id": "0"*32,
        }))
    def tearDown(self):
        self.tmp.cleanup()

    def run_steps(self, client, count):
        times = []
        def sleeper(delay):
            times.append(delay)
            if len(times) >= count:
                raise Stopped()
        with patch.object(agent.time, "sleep", side_effect=sleeper), \
             patch("sys.stdout", new_callable=io.StringIO) as stdout:
            with self.assertRaises(Stopped):
                agent.monitor(client, self.identity, interval=30, readonly_work=False)
            printed = stdout.getvalue()
        self.assertNotIn("test-not-real-private-token", printed)
        self.assertNotIn("0"*32, printed)
        return times, printed

    def test_temporary_network_outage_then_recovery(self):
        client = FakeClient([urllib.error.URLError("SECRET_NETWORK_DETAIL"),
                             (200, {"ok": True}), (200, {"ok": True})])
        delays, output = self.run_steps(client, 3)
        self.assertEqual(delays, [60, 30, 30])
        self.assertIn("temporarily unreachable", output)
        self.assertNotIn("SECRET_NETWORK_DETAIL", output)

    def test_gateway_5xx_and_rate_limit_backoff(self):
        client = FakeClient([(503, {}), (429, {}), (200, {})])
        delays, _ = self.run_steps(client, 3)
        self.assertEqual(delays, [60, 120, 30])

    def test_unauthorized_stops_immediately(self):
        for status in (401, 403):
            with self.subTest(status=status):
                client = FakeClient([(status, {})])
                with patch.object(agent.time, "sleep") as sleep:
                    with self.assertRaises(PermissionError):
                        agent.monitor(client, self.identity, interval=30)
                    sleep.assert_not_called()

    def test_other_client_error_remains_fatal(self):
        client = FakeClient([(400, {})])
        with patch.object(agent.time, "sleep") as sleep:
            with self.assertRaises(ValueError):
                agent.monitor(client, self.identity, interval=30)
            sleep.assert_not_called()

    def test_readonly_job_route_retained(self):
        client = FakeClient([(200, {"ok":True}), (200, {"job": None})])
        with patch("sys.stdout",new_callable=io.StringIO):
            agent.poll_once(client, "0"*32, "fake", True)
        self.assertEqual(client.calls, ["/agent/heartbeat", "/agent/work/lease"])

    def test_backoff_bounded_to_five_minutes(self):
        client = FakeClient([urllib.error.URLError("fail") for _ in range(7)])
        delays, _ = self.run_steps(client, 7)
        self.assertEqual(delays, [60, 120, 240, 300, 300, 300, 300])


if __name__ == "__main__":
    unittest.main()
