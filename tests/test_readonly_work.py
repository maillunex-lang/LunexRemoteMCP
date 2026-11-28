"""M3.8 strict read-only work queue: deny, dispatch, retry, cancellation."""
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from readonly_work import ReadonlyWorkQueue, WorkError, validate_report
from security_policy import SecurityPolicy


class ReadonlyQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.policy = SecurityPolicy(self.path / "policy.db")
        self.queue = ReadonlyWorkQueue(self.path / "work.db", self.policy)
        self.device = secrets.token_hex(16)
        self.report = {"platform":"linux","system":"Linux","release":"6.8.0","cpu_count":4}

    def tearDown(self):
        self.temp.cleanup()

    def prepare(self):
        self.policy.set_policy(self.device,"readonly")

    def test_denied_by_default(self):
        with self.assertRaises(WorkError):
            self.queue.request(self.device,"host.info","read-only-0001")
        self.assertIsNone(self.queue.lease(self.device))

    def test_action_and_key_validation(self):
        self.prepare()
        for bad in ["command.execute","files.read","files.write","host.info; echo x"]:
            with self.assertRaises(WorkError):
                self.queue.request(self.device,bad,"read-only-0001")
        for bad in ["..","", "a" * 1000]:
            with self.assertRaises(WorkError):
                self.queue.request(self.device,"host.info",bad)

    def test_lease_and_completion(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        lease=self.queue.lease(self.device)
        self.assertEqual(lease["id"],job["id"])
        self.assertEqual(lease["action"],"host.info")
        self.assertNotIn("command", lease)
        self.assertTrue(self.queue.complete(self.device,job["id"],lease["lease"],self.report))
        self.assertFalse(self.queue.complete(self.device,job["id"],lease["lease"],self.report))
        self.assertEqual(self.queue.get(self.device,job["id"])["result"],self.report)

    def test_concurrent_lease_only_one(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda _:self.queue.lease(self.device),range(12)))
        self.assertEqual(sum(bool(x) for x in result),1)

    def test_concurrent_single_completion(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        lease=self.queue.lease(self.device)
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda _:self.queue.complete(self.device,job["id"],lease["lease"],self.report),range(12)))
        self.assertEqual(sum(bool(x) for x in result),1)

    def test_wrong_device_or_lease(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        lease=self.queue.lease(self.device)
        other=secrets.token_hex(16)
        self.policy.set_policy(other,"readonly")
        self.assertFalse(self.queue.complete(other,job["id"],lease["lease"],self.report))
        self.assertFalse(self.queue.complete(self.device,job["id"],secrets.token_urlsafe(36),self.report))
        self.assertIsNone(self.queue.get(other,job["id"]))
        self.assertTrue(self.queue.complete(self.device,job["id"],lease["lease"],self.report))

    def test_cancel_before_and_during_lease(self):
        self.prepare()
        a=self.queue.request(self.device,"host.info","read-only-0001")
        self.assertTrue(self.queue.cancel(self.device,a["id"]))
        self.assertIsNone(self.queue.lease(self.device))
        b=self.queue.request(self.device,"host.info","read-only-0002")
        lease=self.queue.lease(self.device)
        self.assertTrue(self.queue.cancel(self.device,b["id"]))
        self.assertFalse(self.queue.complete(self.device,b["id"],lease["lease"],self.report))

    def test_policy_downgrade(self):
        self.prepare()
        a=self.queue.request(self.device,"host.info","read-only-0001")
        self.policy.set_policy(self.device,"deny")
        self.assertIsNone(self.queue.lease(self.device))
        self.policy.set_policy(self.device,"readonly")
        lease=self.queue.lease(self.device)
        self.policy.set_policy(self.device,"deny")
        self.assertFalse(self.queue.complete(self.device,a["id"],lease["lease"],self.report))

    def test_expired_job_not_retried(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        import time
        with patch("readonly_work.time.time",return_value=time.time()+301):
            self.assertIsNone(self.queue.lease(self.device))
            self.assertEqual(self.queue.get(self.device,job["id"])["status"],"expired")

    def test_expired_lease_is_terminal(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        lease=self.queue.lease(self.device)
        import time
        with patch("readonly_work.time.time",return_value=time.time()+61):
            self.assertFalse(self.queue.complete(self.device,job["id"],lease["lease"],self.report))
            self.assertEqual(self.queue.get(self.device,job["id"])["status"],"expired")
        self.assertIsNone(self.queue.lease(self.device))

    def test_idempotent_request(self):
        self.prepare()
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda _:self.queue.request(self.device,"host.info","read-only-0001"),range(12)))
        self.assertEqual(len(set(x["id"] for x in result)),1)

    def test_typed_data_constraints(self):
        valid={"platform":"windows","system":"Windows","release":"10.0.26100","cpu_count":8}
        self.assertEqual(validate_report(valid),valid)
        for obj in [
            {"platform":"linux","system":"Linux","release":"6.8.0","cpu_count":0},
            {"platform":"linux","system":"Linux","release":"6.8.0","cpu_count":True},
            {"platform":"linux","system":"Linux","release":"6.8.0","cpu_count":4,"command":"bad"},
            {"platform":"linux","system":"Linux","release":"a"*1000,"cpu_count":4},
            {"platform":"no","system":"Linux","release":"6.8.0","cpu_count":4}
        ]:
            with self.assertRaises(WorkError):validate_report(obj)

    def test_durable(self):
        self.prepare()
        job=self.queue.request(self.device,"host.info","read-only-0001")
        restarted=ReadonlyWorkQueue(self.path/"work.db",SecurityPolicy(self.path/"policy.db"))
        self.assertEqual(restarted.get(self.device,job["id"])["status"],"queued")

    def test_request_limit(self):
        self.prepare()
        for i in range(8):
            self.queue.request(self.device,"host.info",f"read-only-{i:04d}")
        with self.assertRaises(WorkError):
            self.queue.request(self.device,"host.info","read-only-9999")


if __name__=="__main__":
    unittest.main()
