"""HTTP integration smoke with ephemeral local owner secret and in-memory-like temp DB.
No production credentials, no persistent agents, no user data.
"""
import asyncio
import importlib
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from owner_auth import make_password_hash


class DeviceHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path = Path(self.temp.name)
        owner = path / "owner-hash"
        owner.write_text(make_password_hash("local-only-owner-test-password"))
        self.env = patch.dict(os.environ, {
            "LUNEX_REMOTE_AUTH_MODE": "oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE": str(owner),
            "LUNEX_REMOTE_OAUTH_DB": str(path / "oauth.sqlite3"),
            "LUNEX_REMOTE_DEVICE_DB": str(path / "devices.sqlite3"),
            "LUNEX_REMOTE_SECURITY_DB": str(path / "security.sqlite3"),
            "LUNEX_REMOTE_TASK_DB": str(path / "tasks.sqlite3"),
            "LUNEX_REMOTE_OWNER_SESSION_DB": str(path / "owner-sessions.sqlite3"),
            "LUNEX_REMOTE_READONLY_WORK_DB": str(path / "readonly-work.sqlite3"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB": str(path / "transfer-grants.sqlite3"),
            "LUNEX_REMOTE_ALLOWED_HOSTS": "127.0.0.1:*,localhost:*",
            "LUNEX_REMOTE_ISSUER_URL": "http://127.0.0.1:18798",
            "LUNEX_REMOTE_RESOURCE_URL": "http://127.0.0.1:18798/mcp",
        })
        self.env.__enter__()
        import server
        self.server = importlib.reload(server)

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self.temp.cleanup()

    async def perform(self):
        app = self.server.mcp.streamable_http_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:18798") as client:
            start = await client.post("/agent/pair/start", json={
                "label": "Read Only Laptop", "device_type": "windows",
                "client_nonce": "a" * 48,
            })
            assert start.status_code == 201, (start.status_code, start.text)
            pairing = start.json()
            pending = await client.post("/agent/pair/exchange", json={
                "request_id": pairing["request_id"], "client_nonce": "a" * 48
            })
            assert pending.status_code == 202
            headers = {"origin": "http://127.0.0.1:18798"}
            wrong_password = await client.post("/owner/devices/approve", data={
                "request_id": pairing["request_id"], "pairing_code": pairing["pairing_code"],
                "owner_secret": "invalid",
            }, headers=headers)
            assert wrong_password.status_code == 403
            page = await client.get("/owner/devices")
            assert page.status_code == 200 and "Пароль владельца" in page.text

            login_wrong_origin = await client.post("/owner/devices/login", data={
                "owner_secret": "local-only-owner-test-password"
            })
            assert login_wrong_origin.status_code == 403
            failed = await client.post("/owner/devices/login", data={
                "owner_secret": "invalid"
            }, headers=headers)
            assert failed.status_code == 403
            login = await client.post("/owner/devices/login", data={
                "owner_secret": "local-only-owner-test-password"
            }, headers=headers)
            assert login.status_code == 200
            assert "Очередь запросов" in login.text
            assert "lunex_owner_session" in client.cookies
            assert "httponly" in login.headers.get("set-cookie", "").lower()
            csrf = client.cookies["lunex_owner_csrf"]
            bad_csrf = await client.post("/owner/devices/approve", data={
                "request_id": pairing["request_id"],
                "pairing_code": pairing["pairing_code"],
                "csrf": "forged"
            }, headers=headers)
            assert bad_csrf.status_code == 403
            bad = await client.post("/owner/devices/approve", data={
                "request_id": pairing["request_id"], "pairing_code": "000000000",
                "csrf": csrf
            }, headers=headers)
            assert bad.status_code == 400
            approve = await client.post("/owner/devices/approve", data={
                "request_id": pairing["request_id"], "pairing_code": pairing["pairing_code"],
                "csrf": csrf
            }, headers=headers)
            assert approve.status_code == 200
            exchange = await client.post("/agent/pair/exchange", json={
                "request_id": pairing["request_id"], "client_nonce": "a" * 48
            })
            assert exchange.status_code == 200
            identity = exchange.json()
            unauthorized = await client.post("/agent/heartbeat", json={
                "device_id": identity["device_id"]
            })
            assert unauthorized.status_code == 401
            successful = await client.post("/agent/heartbeat", json={
                "device_id": identity["device_id"]
            }, headers={"Authorization": "Bearer " + identity["credential"]})
            assert successful.status_code == 200
            owner_list = await client.get("/owner/devices")
            assert owner_list.status_code == 200
            assert "Read Only Laptop" in owner_list.text
            assert "Очередь запросов" in owner_list.text
            assert identity["credential"] not in owner_list.text
            policy_denied = await client.post("/owner/devices/policy", data={
                "device_id": identity["device_id"], "policy": "full", "csrf": csrf
            }, headers=headers)
            assert policy_denied.status_code == 403
            assert self.server.security_policy.policy(identity["device_id"])["policy"] == "deny"
            readonly = await client.post("/owner/devices/policy", data={
                "device_id": identity["device_id"], "policy": "readonly", "csrf": csrf
            }, headers=headers)
            assert readonly.status_code == 200
            assert self.server.security_policy.evaluate(identity["device_id"], "host.info")["allowed"]
            noauth_lease = await client.post("/agent/work/lease", json={"device_id":identity["device_id"]})
            assert noauth_lease.status_code == 401
            fake_lease = await client.post("/agent/work/lease", json={"device_id":identity["device_id"]},
                                           headers={"Authorization":"Bearer not-a-real-credential"})
            assert fake_lease.status_code == 401
            wrong_origin = await client.post("/owner/devices/readonly-request",data={
                "device_id":identity["device_id"], "csrf":csrf
            })
            assert wrong_origin.status_code == 403
            req = await client.post("/owner/devices/readonly-request",data={
                "device_id":identity["device_id"], "csrf":csrf
            },headers=headers)
            assert req.status_code == 200 and "Job ID:" in req.text
            import re
            job_id = re.search(r"Job ID: <code>([^<]+)</code>",req.text).group(1)
            unexpected = await client.post("/agent/work/result",json={
                "device_id":identity["device_id"],"job_id":job_id,
                "lease":"x"*48,"result":{"platform":"windows","system":"Windows",
                                         "release":"10.0.26100","cpu_count":8}
            },headers={"Authorization":"Bearer "+identity["credential"]})
            assert unexpected.status_code == 409
            worker = await client.post("/agent/work/lease",json={"device_id":identity["device_id"]},
                                       headers={"Authorization":"Bearer "+identity["credential"]})
            assert worker.status_code == 200 and worker.json()["job"]["id"] == job_id
            lease = worker.json()["job"]
            repeated = await client.post("/agent/work/lease",json={"device_id":identity["device_id"]},
                                         headers={"Authorization":"Bearer "+identity["credential"]})
            assert repeated.status_code == 200 and repeated.json()["job"] is None
            report = {"platform":"windows","system":"Windows","release":"10.0.26100","cpu_count":8}
            complete = await client.post("/agent/work/result",json={
                "device_id":identity["device_id"],"job_id":job_id,"lease":lease["lease"],"result":report
            },headers={"Authorization":"Bearer "+identity["credential"]})
            assert complete.status_code == 200
            replay = await client.post("/agent/work/result",json={
                "device_id":identity["device_id"],"job_id":job_id,"lease":lease["lease"],"result":report
            },headers={"Authorization":"Bearer "+identity["credential"]})
            assert replay.status_code == 409
            result = await client.post("/owner/devices/readonly-result",data={
                "device_id":identity["device_id"],"job_id":job_id,"csrf":csrf
            },headers=headers)
            assert result.status_code == 200 and "Windows" in result.text

            assert not self.server.security_policy.evaluate(identity["device_id"], "command.execute", owner_approved=True)["allowed"]
            inventory = self.server.connected_devices()
            assert inventory["available"] and inventory["read_only"]
            assert len(inventory["devices"]) == 1
            assert inventory["devices"][0]["remote_access_policy"] == "readonly"
            assert inventory["devices"][0]["status"] == "online"
            assert identity["credential"] not in str(inventory)
            assert "credential_hash" not in str(inventory)
            downgrade = await client.post("/owner/devices/policy", data={
                "device_id": identity["device_id"], "policy": "deny", "csrf": csrf
            }, headers=headers)
            assert downgrade.status_code == 200
            assert not self.server.security_policy.evaluate(identity["device_id"], "host.info")["allowed"]
            revoked = await client.post("/owner/devices/revoke", data={
                "device_id": identity["device_id"], "csrf": csrf
            }, headers=headers)
            assert revoked.status_code == 200
            rejected = await client.post("/agent/heartbeat", json={
                "device_id": identity["device_id"]
            }, headers={"Authorization": "Bearer " + identity["credential"]})
            assert rejected.status_code == 401
            logout = await client.post("/owner/devices/logout", data={"csrf": csrf}, headers=headers)
            assert logout.status_code == 200
            stale = await client.post("/owner/devices/policy", data={
                "device_id": identity["device_id"], "policy": "readonly", "csrf": csrf
            }, headers=headers)
            assert stale.status_code == 403

    def test_device_pairing_http(self):
        asyncio.run(self.perform())


if __name__ == "__main__":
    unittest.main()
