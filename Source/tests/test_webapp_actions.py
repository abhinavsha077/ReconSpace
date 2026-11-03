from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.error
import urllib.request

from reconspace.webapp import Handler, LocalThreadingHTTPServer, TOKEN


class ActionWebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, path, method="GET", body=None, token=True):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-ReconSpace-Token"] = TOKEN
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            try:
                return e.code, e.read().decode("utf-8")
            finally:
                e.close()

    def test_action_execute_requires_token(self):
        status, _ = self.request("/api/action/execute", method="POST", body={"paths": []}, token=False)
        self.assertEqual(status, 403)

    def test_action_execute_dry_run(self):
        status, body = self.request(
            "/api/action/execute",
            method="POST",
            body={"paths": ["C:\\Windows"], "dry_run": True, "confirm": False},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data.get("ok"))
        result = data.get("result", {})
        self.assertTrue(result.get("dry_run"))
        self.assertEqual(result.get("actions", [])[0]["status"], "REJECTED_PROTECTED_PATH")

    def test_action_maintenance_dispatch(self):
        status, body = self.request(
            "/api/action/maintenance",
            method="POST",
            body={"task_id": "flush_dns"},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("ok", data)
        self.assertIn("message", data)

    def test_action_open_recycle_bin(self):
        status, body = self.request(
            "/api/action/open-recycle-bin",
            method="POST",
            body={},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data.get("ok"))
