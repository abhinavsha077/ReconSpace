import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from reconspace.runner import is_system_protected_path, safe_recycle_path
from reconspace.webapp import Handler, LocalThreadingHTTPServer, TOKEN


class SafeCleanerUnitTests(unittest.TestCase):
    def test_system_protected_path_rejects_critical_dirs(self):
        self.assertTrue(is_system_protected_path("C:\\Windows"))
        self.assertTrue(is_system_protected_path("C:\\Windows\\System32"))
        self.assertTrue(is_system_protected_path("C:\\Program Files"))
        self.assertTrue(is_system_protected_path("C:\\Program Files (x86)"))
        self.assertTrue(is_system_protected_path("C:\\"))
        self.assertTrue(is_system_protected_path("C:"))
        self.assertTrue(is_system_protected_path("C:\\ProgramData\\Microsoft"))
        self.assertTrue(is_system_protected_path("C:\\Recovery"))
        self.assertTrue(is_system_protected_path("C:\\System Volume Information"))

    def test_system_protected_path_rejects_empty_or_invalid(self):
        self.assertTrue(is_system_protected_path(""))
        self.assertTrue(is_system_protected_path("   "))

    def test_safe_recycle_path_on_temp_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"disposable cleaner test data")
            temp_path = tf.name

        try:
            self.assertTrue(os.path.exists(temp_path))
            ok, msg = safe_recycle_path(temp_path)
            self.assertTrue(ok, f"Expected successful recycle, got: {msg}")
            self.assertFalse(os.path.exists(temp_path))
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    def test_safe_recycle_path_rejects_nonexistent_path(self):
        ok, msg = safe_recycle_path("C:\\nonexistent_bogus_dir_xyz123_456")
        self.assertFalse(ok)
        self.assertIn("does not exist", msg.lower())

    def test_safe_recycle_path_rejects_protected_path(self):
        ok, msg = safe_recycle_path("C:\\Windows")
        self.assertFalse(ok)
        self.assertIn("protected", msg.lower())


class SafeCleanerAPITests(unittest.TestCase):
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

    def request(self, path, method="POST", body=None, token=True):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-ReconSpace-Token"] = TOKEN
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:  # Windows can take seconds per recycled item
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                raw = e.read().decode("utf-8")
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = {"raw": raw}
                return e.code, parsed
            finally:
                e.close()

    def test_execute_cleanup_requires_valid_token(self):
        status, data = self.request("/api/execute-cleanup", body={"paths": [], "confirm": True}, token=False)
        self.assertEqual(status, 403)
        self.assertIn("error", data)

    def test_execute_cleanup_requires_explicit_confirmation(self):
        # confirm=False
        status, data = self.request("/api/execute-cleanup", body={"paths": ["C:\\temp\\fake.tmp"], "confirm": False})
        self.assertEqual(status, 400)
        self.assertFalse(data.get("ok"))
        self.assertIn("confirmation", data.get("error", "").lower())

        # missing confirm
        status, data = self.request("/api/execute-cleanup", body={"paths": ["C:\\temp\\fake.tmp"]})
        self.assertEqual(status, 400)
        self.assertFalse(data.get("ok"))
        self.assertIn("confirmation", data.get("error", "").lower())

    def test_execute_cleanup_rejects_protected_paths(self):
        status, data = self.request(
            "/api/execute-cleanup",
            body={
                "paths": ["C:\\Windows", "C:\\Windows\\System32"],
                "confirm": True,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok"))
        self.assertEqual(data.get("recycled_count"), 0)
        self.assertEqual(data.get("rejected_count"), 2)
        rejected = data.get("rejected_items", [])
        self.assertEqual(len(rejected), 2)
        for item in rejected:
            self.assertIn("protected", item["reason"].lower())

    def test_execute_cleanup_rejects_nonexistent_paths(self):
        fake_path = "C:\\nonexistent_reconspace_fake_path_987654"
        status, data = self.request(
            "/api/execute-cleanup",
            body={
                "paths": [fake_path],
                "confirm": True,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok"))
        self.assertEqual(data.get("recycled_count"), 0)
        self.assertEqual(data.get("rejected_count"), 1)
        self.assertIn("does not exist", data["rejected_items"][0]["reason"].lower())

    def test_execute_cleanup_recycles_valid_temp_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            content = b"cleaner integration test payload 12345"
            tf.write(content)
            temp_path = tf.name

        try:
            self.assertTrue(os.path.exists(temp_path))
            size = len(content)

            status, data = self.request(
                "/api/execute-cleanup",
                body={
                    "paths": [temp_path],
                    "confirm": True,
                },
            )
            self.assertEqual(status, 200)
            self.assertTrue(data.get("ok"))
            self.assertEqual(data.get("recycled_count"), 1)
            self.assertEqual(data.get("rejected_count"), 0)
            self.assertEqual(data.get("freed_bytes"), size)
            self.assertIn(os.path.abspath(temp_path), data.get("recycled_paths", []))
            self.assertFalse(os.path.exists(temp_path))
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    def test_execute_cleanup_recycles_directory_and_computes_recursive_size(self):
        temp_dir = tempfile.mkdtemp(prefix="recon_clean_test_")
        sub_file1 = os.path.join(temp_dir, "file1.log")
        sub_file2 = os.path.join(temp_dir, "sub", "file2.log")
        os.makedirs(os.path.dirname(sub_file2), exist_ok=True)
        with open(sub_file1, "wb") as f:
            f.write(b"A" * 100)
        with open(sub_file2, "wb") as f:
            f.write(b"B" * 250)

        total_expected_size = 350
        try:
            status, data = self.request(
                "/api/execute-cleanup",
                body={
                    "paths": [temp_dir],
                    "confirm": True,
                },
            )
            self.assertEqual(status, 200)
            self.assertTrue(data.get("ok"))
            self.assertEqual(data.get("recycled_count"), 1)
            self.assertEqual(data.get("freed_bytes"), total_expected_size)
            self.assertFalse(os.path.exists(temp_dir))
        finally:
            if os.path.exists(temp_dir):
                import shutil
                try:
                    shutil.rmtree(temp_dir)
                except OSError:
                    pass

    def test_execute_cleanup_mixed_batch(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"batch temp file")
            temp_path = tf.name

        try:
            status, data = self.request(
                "/api/execute-cleanup",
                body={
                    "paths": [
                        temp_path,
                        "C:\\Windows\\System32",
                        "C:\\fake_file_404.tmp",
                    ],
                    "confirm": True,
                },
            )
            self.assertEqual(status, 200)
            self.assertTrue(data.get("ok"))
            self.assertEqual(data.get("recycled_count"), 1)
            self.assertEqual(data.get("rejected_count"), 2)
            self.assertFalse(os.path.exists(temp_path))
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
