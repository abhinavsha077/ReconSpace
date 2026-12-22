"""
End-to-end integration and verification test suite for the safe cleaner experience:
- Safety invariant checks for protected Windows system and personal folders
- Safe Recycle Bin movement and error handling
- API authentication, explicit confirmation, and path traversal rejection
- Front-end client and stylesheet bundle verification
"""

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


class WindowsProtectedPathsIntegrationTests(unittest.TestCase):
    """Verify that system protected directories and critical files are never targeted."""

    def test_windows_core_and_system32_rejection(self):
        self.assertTrue(is_system_protected_path("C:\\Windows"))
        self.assertTrue(is_system_protected_path("C:\\Windows\\System32"))
        self.assertTrue(is_system_protected_path("C:\\Windows\\System32\\cmd.exe"))
        self.assertTrue(is_system_protected_path("C:\\Windows\\System32\\drivers\\etc\\hosts"))
        self.assertTrue(is_system_protected_path("C:\\Windows\\SysWOW64"))
        self.assertTrue(is_system_protected_path("C:\\Windows\\explorer.exe"))

    def test_program_files_and_system_trees_rejection(self):
        self.assertTrue(is_system_protected_path("C:\\Program Files"))
        self.assertTrue(is_system_protected_path("C:\\Program Files (x86)"))
        self.assertTrue(is_system_protected_path("C:\\Program Files\\Common Files"))
        self.assertTrue(is_system_protected_path("C:\\ProgramData\\Microsoft"))
        self.assertTrue(is_system_protected_path("C:\\Recovery"))
        self.assertTrue(is_system_protected_path("C:\\System Volume Information"))
        self.assertTrue(is_system_protected_path("C:\\$Recycle.Bin"))
        self.assertTrue(is_system_protected_path("C:\\Boot"))
        self.assertTrue(is_system_protected_path("C:\\EFI"))

    def test_drive_roots_and_empty_inputs_rejection(self):
        self.assertTrue(is_system_protected_path("C:\\"))
        self.assertTrue(is_system_protected_path("C:"))
        self.assertTrue(is_system_protected_path("D:\\"))
        self.assertTrue(is_system_protected_path(""))
        self.assertTrue(is_system_protected_path("   "))
        self.assertTrue(is_system_protected_path(None))

    def test_user_personal_folders_rejection(self):
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            self.assertTrue(is_system_protected_path(user_profile))
            # Test personal top-level folders
            for sub in ("Desktop", "Documents", "Pictures", "Music", "Videos", "Downloads"):
                folder = os.path.join(user_profile, sub)
                self.assertTrue(is_system_protected_path(folder), f"Expected {folder} to be protected")
            # Test subfiles in critical personal folders
            for sub in ("Desktop", "Documents", "Pictures", "Music", "Videos"):
                file_in_folder = os.path.join(user_profile, sub, "sample.txt")
                self.assertTrue(is_system_protected_path(file_in_folder), f"Expected {file_in_folder} to be protected")


class SafeRecyclePathIntegrationTests(unittest.TestCase):
    """Verify safe Recycle Bin operations, non-destructive fallback, and error handling."""

    def test_temp_file_recycled_cleanly(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"safe cleanup integration test data")
            temp_path = tf.name

        try:
            self.assertTrue(os.path.exists(temp_path))
            ok, msg = safe_recycle_path(temp_path)
            self.assertTrue(ok, f"safe_recycle_path failed: {msg}")
            self.assertFalse(os.path.exists(temp_path), "File should be removed from original location after recycling")
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    def test_temp_directory_recycled_cleanly(self):
        temp_dir = tempfile.mkdtemp(prefix="rs_test_clean_")
        sub_file = os.path.join(temp_dir, "nested_artifact.log")
        with open(sub_file, "w", encoding="utf-8") as f:
            f.write("disposable test log")

        try:
            self.assertTrue(os.path.exists(temp_dir))
            ok, msg = safe_recycle_path(temp_dir)
            self.assertTrue(ok, f"safe_recycle_path on dir failed: {msg}")
            self.assertFalse(os.path.exists(temp_dir), "Directory should be removed from original location after recycling")
        finally:
            if os.path.exists(temp_dir):
                import shutil
                try:
                    shutil.rmtree(temp_dir, ignore_errors=True)
                except OSError:
                    pass

    def test_nonexistent_path_rejected(self):
        ok, msg = safe_recycle_path("C:\\nonexistent_dummy_artifact_998877.tmp")
        self.assertFalse(ok)
        self.assertIn("does not exist", msg.lower())

    def test_critical_protected_paths_rejected(self):
        ok, msg = safe_recycle_path("C:\\Windows\\System32\\cmd.exe")
        self.assertFalse(ok)
        self.assertIn("protected", msg.lower())

        ok, msg = safe_recycle_path("C:\\Program Files")
        self.assertFalse(ok)
        self.assertIn("protected", msg.lower())


class SafeCleanerAPISecurityAndExecutionTests(unittest.TestCase):
    """Verify /api/execute-cleanup authentication, confirmation gate, path traversal, and batch processing."""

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

    def request(self, path, method="POST", body=None, token=True, raw_token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if raw_token is not None:
            headers["X-ReconSpace-Token"] = raw_token
        elif token:
            headers["X-ReconSpace-Token"] = TOKEN
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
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

    def test_unauthenticated_request_rejected(self):
        # Missing token
        status, data = self.request("/api/execute-cleanup", body={"paths": [], "confirm": True}, token=False)
        self.assertEqual(status, 403)
        self.assertIn("error", data)

        # Invalid token
        status, data = self.request("/api/execute-cleanup", body={"paths": [], "confirm": True}, raw_token="invalid_token_123")
        self.assertEqual(status, 403)
        self.assertIn("error", data)

    def test_unconfirmed_request_rejected(self):
        status, data = self.request("/api/execute-cleanup", body={"paths": ["C:\\temp\\fake.tmp"], "confirm": False})
        self.assertEqual(status, 400)
        self.assertFalse(data.get("ok", True))
        self.assertIn("confirmation required", data.get("error", "").lower())

        # Missing confirm field
        status, data = self.request("/api/execute-cleanup", body={"paths": ["C:\\temp\\fake.tmp"]})
        self.assertEqual(status, 400)
        self.assertFalse(data.get("ok", True))

        # Non-boolean confirm
        status, data = self.request("/api/execute-cleanup", body={"paths": ["C:\\temp\\fake.tmp"], "confirm": "true"})
        self.assertEqual(status, 400)

    def test_path_traversal_and_malformed_paths_rejected(self):
        # Explicit Windows path traversal targeting System32 cmd.exe
        traversal = "C:\\Windows\\..\\Windows\\System32\\cmd.exe"
        status, data = self.request("/api/execute-cleanup", body={"paths": [traversal], "confirm": True})
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok"))
        self.assertEqual(data.get("recycled_count"), 0)
        self.assertEqual(data.get("rejected_count"), 1)
        rejected = data.get("rejected_items", [])
        self.assertTrue(any("protected" in r.get("reason", "").lower() for r in rejected))

        # Relative traversal path attempting to reach non-existent location
        rel_traversal = "..\\..\\..\\Windows\\System32\\nonexistent.dll"
        status, data = self.request("/api/execute-cleanup", body={"paths": [rel_traversal], "confirm": True})
        self.assertEqual(status, 200)
        self.assertEqual(data.get("recycled_count"), 0)
        self.assertEqual(data.get("rejected_count"), 1)

        # Empty and whitespace path handling
        status, data = self.request(
            "/api/execute-cleanup",
            body={"paths": ["", "   ", "C:\\Program Files"], "confirm": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(data.get("recycled_count"), 0)
        self.assertEqual(data.get("rejected_count"), 3)

    def test_end_to_end_clean_recycling_of_temp_files(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf1, tempfile.NamedTemporaryFile(delete=False) as tf2:
            tf1.write(b"payload_file_one" * 100)
            tf2.write(b"payload_file_two" * 200)
            p1, p2 = tf1.name, tf2.name

        try:
            self.assertTrue(os.path.exists(p1))
            self.assertTrue(os.path.exists(p2))

            status, data = self.request("/api/execute-cleanup", body={"paths": [p1, p2], "confirm": True})
            self.assertEqual(status, 200)
            self.assertTrue(data.get("ok"))
            self.assertEqual(data.get("recycled_count"), 2)
            self.assertEqual(data.get("rejected_count"), 0)
            self.assertGreater(data.get("freed_bytes", 0), 0)
            self.assertIn(os.path.abspath(p1), data.get("recycled_paths", []))
            self.assertIn(os.path.abspath(p2), data.get("recycled_paths", []))

            self.assertFalse(os.path.exists(p1))
            self.assertFalse(os.path.exists(p2))
        finally:
            for p in (p1, p2):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass


class ClientAndCSSBundleVerificationTests(unittest.TestCase):
    """Verify that client script and stylesheets contain the required safe cleaner components and selectors."""

    @classmethod
    def setUpClass(cls):
        cls.assets_dir = Path(__file__).resolve().parents[1] / "reconspace" / "assets"
        cls.js_path = cls.assets_dir / "care-flow.js"
        cls.css_path = cls.assets_dir / "care-flow.css"

    def test_client_bundle_contains_cleaner_methods_and_selectors(self):
        self.assertTrue(self.js_path.exists(), f"care-flow.js not found at {self.js_path}")
        js_content = self.js_path.read_text(encoding="utf-8")

        required_symbols = [
            "confirmCleanup",
            "executeCleanup",
            "clearSelection",
            "#flowSelectAll",
            "#btnExecuteCleanup",
        ]
        for sym in required_symbols:
            self.assertIn(sym, js_content, f"care-flow.js missing required symbol: {sym}")

    def test_css_bundle_contains_cleaner_classes(self):
        self.assertTrue(self.css_path.exists(), f"care-flow.css not found at {self.css_path}")
        css_content = self.css_path.read_text(encoding="utf-8")

        required_selectors = [
            ".flow-select-bar",
            ".flow-clean-alert",
            ".flow-clean-preview",
        ]
        for sel in required_selectors:
            self.assertIn(sel, css_content, f"care-flow.css missing required selector: {sel}")


if __name__ == "__main__":
    unittest.main()
