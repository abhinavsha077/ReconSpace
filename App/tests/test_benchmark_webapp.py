import json
import threading
import time
import unittest
import urllib.error
import urllib.request

from reconspace.webapp import Handler, LocalThreadingHTTPServer, TOKEN, BENCHMARK_STATE


class BenchmarkWebAppTests(unittest.TestCase):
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

    def setUp(self):
        # Ensure any background benchmark scan has finished
        for _ in range(50):
            with BENCHMARK_STATE.lock:
                if not BENCHMARK_STATE.running:
                    break
            time.sleep(0.1)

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

    def test_benchmark_api_requires_token(self):
        status, _ = self.request("/api/benchmark/profiles", token=False)
        self.assertEqual(status, 403)

    def test_get_benchmark_profiles(self):
        status, body = self.request("/api/benchmark/profiles")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data.get("ok"))
        profiles = data.get("profiles", [])
        self.assertGreaterEqual(len(profiles), 4)
        pids = [p["profile_id"] for p in profiles]
        self.assertIn("cis-win11-v3-l1", pids)
        self.assertIn("recon-privacy-v1", pids)

    def test_scan_lifecycle_and_reports(self):
        # 1. Start a scan with recon-privacy-v1 (fastest profile)
        status, body = self.request(
            "/api/benchmark/scans",
            method="POST",
            body={"profiles": ["recon-privacy-v1"], "mode": "effective", "include_elevated": False},
        )
        self.assertEqual(status, 202)
        data = json.loads(body)
        self.assertTrue(data.get("ok"))

        # 2. Poll for completion
        completed = False
        report_id = None
        for _ in range(30):
            time.sleep(0.3)
            status, body = self.request("/api/benchmark/scans/active")
            self.assertEqual(status, 200)
            sdata = json.loads(body)
            state = sdata.get("state", {})
            if not state.get("running"):
                completed = True
                report_id = sdata.get("report_id") or state.get("current_report_id")
                break

        self.assertTrue(completed, "Scan did not complete within budget")
        self.assertIsNotNone(report_id)

        # 3. Retrieve latest report
        status, body = self.request("/api/benchmark/reports/latest")
        self.assertEqual(status, 200)
        report = json.loads(body)
        self.assertEqual(report.get("report_id"), report_id)
        self.assertIn("scores", report)
        self.assertIn("assessments", report)
        self.assertGreaterEqual(len(report["assessments"]), 8)

        # 4. Test export as JSON
        status, exp_json = self.request(
            f"/api/benchmark/reports/{report_id}/export",
            method="POST",
            body={"format": "json", "redact": True},
        )
        self.assertEqual(status, 200)
        exp_data = json.loads(exp_json)
        self.assertEqual(exp_data.get("report_id"), report_id)

        # 5. Test export as CSV
        status, exp_csv = self.request(
            f"/api/benchmark/reports/{report_id}/export",
            method="POST",
            body={"format": "csv", "redact": True},
        )
        self.assertEqual(status, 200)
        self.assertIn("Profile ID,Rule ID", exp_csv)

        # 6. Test export as HTML
        status, exp_html = self.request(
            f"/api/benchmark/reports/{report_id}/export",
            method="POST",
            body={"format": "html", "redact": True},
        )
        self.assertEqual(status, 200)
        self.assertIn("<!DOCTYPE html>", exp_html)
        self.assertIn("Windows Audit & Benchmark Inspection Report", exp_html)

        # 7. Test creating remediation dry-run plan
        status, plan_body = self.request(
            "/api/benchmark/plans",
            method="POST",
            body={"report_id": report_id},
        )
        self.assertEqual(status, 201)
        plan_data = json.loads(plan_body)
        self.assertIn("plan_id", plan_data)
        self.assertIn("plan_hash", plan_data)
        plan_id = plan_data["plan_id"]

        # 8. Retrieve plan by ID
        status, plan_get = self.request(f"/api/benchmark/plans/{plan_id}")
        self.assertEqual(status, 200)
        plan_get_data = json.loads(plan_get)
        self.assertEqual(plan_get_data.get("plan_id"), plan_id)

    def test_cancel_scan_endpoint(self):
        # Trigger scan and immediately cancel
        self.request(
            "/api/benchmark/scans",
            method="POST",
            body={"profiles": ["cis-win11-v3-l1"], "mode": "effective"},
        )
        status, cancel_body = self.request(
            "/api/benchmark/scans/active/cancel",
            method="POST",
            body={},
        )
        self.assertEqual(status, 202)
        cdata = json.loads(cancel_body)
        self.assertTrue(cdata.get("ok"))
        for _ in range(50):
            with BENCHMARK_STATE.lock:
                if not BENCHMARK_STATE.running:
                    break
            time.sleep(0.1)
