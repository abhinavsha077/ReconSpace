import os
import tempfile
import unittest
from pathlib import Path

from reconspace.ai_advisor import generate_heuristic_review
from reconspace.models import ApplicationRecord, CollectorResult, Finding
from reconspace.system_insights import build_system_findings
from reconspace.windows_collectors import (
    collect_app_installer_correlations,
    collect_archive_directory_correlations,
    collect_cloud_sync_residue,
    collect_drive_media_types,
    collect_ephemeral_dev_builds,
    collect_legacy_package_stores,
    collect_wsl_docker_vhdx,
)


class TestDiskIntelligenceAndTiers(unittest.TestCase):
    def test_finding_auto_tiering(self):
        f_safe = Finding(
            title="Safe Item",
            path="C:\\temp",
            size_bytes=100,
            category="Cache",
            disposition="probably_safe_cleanup",
            risk="low",
            confidence="high",
            why_it_exists="Cache",
            recommendation="Clean",
            removal_risk="None",
        )
        self.assertEqual(f_safe.tier, 1)

        f_review = Finding(
            title="Review Item",
            path="C:\\app",
            size_bytes=100,
            category="App",
            disposition="manual_review",
            risk="medium",
            confidence="high",
            why_it_exists="App",
            recommendation="Review",
            removal_risk="Risk",
        )
        self.assertEqual(f_review.tier, 2)

        f_tool = Finding(
            title="Kali VM",
            path="C:\\kali",
            size_bytes=100,
            category="Lab",
            disposition="intentional_tooling",
            risk="critical",
            confidence="high",
            why_it_exists="Pentest",
            recommendation="Keep",
            removal_risk="Break",
        )
        self.assertEqual(f_tool.tier, 3)

        f_touch = Finding(
            title="System File",
            path="C:\\boot",
            size_bytes=100,
            category="OS",
            disposition="do_not_touch",
            risk="critical",
            confidence="high",
            why_it_exists="Boot",
            recommendation="Keep",
            removal_risk="Unbootable",
        )
        self.assertEqual(f_touch.tier, 3)

    def test_legacy_package_stores_collector(self):
        with tempfile.TemporaryDirectory() as td:
            pnpm = os.path.join(td, ".pnpm-store")
            v3 = os.path.join(pnpm, "v3")
            v10 = os.path.join(pnpm, "v10")
            v11 = os.path.join(pnpm, "v11")
            for v in (v3, v10, v11):
                os.makedirs(v, exist_ok=True)
                with open(os.path.join(v, "dummy.txt"), "wb") as f:
                    f.write(b"0" * 1024)

            res = collect_legacy_package_stores(root=td)
            self.assertTrue(res.ok)
            data = res.data
            self.assertIn("stores", data)
            stores = data["stores"]
            v3_entry = next((s for s in stores if s["version_folder"] == "v3"), None)
            v10_entry = next((s for s in stores if s["version_folder"] == "v10"), None)
            v11_entry = next((s for s in stores if s["version_folder"] == "v11"), None)

            self.assertIsNotNone(v3_entry)
            self.assertIsNotNone(v10_entry)
            self.assertIsNotNone(v11_entry)
            self.assertTrue(v3_entry["safe_to_clean"])
            self.assertTrue(v10_entry["safe_to_clean"])
            self.assertFalse(v11_entry["safe_to_clean"])
            self.assertTrue(v11_entry["is_active"])

    def test_cloud_sync_residue_collector(self):
        with tempfile.TemporaryDirectory() as td:
            sync_dir = os.path.join(td, "MyProject", ".tmp.driveupload")
            os.makedirs(sync_dir, exist_ok=True)
            for i in range(5):
                with open(os.path.join(sync_dir, f"chunk_{i}.bin"), "wb") as f:
                    f.write(b"A" * 5000)

            res = collect_cloud_sync_residue(root=td)
            self.assertTrue(res.ok)
            items = res.data["items"]
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["folder_name"], ".tmp.driveupload")
            self.assertEqual(items[0]["provider"], "Google Drive")
            self.assertEqual(items[0]["file_count"], 5)
            self.assertEqual(items[0]["size_bytes"], 25000)

    def test_app_installer_correlations(self):
        with tempfile.TemporaryDirectory() as td:
            installer_path = os.path.join(td, "PowerToysUserSetup-0.77.0-x64.exe")
            with open(installer_path, "wb") as f:
                f.write(b"X" * (12 * 1024 * 1024))  # 12 MB

            apps = [
                ApplicationRecord(
                    name="PowerToys (Preview) x64",
                    version="0.77.0",
                    publisher="Microsoft Corporation",
                    install_location="C:\\Program Files\\PowerToys",
                )
            ]
            res = collect_app_installer_correlations(installed_apps=apps, root=td)
            self.assertTrue(res.ok)
            matches = res.data["matches"]
            self.assertEqual(len(matches), 1)
            self.assertIn("PowerToys", matches[0]["matched_app"])
            self.assertEqual(matches[0]["tier"], 1)

    def test_archive_directory_correlations(self):
        with tempfile.TemporaryDirectory() as td:
            unpacked_dir = os.path.join(td, "mailpurse")
            os.makedirs(unpacked_dir, exist_ok=True)
            archive_file = os.path.join(td, "mailpurse_installer.zip")
            with open(archive_file, "wb") as f:
                f.write(b"Z" * (6 * 1024 * 1024))  # 6 MB

            res = collect_archive_directory_correlations(root=td)
            self.assertTrue(res.ok)
            corrs = res.data["correlations"]
            self.assertEqual(len(corrs), 1)
            self.assertEqual(corrs[0]["archive_file"], "mailpurse_installer.zip")
            self.assertEqual(corrs[0]["matched_folder"], "mailpurse")
            self.assertEqual(corrs[0]["tier"], 2)

    def test_ephemeral_dev_builds(self):
        with tempfile.TemporaryDirectory() as td:
            flutter_proj = os.path.join(td, "my_flutter_app")
            os.makedirs(flutter_proj, exist_ok=True)
            with open(os.path.join(flutter_proj, "pubspec.yaml"), "w") as f:
                f.write("name: my_app\n")
            build_dir = os.path.join(flutter_proj, "build")
            os.makedirs(build_dir, exist_ok=True)
            with open(os.path.join(build_dir, "app.apk"), "wb") as f:
                f.write(b"0" * (15 * 1024 * 1024))  # 15 MB

            res = collect_ephemeral_dev_builds(root=td)
            self.assertTrue(res.ok)
            builds = res.data["builds"]
            self.assertEqual(len(builds), 1)
            self.assertEqual(builds[0]["framework"], "Flutter")
            self.assertEqual(builds[0]["clean_command"], "flutter clean")
            self.assertEqual(builds[0]["tier"], 1)

    def test_system_insights_findings_generation(self):
        dummy_collectors = [
            CollectorResult(
                name="cloud_sync_residue",
                ok=True,
                data={
                    "items": [
                        {
                            "path": "T:\\ArcX\\.tmp.driveupload",
                            "folder_name": ".tmp.driveupload",
                            "provider": "Google Drive",
                            "size_bytes": 3_500_000_000,
                            "file_count": 114002,
                        }
                    ]
                },
            ),
            CollectorResult(
                name="legacy_package_stores",
                ok=True,
                data={
                    "stores": [
                        {
                            "manager": "pnpm",
                            "version_folder": "v3",
                            "path": "T:\\.pnpm-store\\v3",
                            "file_count": 34000,
                            "size_bytes": 580_000_000,
                            "safe_to_clean": True,
                        }
                    ]
                },
            ),
            CollectorResult(
                name="drive_media_types",
                ok=True,
                data={
                    "root_drive": "T:",
                    "root_media_type": "HDD",
                    "root_is_mechanical": True,
                    "root_seek_penalty_factor": 5.0,
                    "root_spindle_speed": 5400,
                    "volumes": {},
                },
            ),
        ]
        findings = build_system_findings(dummy_collectors)
        titles = [f.title for f in findings]
        self.assertTrue(any("Google Drive upload fragments" in t for t in titles))
        self.assertTrue(any("Superseded pnpm package store" in t for t in titles))
        self.assertTrue(any("Mechanical HDD (5400 RPM)" in t for t in titles))

        sync_finding = next(f for f in findings if "Google Drive" in f.title)
        self.assertEqual(sync_finding.tier, 1)
        self.assertEqual(sync_finding.disposition, "probably_safe_cleanup")

    def test_heuristic_advisor_review_with_wsl_and_hdd(self):
        dummy_report = {
            "profile": "deep",
            "stats": {"root": "T:\\", "filesystem_total_bytes": 200 * 1024**3, "filesystem_free_bytes": 10 * 1024**3},
            "reclaim_summary": {},
            "findings": [],
            "applications": [],
            "startup": [],
            "collectors": [
                {
                    "name": "wsl_docker_vhdx",
                    "ok": True,
                    "data": {
                        "total_vhdx_count": 1,
                        "total_vhdx_bytes": 14 * 1024**3,
                        "items": [
                            {
                                "path": "C:\\Users\\user\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx",
                                "name": "Docker Desktop Data",
                                "file_size_bytes": 14 * 1024**3,
                            }
                        ],
                    },
                },
                {
                    "name": "cloud_sync_residue",
                    "ok": True,
                    "data": {
                        "total_bytes": 3 * 1024**3,
                        "total_files": 114000,
                        "items": [{"path": "T:\\ArcX\\.tmp.driveupload"}],
                    },
                },
                {
                    "name": "drive_media_types",
                    "ok": True,
                    "data": {
                        "root_drive": "T:",
                        "root_is_mechanical": True,
                        "root_spindle_speed": 5400,
                        "root_seek_penalty_factor": 5.0,
                    },
                },
            ],
        }
        res = generate_heuristic_review(dummy_report)
        self.assertTrue(res.ok)
        rec_ids = [r.id for r in (res.critical_actions + res.quick_wins + res.safety_warnings + res.explainers)]
        self.assertIn("AIR-C04", rec_ids)  # VHDX Compaction
        self.assertIn("AIR-Q07", rec_ids)  # Cloud sync
        self.assertIn("AIR-E03", rec_ids)  # HDD seek penalty
        self.assertIn("AIR-S03", rec_ids)  # Cyber security lab tools protected


if __name__ == "__main__":
    unittest.main()
