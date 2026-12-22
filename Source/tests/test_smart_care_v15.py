import os
import tempfile
import time
import unittest
from pathlib import Path

from reconspace import careactions, smartcare

OLD = time.time() - 10 * 86400


def _write(path: Path, size: int, mtime: float | None = OLD, content: bytes | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if content is not None else b"x" * size)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


class SmartCareFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.base = base
        self.env = {
            "TEMP": str(base / "temp"),
            "LOCALAPPDATA": str(base / "local"),
            "APPDATA": str(base / "roaming"),
            "USERPROFILE": str(base / "home"),
            "SystemRoot": str(base / "windows"),
            "ProgramData": str(base / "programdata"),
            "SystemDrive": str(base / "sysdrive"),
            "RECONSPACE_FAKE_RECYCLE_BIN": str(base / "bin"),
        }
        for key in ("TEMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "SystemRoot", "ProgramData", "SystemDrive"):
            Path(self.env[key]).mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, **kw):
        kw.setdefault("include_inventory", False)
        return smartcare.run_smart_scan(env=self.env, **kw)

    def category(self, result, cid):
        return next(c for c in result.categories if c.id == cid)


class SmartScanTests(SmartCareFixture):
    def test_temp_respects_age_and_finds_old_files(self):
        _write(self.base / "temp" / "old.tmp", 1000)
        _write(self.base / "temp" / "sub" / "old2.tmp", 500)
        _write(self.base / "temp" / "fresh.tmp", 700, mtime=None)
        result = self.scan()
        cat = self.category(result, "user_temp")
        self.assertEqual(cat.size_bytes, 1500)
        self.assertEqual(cat.file_count, 2)
        self.assertTrue(cat.items[0].selected)

    def test_browser_profiles_are_expanded(self):
        chrome = self.base / "local" / "Google" / "Chrome" / "User Data"
        _write(chrome / "Default" / "Cache" / "Cache_Data" / "a", 100)
        _write(chrome / "Profile 2" / "Code Cache" / "js" / "b", 200)
        _write(chrome / "Default" / "Bookmarks", 999)  # never a cache
        cat = self.category(self.scan(), "browser_cache")
        self.assertEqual(cat.size_bytes, 300)
        self.assertEqual(len(cat.items), 2)

    def test_pattern_targets_only_match_patterns(self):
        explorer = self.base / "local" / "Microsoft" / "Windows" / "Explorer"
        _write(explorer / "thumbcache_256.db", 400)
        _write(explorer / "ExplorerStartupLog.etl", 50)
        cat = self.category(self.scan(), "thumbnail_cache")
        self.assertEqual(cat.size_bytes, 400)

    def test_links_are_never_followed(self):
        outside = self.base / "precious"
        _write(outside / "keep.doc", 5000)
        temp = self.base / "temp"
        try:
            os.symlink(outside, temp / "link", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        _write(temp / "old.tmp", 10)
        result = self.scan()
        cat = self.category(result, "user_temp")
        self.assertEqual(cat.size_bytes, 10)
        out = careactions.clean_selected(result, [it.id for it in cat.items], env=self.env)
        self.assertTrue((outside / "keep.doc").exists())
        self.assertEqual(out["freed_bytes"], 10)

    def test_review_categories_are_not_preselected(self):
        _write(self.base / "local" / "npm-cache" / "_cacache" / "x", 300)
        _write(self.base / "roaming" / "Microsoft" / "Windows" / "Recent" / "a.lnk", 10)
        result = self.scan()
        self.assertFalse(self.category(result, "dev_package_caches").items[0].selected)
        self.assertFalse(self.category(result, "recent_items").items[0].selected)

    def test_scan_is_fast_on_small_profile(self):
        for i in range(200):
            _write(self.base / "temp" / f"f{i}.tmp", 10)
        start = time.perf_counter()
        self.scan()
        self.assertLess(time.perf_counter() - start, 5)

    def test_cancel(self):
        with self.assertRaises(smartcare.SmartScanCancelled):
            self.scan(cancel=lambda: True)


class CleanTests(SmartCareFixture):
    def test_clean_deletes_junk_and_reports_real_freed_bytes(self):
        a = _write(self.base / "temp" / "a.tmp", 1000)
        b = _write(self.base / "temp" / "deep" / "b.tmp", 24)
        fresh = _write(self.base / "temp" / "fresh.tmp", 5, mtime=None)
        result = self.scan()
        ids = [it.id for it in self.category(result, "user_temp").items]
        out = careactions.clean_selected(result, ids, env=self.env)
        self.assertEqual(out["freed_bytes"], 1024)
        self.assertFalse(a.exists())
        self.assertFalse(b.exists())
        self.assertFalse((self.base / "temp" / "deep").exists())
        self.assertTrue(fresh.exists())
        self.assertTrue((self.base / "temp").exists(), "the temp folder itself is never removed")

    def test_dry_run_changes_nothing(self):
        a = _write(self.base / "temp" / "a.tmp", 100)
        result = self.scan()
        out = careactions.clean_selected(result, [it.id for it in self.category(result, "user_temp").items], env=self.env, dry_run=True)
        self.assertEqual(out["freed_bytes"], 100)
        self.assertTrue(a.exists())

    def test_unknown_ids_are_rejected(self):
        result = self.scan()
        out = careactions.clean_selected(result, ["not-an-id"], env=self.env)
        self.assertEqual(out["items"][0]["status"], "rejected")

    def test_tampered_item_path_is_rejected(self):
        victim = _write(self.base / "precious" / "keep.doc", 10)
        _write(self.base / "temp" / "a.tmp", 10)
        result = self.scan()
        item = self.category(result, "user_temp").items[0]
        item.path = str(victim.parent)
        out = careactions.clean_selected(result, [item.id], env=self.env)
        self.assertEqual(out["items"][0]["status"], "rejected")
        self.assertTrue(victim.exists())

    def test_manual_items_are_never_deleted(self):
        old = _write(self.base / "sysdrive" / "Windows.old" / "big.bin", 2048)
        result = self.scan()
        cat = self.category(result, "old_windows")
        out = careactions.clean_selected(result, [cat.items[0].id], env=self.env)
        self.assertEqual(out["items"][0]["status"], "manual")
        self.assertTrue(old.exists())

    def test_large_old_files_go_to_recycle_bin(self):
        big = _write(self.base / "home" / "Videos" / "movie.mkv", smartcare.LARGE_FILE_MIN)
        result = self.scan()
        cat = self.category(result, "large_old_files")
        self.assertEqual(cat.items[0].path, str(big))
        self.assertFalse(cat.items[0].selected)
        out = careactions.clean_selected(result, [cat.items[0].id], env=self.env)
        self.assertEqual(out["recycled_bytes"], smartcare.LARGE_FILE_MIN)
        self.assertEqual(out["freed_bytes"], 0)
        self.assertFalse(big.exists())
        self.assertEqual(len(list((self.base / "bin").iterdir())), 1)

    def test_changed_user_file_is_not_recycled(self):
        big = _write(self.base / "home" / "Videos" / "movie.mkv", smartcare.LARGE_FILE_MIN)
        result = self.scan()
        item = self.category(result, "large_old_files").items[0]
        with open(big, "ab") as fh:
            fh.write(b"more")
        out = careactions.clean_selected(result, [item.id], env=self.env)
        self.assertEqual(out["items"][0]["status"], "skipped")
        self.assertTrue(big.exists())

    def test_duplicates_always_keep_one_copy(self):
        payload = os.urandom(smartcare.DUPLICATE_MIN + 10)
        orig = _write(self.base / "home" / "Documents" / "report.pdf", 0, content=payload)
        copy1 = _write(self.base / "home" / "Downloads" / "report (1).pdf", 0, content=payload)
        copy2 = _write(self.base / "home" / "Downloads" / "report (2).pdf", 0, content=payload)
        result = self.scan()
        cat = self.category(result, "duplicates")
        self.assertEqual(len(cat.items), 3)
        keep = [it for it in cat.items if it.keep]
        self.assertEqual([it.path for it in keep], [str(orig)])
        self.assertEqual({it.path for it in cat.items if it.selected}, {str(copy1), str(copy2)})
        out = careactions.clean_selected(result, [it.id for it in cat.items], env=self.env)
        statuses = {r["path"]: r["status"] for r in out["items"]}
        self.assertEqual(statuses[str(orig)], "kept")
        self.assertTrue(orig.exists())
        self.assertFalse(copy1.exists())
        self.assertFalse(copy2.exists())

    def test_old_downloads_category(self):
        inst = _write(self.base / "home" / "Downloads" / "setup.exe", 1234, mtime=time.time() - 90 * 86400)
        _write(self.base / "home" / "Downloads" / "new.exe", 10, mtime=None)
        cat = self.category(self.scan(), "old_downloads")
        self.assertEqual([it.path for it in cat.items], [str(inst)])

    def test_empty_recycle_bin(self):
        _write(self.base / "bin" / "x", 4096)
        result = self.scan()
        cat = self.category(result, "recycle_bin")
        self.assertEqual(cat.size_bytes, 4096)
        out = careactions.clean_selected(result, [cat.items[0].id], env=self.env)
        self.assertEqual(out["freed_bytes"], 4096)
        self.assertEqual(list((self.base / "bin").iterdir()), [])


class BatchPowerShellTests(unittest.TestCase):
    def test_batch_parses_each_result_and_isolates_errors(self):
        from unittest import mock
        from reconspace import windows_collectors as wc
        from reconspace.models import CollectorResult

        envelope = '{"a":{"ok":true,"json":"{\\"x\\":1}"},"b":{"ok":false,"err":"CommandNotFoundException: The term \'Get-VM\' is not recognized"},"c":{"ok":true,"json":""}}'
        with mock.patch.object(wc, "IS_WINDOWS", True), mock.patch.object(
            wc, "_run_read_only", return_value=CollectorResult("powershell", True, envelope)
        ) as run:
            rows = wc._powershell_json_batch({"a": "A", "b": "B", "c": "C"})
        run.assert_called_once()
        self.assertEqual([r.name for r in rows], ["a", "b", "c"])
        self.assertEqual(rows[0].data, {"x": 1})
        self.assertFalse(rows[1].ok)
        self.assertIn("not recognized", rows[1].error)
        self.assertTrue(rows[2].ok)

    def test_batch_rejects_unsafe_names(self):
        from unittest import mock
        from reconspace import windows_collectors as wc

        with mock.patch.object(wc, "IS_WINDOWS", True):
            with self.assertRaises(ValueError):
                wc._powershell_json_batch({"a'];evil": "x"})

    def test_heavy_collectors_only_in_forensics(self):
        from unittest import mock
        from reconspace import windows_collectors as wc
        from reconspace.models import CollectorResult

        called = []

        def fake_named(command, name, timeout):
            called.append(name)
            return CollectorResult(name, True, "")

        with mock.patch.object(wc, "IS_WINDOWS", True), \
                mock.patch.object(wc, "_powershell_json_batch", side_effect=lambda s, n, timeout: [CollectorResult(k, True, {}) for k in s]), \
                mock.patch.object(wc, "_powershell_json", side_effect=lambda s, n, timeout=45: CollectorResult(n, True, {})), \
                mock.patch.object(wc, "_named", side_effect=fake_named), \
                mock.patch.object(wc, "collect_winget_catalog_correlation", side_effect=lambda **k: called.append("winget_catalog_correlation") or CollectorResult("winget_catalog_correlation", True, {})), \
                mock.patch.object(wc, "_collect_component_store", side_effect=lambda: called.append("component_store_analysis") or CollectorResult("component_store_analysis", True, {})):
            with mock.patch.multiple(wc, **{fn: mock.DEFAULT for fn in (
                    "collect_system_memory_status", "collect_privacy_consent_store", "collect_browser_privacy_footprints",
                    "_collect_wsl_registry", "_collect_docker_df", "collect_browser_extensions", "collect_extended_persistence",
                    "collect_alternate_data_streams", "collect_windows_update_cache", "collect_hibernation_pagefile_intelligence",
                    "collect_delivery_optimization_status", "collect_battery_power_health", "collect_network_adapters_telemetry",
                    "collect_crash_dumps_inventory", "collect_recycle_bin_metrics", "collect_orphaned_app_data", "collect_ntfs_mft_status",
                    "_collect_json_lines")}) as mocks:
                for m in mocks.values():
                    m.return_value = CollectorResult("x", True, {})
                wc.collect_optional_system_inventory(root="C:\\", profile="standard")
                self.assertNotIn("winget_upgrade_summary", called)
                self.assertNotIn("component_store_analysis", called)
                self.assertNotIn("driver_store_inventory", called)
                called.clear()
                wc.collect_optional_system_inventory(root="C:\\", profile="forensics")
                self.assertIn("winget_upgrade_summary", called)
                self.assertIn("component_store_analysis", called)


if __name__ == "__main__":
    unittest.main()


class RootSafetyTests(SmartCareFixture):
    def test_misconfigured_temp_pointing_at_profile_is_refused(self):
        doc = _write(self.base / "home" / "Documents" / "thesis.docx", 100)
        self.env["TEMP"] = str(self.base / "home")
        result = self.scan()
        cat = self.category(result, "user_temp")
        self.assertEqual(cat.items, [])
        self.assertTrue(doc.exists())

    def test_temp_pointing_at_drive_root_or_documents_is_refused(self):
        self.assertTrue(smartcare.is_unsafe_root(os.path.abspath(os.sep), self.env, "user_temp"))
        self.assertTrue(smartcare.is_unsafe_root(str(self.base / "home" / "Documents" / "Temp"), self.env, "user_temp"))
        self.assertTrue(smartcare.is_unsafe_root(str(self.base / "somewhere"), self.env, "user_temp"))
        self.assertFalse(smartcare.is_unsafe_root(str(self.base / "temp"), self.env, "user_temp"))

    def test_same_folder_is_not_counted_twice(self):
        # TEMP pointing at the Windows temp folder must not double count.
        wt = self.base / "windows" / "Temp"
        _write(wt / "x.tmp", 100)
        self.env["TEMP"] = str(wt)
        result = self.scan()
        total = self.category(result, "user_temp").size_bytes + self.category(result, "windows_temp").size_bytes
        self.assertEqual(total, 100)

    def test_memory_dump_in_windows_folder_is_found_but_not_preselected(self):
        _write(self.base / "windows" / "MEMORY.DMP", 5000)
        _write(self.base / "windows" / "explorer.exe", 5000)
        cat = self.category(self.scan(), "system_memory_dump")
        self.assertEqual(cat.size_bytes, 5000)
        self.assertFalse(cat.items[0].selected)
