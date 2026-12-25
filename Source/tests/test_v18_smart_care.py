"""Smart Care: what it finds, and what it must never remove. Recycling is faked throughout."""

import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from reconspace import careactions, carehost, runner, smartcare, webapp

DAY = 86400
WINDOWS = os.name == "nt"


@unittest.skipUnless(WINDOWS, "Smart Care targets Windows folders")
class SmartCareTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(os.path.realpath(folder.name))
        self.bin: list[str] = []
        env = {
            "TEMP": "local/Temp", "TMP": "local/Temp", "LOCALAPPDATA": "local", "APPDATA": "roaming", "USERPROFILE": "home",
            "SystemRoot": "windows", "ProgramData": "programdata", "SystemDrive": "drive",
        }
        for value in env.values():
            (self.base / value).mkdir(parents=True, exist_ok=True)
        self.running: set[str] = set()
        self.moved: tuple[str, ...] = ()
        for patch in (
            mock.patch.dict(os.environ, {name: str(self.base / value) for name, value in env.items()}),
            mock.patch.object(runner, "_shell_recycle", self.fake_recycle),
            mock.patch.object(runner, "recycle_blocker", lambda path, size=0: ""),
            mock.patch.object(smartcare, "running_process_names", lambda: self.running),
            mock.patch.object(careactions, "running_process_names", lambda: self.running),
            mock.patch.object(careactions, "query_recycle_bin", lambda: {"ok": True, "size_bytes": 0, "item_count": 0}),
            mock.patch.object(smartcare, "_inventory", dict),
            mock.patch.object(smartcare, "redirected_shell_folders", lambda: self.moved),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def fake_recycle(self, paths):
        for path in paths:
            self.assertTrue(os.path.realpath(path).startswith(str(self.base)), path)
            self.bin.append(path)
            shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
        return True, "moved"

    def write(self, name, size=1000, age_days=400.0, content=None):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if content is not None else b"x" * size)
        stamp = time.time() - age_days * DAY
        os.utime(path, (stamp, stamp))
        return path

    def scan(self, settled=True):
        """Scan. ``settled`` treats the files just written as having been there since their modified date."""
        if not settled:
            return smartcare.run_smart_scan()
        with mock.patch.object(smartcare, "_last_change", lambda st: st.st_mtime), \
                mock.patch.object(runner, "_recently_used", lambda entry, cutoff: entry.stat().st_mtime > cutoff):
            return smartcare.run_smart_scan()

    def items(self, scan, category):
        return next(c for c in scan.categories if c.id == category).items

    def clean(self, scan, items, **options):
        options.setdefault("confirm", True)
        return careactions.clean_selected(scan, [item.id for item in items], **options)

    # --- nothing personal is ever chosen for the user, and nothing is permanent ----------

    def test_only_disposable_folders_are_preselected(self):
        self.write("local/Google/Chrome/User Data/Default/Cache/data", 5000)
        self.write("local/Google/Chrome/User Data/Default/Network/Cookies", 5000)
        self.write("local/Google/Chrome/User Data/Default/History", 5000)
        self.write("home/Downloads/setup.exe", 5000)
        self.write("home/Documents/a.bin", content=b"q" * smartcare.DUPLICATE_MIN)
        self.write("home/Documents/b.bin", content=b"q" * smartcare.DUPLICATE_MIN)
        scan = self.scan()
        chosen = {c.id for c in scan.categories for item in c.items if item.selected}
        self.assertEqual(chosen, {"browser_cache"})
        for category in ("browser_cookies", "browser_history", "old_downloads", "duplicates"):
            self.assertTrue(self.items(scan, category), category)

    def test_the_recycle_bin_is_never_a_smart_care_item(self):
        self.assertNotIn("recycle", " ".join(target.id + target.label.lower() for target in smartcare.JUNK_TARGETS))
        source = Path(careactions.__file__).read_text(encoding="utf-8")
        for call in ("empty_recycle_bin", "os.remove", "os.unlink", "rmtree"):
            self.assertNotIn(call, source)

    def test_cleaning_needs_confirmation_and_a_dry_run_moves_nothing(self):
        cache = self.write("local/Google/Chrome/User Data/Default/Cache/data")
        scan = self.scan()
        items = self.items(scan, "browser_cache")
        self.assertFalse(self.clean(scan, items, confirm=False)["ok"])
        self.assertFalse(self.clean(scan, items, confirm="true")["ok"])
        self.assertEqual(self.clean(scan, items, dry_run=True)["moved_bytes"], 1000)
        self.assertEqual(self.bin, [])
        self.assertTrue(cache.exists())

    def test_cleaning_reports_each_item_as_it_goes(self):
        for profile in ("Default", "Profile 1"):
            self.write(f"local/Google/Chrome/User Data/{profile}/Cache/data")
        scan, seen = self.scan(), []
        items = self.items(scan, "browser_cache")
        self.clean(scan, items, progress=seen.append)
        self.assertEqual(seen, [[items[0].id], [items[0].id, items[1].id]])

    def test_unknown_ids_are_refused(self):
        out = careactions.clean_selected(self.scan(), ["../../Windows", "nope"], confirm=True)
        self.assertEqual({row["status"] for row in out["items"]}, {"rejected"})
        self.assertEqual(self.bin, [])

    # --- duplicates ----------------------------------------------------------------------

    def test_one_copy_survives_when_every_list_is_selected(self):
        content = os.urandom(1024 * 1024) * 101
        original = self.write("home/Documents/wedding.mp4", content=content)
        copy = self.write("home/Downloads/wedding.mp4", content=content)
        scan = self.scan()
        everything = [i for name in ("large_old_files", "old_downloads", "duplicates") for i in self.items(scan, name)]
        out = self.clean(scan, everything)
        self.assertTrue(original.exists())
        self.assertFalse(copy.exists())
        self.assertEqual(self.bin, [str(copy)])
        self.assertEqual(out["moved_bytes"], len(content))

    def test_a_copy_that_changed_does_not_count_as_a_copy(self):
        content = b"q" * smartcare.DUPLICATE_MIN
        keep = self.write("home/Documents/a.bin", content=content)
        copy = self.write("home/Downloads/a.bin", content=content)
        scan = self.scan()
        keep.write_bytes(b"different now")
        self.clean(scan, [i for i in self.items(scan, "duplicates") if not i.keep])
        self.assertTrue(copy.exists())

    # --- files that changed, moved or are new ---------------------------------------------

    def test_a_file_changed_since_the_scan_is_left_alone(self):
        path = self.write("home/Downloads/setup.exe")
        scan = self.scan()
        path.write_bytes(b"new content")
        out = self.clean(scan, self.items(scan, "old_downloads"))
        self.assertEqual(out["items"][0]["status"], "skipped")
        self.assertTrue(path.exists())

    def test_a_new_file_with_an_old_date_is_kept(self):
        fresh = self.write("local/Temp/installer/unpacked.dll")
        old_logs = self.write("local/SomeApp/logs/run.log")
        download = self.write("home/Downloads/setup.zip")
        scan = self.scan(settled=False)
        for category in ("user_temp", "app_logs", "old_downloads"):
            self.assertEqual(self.items(scan, category), [], category)
        self.assertTrue(fresh.exists() and old_logs.exists() and download.exists())

    def test_files_added_to_temp_after_the_scan_are_kept(self):
        old = self.write("local/Temp/old.tmp")
        scan = self.scan()
        added = self.write("local/Temp/added.tmp", age_days=0)
        with mock.patch.object(runner, "_recently_used", lambda entry, cutoff: entry.stat().st_mtime > cutoff):
            self.clean(scan, self.items(scan, "user_temp"))
        self.assertFalse(old.exists())
        self.assertTrue(added.exists())

    def test_a_folder_swapped_for_a_link_cannot_redirect_cleaning(self):
        self.write("home/Downloads/sub/big.iso", smartcare.OLD_FILE_MIN)
        scan = self.scan()
        items = self.items(scan, "large_old_files")
        self.assertEqual(len(items), 1)
        outside = self.write("precious/big.iso", smartcare.OLD_FILE_MIN)
        stamp = os.stat(items[0].path).st_mtime
        os.utime(outside, (stamp, stamp))
        shutil.rmtree(self.base / "home/Downloads/sub")
        try:
            os.symlink(outside.parent, self.base / "home/Downloads/sub", target_is_directory=True)
        except OSError:
            self.skipTest("this account cannot create links")
        self.clean(scan, items)
        self.assertTrue(outside.exists())
        self.assertEqual(self.bin, [])

    # --- apps in use ----------------------------------------------------------------------

    def test_caches_of_a_running_browser_are_not_selected_or_cleaned(self):
        cache = self.write("local/Google/Chrome/User Data/Default/Cache/data")
        cookies = self.write("local/Google/Chrome/User Data/Default/Network/Cookies")
        idle = self.scan()
        self.running.add("chrome.exe")
        busy = self.scan()
        item = self.items(busy, "browser_cache")[0]
        self.assertFalse(item.selected)
        self.assertIn("Close", item.detail)
        # Chrome was opened between the scan and the clean.
        self.clean(idle, self.items(idle, "browser_cache") + self.items(idle, "browser_cookies"))
        self.assertTrue(cache.exists() and cookies.exists())

    def test_history_cleaning_keeps_bookmarks_and_passwords(self):
        profile = "local/Google/Chrome/User Data/Default/"
        history = self.write(profile + "History")
        kept = [self.write(profile + name) for name in ("Bookmarks", "Login Data", "Preferences", "Web Data")]
        scan = self.scan()
        self.clean(scan, self.items(scan, "browser_history"))
        self.assertFalse(history.exists())
        self.assertTrue(all(path.exists() for path in kept))

    def test_scan_size_matches_what_cleaning_moves(self):
        self.write("local/Google/Chrome/User Data/Default/Cache/a/b", 3000)
        self.write("local/CrashDumps/app.dmp", 2000)
        scan = self.scan()
        items = [i for c in scan.categories for i in c.items if i.selected]
        self.assertEqual(self.clean(scan, items)["moved_bytes"], sum(i.size_bytes for i in items))

    def test_documents_moved_to_onedrive_are_scanned_once(self):
        moved = self.write("home/OneDrive/Documents/video.mp4", smartcare.OLD_FILE_MIN)
        self.moved = (str(moved.parent), str(self.base / "home/Documents"))
        scan = self.scan()
        items = self.items(scan, "large_old_files")
        self.assertEqual([item.path for item in items], [str(moved)])
        self.clean(scan, items)
        self.assertFalse(moved.exists())

    def test_mailboxes_and_virtual_disks_are_never_offered(self):
        self.write("home/Documents/archive.pst", smartcare.OLD_FILE_MIN)
        self.assertEqual(self.items(self.scan(), "large_old_files"), [])


class SmartCareInterfaceTests(unittest.TestCase):
    def test_every_section_is_reported_finished_once_its_jobs_are_done(self):
        seen = []
        with mock.patch.object(smartcare, "_scan_clutter", return_value=([], [])), \
                mock.patch.object(smartcare, "_inventory", return_value={}), \
                mock.patch.object(smartcare, "_scan_target", side_effect=lambda target, *_: smartcare.CareCategory(
                    target.id, target.module, target.group, target.label, target.description)):
            smartcare.run_smart_scan(progress=seen.append)
        states = [state["finished"] for state in seen if "finished" in state]
        self.assertEqual(set(states[-1]), {"cleanup", "protection", "performance", "applications", "clutter"})
        for before, after in zip(states, states[1:]):
            self.assertLessEqual(set(before), set(after))

    def test_host_actions_accept_only_known_values(self):
        with mock.patch.object(carehost, "start_detached") as start:
            self.assertFalse(carehost.defender_action("-Restore")["ok"])
            self.assertFalse(carehost.update_app("x & calc")["ok"])
            self.assertFalse(carehost.update_app("--all")["ok"])
            self.assertFalse(carehost.open_settings("http://example.com")["ok"])
            start.assert_not_called()

    def test_page_script_does_not_hide_browser_globals(self):
        script = (Path(webapp.__file__).parent / "assets" / "smart-care.js").read_text(encoding="utf-8")
        for name in ("performance", "history", "location", "status", "name"):
            self.assertNotRegex(script, rf"function {name}\(")

    def test_smart_care_is_the_first_page(self):
        page = webapp._page()
        page = page.decode() if isinstance(page, bytes) else page
        self.assertIn('data-page="care"', page)
        self.assertIn("location.hash.slice(1)||'care'", page)


if __name__ == "__main__":
    unittest.main()
