"""What came in with the wider clean-up: app rules, open apps, leftovers, shortcuts, kept items and putting things back.

Recycling goes to an invented Recycle Bin in a temporary folder. It writes the same ``$I`` and ``$R`` files Windows does.
"""

import importlib.resources
import json
import os
import re
import shutil
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest import mock

from reconspace import (
    careactions, closeapps, coverage, history, keeplist, localstore, quickclean, removedapps, restore, runner, shortcuts, smartcare, webapp,
)

DAY = 86400
WINDOWS = os.name == "nt"


def info_file(path, size, when, version=2):
    head = struct.pack("<qqQ", version, size, int((when + 11_644_473_600) * 10_000_000))
    name = (path + "\0").encode("utf-16-le")
    return head + (name.ljust(520, b"\0") if version == 1 else struct.pack("<I", len(path) + 1) + name)


def recycle_into(folder, paths):
    """What Windows does: the item becomes $Rname, and $Iname says where it was."""
    for path in paths:
        size = runner.measure_path(path)[0]
        name = uuid.uuid4().hex[:6].upper() + os.path.splitext(path)[1]
        os.rename(path, os.path.join(folder, "$R" + name))
        Path(folder, "$I" + name).write_bytes(info_file(path, size, time.time()))
    return True


def shortcut(target, variable="", installer=False, unicode_target=""):
    """A .lnk file with this target ([MS-SHLLINK])."""
    header = struct.pack("<I16sI", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), 0x2 | 0x80).ljust(76, b"\0")
    volume = struct.pack("<4I", 17, 3, 0, 16) + b"\0"
    base, wide = target.encode("cp1252", "replace") + b"\0", (unicode_target + "\0").encode("utf-16-le")
    size = 0x24 if unicode_target else 0x1C
    at_base = size + len(volume)
    at_suffix = at_base + len(base)
    fields = [0, size, 1, size, at_base, 0, at_suffix]
    if unicode_target:
        fields += [at_suffix + 1, at_suffix + 1 + len(wide)]
    body = volume + base + b"\0" + (wide + b"\0\0" if unicode_target else b"")
    fields[0] = 4 * len(fields) + len(body)
    blocks = b""
    if variable:
        blocks += struct.pack("<2I", 788, 0xA0000001) + variable.encode("cp1252").ljust(260, b"\0") + variable.encode("utf-16-le").ljust(520, b"\0")
    if installer:
        blocks += struct.pack("<2I", 788, 0xA0000006) + b"\0" * 780
    return header + struct.pack(f"<{len(fields)}I", *fields) + body + blocks + b"\0" * 4


class RuleTests(unittest.TestCase):
    """The data adapted from Kudu."""

    def test_every_rule_starts_in_a_known_folder_and_ends_in_a_named_one(self):
        allowed = {"LOCALAPPDATA", "APPDATA", "USERPROFILE", "ProgramData", "SystemRoot", "SystemDrive", "ProgramFiles", "ProgramFiles(x86)"}
        rows = coverage.load("app-caches.json")["apps"]
        self.assertGreater(len(rows), 100)
        self.assertEqual(len({row["id"] for row in rows}), len(rows))
        roots = [root for row in rows for root in map(coverage._root, row["paths"])] + list(coverage.log_folders())
        roots += [root for rule in coverage.browser_cache_rules() for root in rule.roots]
        for root in roots:
            self.assertIn(root[0], allowed, root)
            self.assertGreaterEqual(len(root), 2, root)
            self.assertNotIn("..", root)
            self.assertNotIn("", root)
            self.assertNotEqual(root[-1], "*", f"{root} would match every folder there")

    def test_every_category_is_used_and_no_rule_covers_sign_ins_or_settings(self):
        used = {rule for target in smartcare.JUNK_TARGETS for rule in target.rules}
        personal = re.compile(r"(?i)(cookies|local storage|indexeddb|session storage|login data|databases|saves?|backup|^network$|^user data$)")
        for category in {row["category"] for row in coverage.load("app-caches.json")["apps"]}:
            rules = coverage.app_rules(category)
            self.assertTrue(set(rules) <= used, category)
            for rule in rules:
                for root in rule.roots:
                    self.assertIsNone(personal.search(root[-1]), root)

    def test_programs_to_close_are_plain_names(self):
        for name in closeapps.known_programs():
            self.assertRegex(name, r"^[^\\/:*?\"<>|]+\.exe$")
            self.assertEqual(name, name.lower())
        self.assertNotIn("explorer.exe", closeapps.known_programs())
        self.assertEqual(coverage.program_name("msedge.exe"), "Microsoft Edge")

    def test_the_licence_of_the_rules_ships_with_them(self):
        text = importlib.resources.files("reconspace").joinpath("data", "KUDU-LICENSE.txt").read_text(encoding="utf-8")
        self.assertIn("MIT License", text)
        self.assertIn("Advent Development", text)
        project = Path(__file__).resolve().parents[1] / "pyproject.toml"
        self.assertIn('"data/*"', project.read_text(encoding="utf-8"))


class ShortcutTests(unittest.TestCase):
    def broken(self, link, missing=(), present=("C:\\",), path=r"C:\Users\a\Desktop\App.lnk", fixed=True):
        state = lambda target: "missing" if target in missing else "present" if target in present else "unknown"  # noqa: E731
        return shortcuts.is_broken(path, link, state, lambda root: fixed)

    def test_reads_the_target_of_a_shortcut(self):
        self.assertEqual(shortcuts.parse(shortcut(r"C:\Games\old.exe")), {"target": r"C:\Games\old.exe", "variable": ""})
        self.assertEqual(shortcuts.parse(shortcut("C:\\?.exe", unicode_target="C:\\Игра.exe"))["target"], "C:\\Игра.exe")
        self.assertEqual(shortcuts.parse(shortcut(r"C:\A\b.exe", variable=r"%ProgramFiles%\b.exe"))["variable"], r"%ProgramFiles%\b.exe")

    def test_damaged_and_installer_shortcuts_are_not_judged(self):
        self.assertIsNone(shortcuts.parse(shortcut(r"C:\A\b.exe", installer=True)))
        whole = shortcut(r"C:\Games\old.exe", variable=r"%ProgramFiles%\b.exe")
        for data in (b"", b"MZ" * 100, b"\0" * 200):
            self.assertIsNone(shortcuts.parse(data))
        for end in range(0, len(whole), 7):
            shortcuts.parse(whole[:end])  # must not raise

    def test_only_a_clear_not_found_on_a_fixed_drive_is_broken(self):
        gone = r"C:\Games\old.exe"
        link = {"target": gone, "variable": ""}
        self.assertTrue(self.broken(link, missing=(gone,)))
        self.assertFalse(self.broken(link))  # cannot tell
        self.assertFalse(self.broken(link, present=("C:\\", gone)))
        self.assertFalse(self.broken(link, missing=(gone,), present=()))  # the drive is not there
        self.assertFalse(self.broken(link, missing=(gone,), fixed=False))  # USB or network
        self.assertFalse(self.broken(None))
        self.assertFalse(self.broken({"target": r"\\server\share\a.exe", "variable": ""}))

    def test_windows_own_shortcuts_and_both_program_folders(self):
        tool = r"C:\Windows\System32\gone.exe"
        self.assertFalse(self.broken({"target": tool, "variable": ""}, missing=(tool,)))
        app, other = r"C:\Program Files (x86)\App\a.exe", r"C:\Program Files\App\a.exe"
        self.assertFalse(self.broken({"target": app, "variable": ""}, missing=(app,), present=("C:\\", other)))
        self.assertTrue(self.broken({"target": app, "variable": ""}, missing=(app, other)))
        self.assertFalse(self.broken({"target": app, "variable": ""}, missing=(app, other), path=r"C:\x\Administrative Tools\a.lnk"))


class RecycledFileTests(unittest.TestCase):
    def test_reads_both_versions_of_the_windows_record(self):
        for version in (1, 2):
            path, size, when = restore.parse_info(info_file("C:\\Дом\\a.txt", 42, 1_700_000_000, version))
            self.assertEqual((path, size), ("C:\\Дом\\a.txt", 42))
            self.assertAlmostEqual(when, 1_700_000_000, delta=0.01)

    def test_damaged_records_are_ignored(self):
        good = info_file("C:\\a.txt", 1, 1_700_000_000)
        for data in (b"", good[:20], good[:-4], struct.pack("<q", 9) + good[8:]):
            self.assertIsNone(restore.parse_info(data))


@unittest.skipUnless(WINDOWS, "Works on Windows folders")
class CleaningTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(os.path.realpath(folder.name))
        self.bin = self.base / "bin"
        self.bin.mkdir()
        env = {
            "TEMP": "local\\Temp", "TMP": "local\\Temp", "LOCALAPPDATA": "local", "APPDATA": "roaming", "USERPROFILE": "home",
            "SystemRoot": "windows", "ProgramData": "programdata", "SystemDrive": "drive", "PUBLIC": "public",
        }
        for value in env.values():
            (self.base / value).mkdir(parents=True, exist_ok=True)
        self.running: set[str] = set()
        self.installed: list[dict[str, str]] = [{"name": "Something else", "publisher": "", "_location": ""}]
        for patch in (
            mock.patch.dict(os.environ, {name: str(self.base / value) for name, value in env.items()}),
            mock.patch.object(runner, "_shell_recycle", lambda paths: (recycle_into(str(self.bin), paths), "moved")),
            mock.patch.object(runner, "recycle_blocker", lambda path, size=0: ""),
            mock.patch.object(restore, "bin_folders", lambda paths: [str(self.bin)]),
            mock.patch.object(restore, "_refresh_desktop", lambda: None),
            mock.patch.object(smartcare, "running_process_names", lambda: set(self.running)),
            mock.patch.object(careactions, "running_process_names", lambda: set(self.running)),
            mock.patch.object(careactions, "query_recycle_bin", lambda: {"ok": True, "size_bytes": 0, "item_count": 0}),
            mock.patch.object(smartcare, "_inventory", dict),
            mock.patch.object(runner, "redirected_shell_folders", tuple),
            mock.patch.object(smartcare, "redirected_shell_folders", tuple),
            mock.patch.object(removedapps, "desktop_apps", lambda: self.installed),
            mock.patch.object(smartcare, "_last_change", lambda st: st.st_mtime),
            mock.patch.object(runner, "_recently_used", lambda entry, cutoff: entry.stat().st_mtime > cutoff),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, name, size=1000, age_days=60.0, content=None):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if content is not None else b"x" * size)
        stamp = time.time() - age_days * DAY
        os.utime(path, (stamp, stamp))
        return path

    def items(self, scan, category):
        return next(c for c in scan.categories if c.id == category).items

    def clean(self, scan, items):
        return careactions.clean_selected(scan, [item.id for item in items], confirm=True)

    # --- app rules ----------------------------------------------------------------

    def test_an_app_rule_keeps_its_minimum_age_and_its_open_program(self):
        row = next(r for r in coverage.load("app-caches.json")["apps"] if r["category"] == "app_caches" and r.get("min_age_days") and "*" not in r["paths"][0])
        place = "/".join([{"LOCALAPPDATA": "local", "APPDATA": "roaming", "USERPROFILE": "home"}[row["paths"][0].split("/")[0]], *row["paths"][0].split("/")[1:]])
        old, new = self.write(f"{place}/old", 700), self.write(f"{place}/new", 50, age_days=0)
        scan = smartcare.run_smart_scan()
        found = self.items(scan, "app_caches")
        self.assertEqual([(item.size_bytes, item.selected) for item in found], [(700, True)])
        self.clean(scan, found)
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())

    def test_driver_setup_folders_go_but_the_driver_store_is_out_of_reach(self):
        for rule in coverage.app_rules("driver_installers"):
            for root in rule.roots:
                self.assertNotIn("driverstore", " ".join(root).lower())
                self.assertNotIn("system32", " ".join(root).lower())
            self.assertGreaterEqual(rule.min_age_days, 14)

    def test_a_folder_with_an_update_waiting_is_left_alone(self):
        self.write("local/one-updater/installer.exe")
        self.write("local/two-updater/installer.exe")
        self.write("local/two-updater/pending/update.exe")
        self.assertEqual([Path(item.path).name for item in self.items(smartcare.run_smart_scan(), "app_updates")], ["one-updater"])

    # --- open apps ------------------------------------------------------------------

    def test_closing_an_app_offers_what_it_held_back(self):
        self.write("local/Google/Chrome/User Data/Default/Cache/data", 5000)
        self.running = {"chrome.exe"}
        scan = smartcare.run_smart_scan()
        item, = self.items(scan, "browser_cache")
        self.assertEqual((item.action, item.selected, item.blocked_by), ("manual", False, ["chrome.exe"]))
        self.assertEqual(scan.to_dict()["program_names"], {"chrome.exe": "Google Chrome"})
        self.assertEqual(self.clean(scan, [item])["moved_items"], 0)

        def close(names, confirm):
            self.running.clear()
            return {"ok": True, "closed": ["Google Chrome"], "still_open": []}

        with mock.patch.object(closeapps, "close", close):
            outcome = careactions.close_apps(scan, ["chrome.exe"], confirm=True)
        item, = self.items(scan, "browser_cache")
        self.assertEqual((item.action, item.selected, item.blocked_by), ("recycle", True, []))
        self.assertIn(item.id, [i["id"] for c in outcome["categories"] for i in c["items"]])
        self.assertEqual(self.clean(scan, [item])["moved_items"], 1)

    def test_an_app_that_stays_open_keeps_its_cache(self):
        self.write("local/Google/Chrome/User Data/Default/Cache/data", 5000)
        self.running = {"chrome.exe"}
        scan = smartcare.run_smart_scan()
        with mock.patch.object(closeapps, "close", lambda names, confirm: {"ok": True, "closed": [], "still_open": ["Google Chrome"]}):
            careactions.close_apps(scan, ["chrome.exe"], confirm=True)
        self.assertEqual(self.items(scan, "browser_cache")[0].blocked_by, ["chrome.exe"])

    def test_only_apps_from_the_scan_can_be_closed_and_only_after_a_yes(self):
        self.write("local/Google/Chrome/User Data/Default/Cache/data", 5000)
        self.running = {"chrome.exe"}
        scan = smartcare.run_smart_scan()
        with mock.patch.object(closeapps, "_ask_to_close", side_effect=AssertionError("nothing may be closed")):
            for programs in ([], ["explorer.exe"], ["msedge.exe"], ["chrome.exe", "lsass.exe"]):
                self.assertFalse(careactions.close_apps(scan, programs, confirm=True)["ok"], programs)
            self.assertFalse(careactions.close_apps(scan, ["chrome.exe"])["ok"])
            self.assertFalse(closeapps.close(["explorer.exe"], confirm=True)["ok"])

    def test_closing_never_ends_a_program_by_force(self):
        source = Path(closeapps.__file__).read_text(encoding="utf-8")
        for call in ("TerminateProcess", "taskkill", "EndTask", "WM_QUIT", "subprocess"):
            self.assertNotIn(call, source)

    # --- leftovers and shortcuts ------------------------------------------------------

    def remember(self, *names):
        localstore.write("known-apps.json", [{"name": name, "publisher": "", "location": ""} for name in names])

    def test_only_folders_of_apps_seen_before_and_gone_now_are_leftovers(self):
        for name in ("Acme Notes", "Portable Thing", "Still Here", "Temp Files"):
            self.write(f"roaming/{name}/settings.json")
        self.installed = [{"name": "Still Here", "publisher": "", "_location": ""}]
        self.assertEqual(self.items(smartcare.run_smart_scan(), "removed_apps"), [])  # first scan: nothing is known yet
        self.remember("Acme Notes", "Still Here")
        found = self.items(smartcare.run_smart_scan(), "removed_apps")
        self.assertEqual([(item.label, item.selected) for item in found], [("Acme Notes", False)])

    def test_no_app_is_called_gone_when_windows_lists_none(self):
        self.write("roaming/Acme Notes/settings.json")
        self.remember("Acme Notes")
        self.installed = []
        self.assertEqual(self.items(smartcare.run_smart_scan(), "removed_apps"), [])

    def test_a_leftover_is_kept_when_the_app_comes_back(self):
        kept = self.write("roaming/Acme Notes/settings.json")
        self.remember("Acme Notes")
        scan = smartcare.run_smart_scan()
        self.installed.append({"name": "Acme Notes", "publisher": "", "_location": ""})
        self.assertEqual(self.clean(scan, self.items(scan, "removed_apps"))["moved_items"], 0)
        self.assertTrue(kept.exists())

    def test_a_leftover_goes_to_the_recycle_bin(self):
        gone = self.write("roaming/Acme Notes/settings.json")
        self.remember("Acme Notes")
        scan = smartcare.run_smart_scan()
        self.assertEqual(self.clean(scan, self.items(scan, "removed_apps"))["moved_items"], 1)
        self.assertFalse(gone.parent.exists())

    def test_a_broken_shortcut_is_found_and_one_that_works_again_stays(self):
        program = self.base / "programs" / "game.exe"
        for name in ("One", "Two"):
            self.write(f"home/Desktop/{name}.lnk", content=shortcut(str(program)))
        with mock.patch.object(shortcuts, "_fixed_drive", lambda root: True):
            scan = smartcare.run_smart_scan()
            found = self.items(scan, "broken_shortcuts")
            self.assertEqual([(item.label, item.selected) for item in found], [("One", False), ("Two", False)])
            self.assertEqual(self.clean(scan, found[:1])["moved_items"], 1)
            self.write("programs/game.exe")
            self.assertEqual(self.clean(scan, found[1:])["moved_items"], 0)
        self.assertEqual([p.name for p in (self.base / "home/Desktop").iterdir()], ["Two.lnk"])

    # --- kept items ---------------------------------------------------------------------

    def test_a_kept_item_is_not_suggested_and_not_cleaned_on_any_route(self):
        cache = self.write("roaming/discord/Cache/data")
        scan = smartcare.run_smart_scan()
        item, = self.items(scan, "app_caches")
        self.assertTrue(careactions.keep_item(scan, item.id)["ok"])
        self.assertEqual(self.items(scan, "app_caches"), [])
        self.assertEqual(self.items(smartcare.run_smart_scan(), "app_caches"), [])
        folder = str(cache.parent)
        self.assertFalse(runner.safe_recycle_path(folder)[0])
        self.assertFalse(runner.safe_recycle_path(str(cache.parent.parent))[0], "a folder around it")
        self.assertFalse(runner.safe_recycle_path(str(cache))[0], "a file inside it")
        self.assertEqual(runner.recycle_files([(str(cache), 1000)])["moved"], [])
        self.assertEqual(runner.recycle_folder_contents(str(cache.parent.parent), min_age_seconds=0)["moved"], 0)
        self.assertEqual(runner.clean_path(folder, dry_run=False, running=set())["status"], "REJECTED_KEPT")
        self.assertTrue(cache.exists())

    def test_a_kept_item_can_be_released(self):
        cache = self.write("roaming/discord/Cache/data")
        kept, = keeplist.add(str(cache.parent))["items"]
        keeplist.add(str(cache.parent))
        self.assertEqual(len(keeplist.public()), 1)
        self.assertFalse(keeplist.release("unknown")["ok"])
        self.assertTrue(keeplist.release(kept["id"])["ok"])
        self.assertEqual(len(self.items(smartcare.run_smart_scan(), "app_caches")), 1)

    def test_history_and_cookies_cannot_be_kept_because_their_folder_holds_more(self):
        self.write("local/Google/Chrome/User Data/Default/History")
        scan = smartcare.run_smart_scan()
        item, = self.items(scan, "browser_history")
        self.assertFalse(careactions.keep_item(scan, item.id)["ok"])
        self.assertEqual(keeplist.paths(), [])

    # --- putting things back ----------------------------------------------------------------

    def test_a_cleanup_can_be_put_back(self):
        files = [self.write(f"roaming/{app}/Cache/data", 500, content=app.encode()) for app in ("discord", "Slack")]
        files.append(self.write("home/Downloads/setup.exe", age_days=90))
        scan = smartcare.run_smart_scan()
        outcome = self.clean(scan, [*self.items(scan, "app_caches"), *self.items(scan, "old_downloads")])
        self.assertEqual(outcome["moved_items"], 3)
        self.assertFalse(any(path.exists() for path in files))
        entry = history.summary()["entries"][0]
        self.assertTrue(entry["can_restore"])
        self.assertFalse(restore.restore(entry["id"])["ok"], "needs a yes")
        done = restore.restore(entry["id"], confirm=True)
        self.assertEqual((done["restored"], done["total"]), (3, 3))
        self.assertEqual(files[0].read_bytes(), b"discord")
        self.assertTrue(all(path.exists() for path in files))
        self.assertEqual(list(self.bin.iterdir()), [])
        self.assertFalse(any(e["can_restore"] for e in history.summary()["entries"]))
        self.assertFalse(restore.restore(entry["id"], confirm=True)["ok"], "only once")

    def cleaned(self, *names):
        for name in names:
            self.write(f"roaming/{name}/Cache/data", content=name.encode())
        scan = smartcare.run_smart_scan()
        self.clean(scan, self.items(scan, "app_caches"))
        return history.summary()["entries"][0]["id"]

    def test_putting_back_never_replaces_something_new(self):
        entry = self.cleaned("discord", "Slack")
        new = self.write("roaming/discord/Cache/data", content=b"new")
        done = restore.restore(entry, confirm=True)
        self.assertEqual((done["restored"], done["total"]), (1, 2))
        self.assertEqual(new.read_bytes(), b"new")
        self.assertTrue(history.summary()["entries"][1]["can_restore"], "the other one can still be tried")
        shutil.rmtree(new.parent)
        self.assertEqual(restore.restore(entry, confirm=True)["restored"], 1)
        self.assertEqual(new.read_bytes(), b"discord")

    def test_putting_back_ignores_older_items_from_the_same_place(self):
        path = self.base / "roaming" / "discord" / "Cache"
        (self.bin / "$ROLD").mkdir()
        (self.bin / "$IOLD").write_bytes(info_file(str(path), 5, time.time() - 5 * DAY))
        entry = self.cleaned("discord")
        self.assertEqual(restore.restore(entry, confirm=True)["restored"], 1)
        self.assertTrue((self.bin / "$ROLD").exists())
        self.assertEqual((path / "data").read_bytes(), b"discord")

    def test_what_left_the_recycle_bin_is_reported(self):
        entry = self.cleaned("discord")
        for item in self.bin.iterdir():
            shutil.rmtree(item) if item.is_dir() else item.unlink()
        done = restore.restore(entry, confirm=True)
        self.assertEqual((done["restored"], done["items"][0]["detail"]), (0, "No longer in the Recycle Bin."))
        self.assertFalse(history.summary()["entries"][0]["can_restore"])

    def test_quick_clean_can_be_put_back_too(self):
        old = self.write("local/CrashDumps/app.dmp")
        with mock.patch.object(quickclean, "query_recycle_bin", dict), mock.patch.object(runner, "running_process_names", set):
            row, = (r for r in quickclean.scan()["items"] if str(old.parent) in r["paths"])
            self.assertTrue(quickclean.clean([row["id"]], confirm=True)["ok"])
        self.assertFalse(old.exists())
        self.assertEqual(restore.restore(history.summary()["entries"][0]["id"], confirm=True)["restored"], 1)
        self.assertTrue(old.exists())

    def test_emptying_the_recycle_bin_ends_every_way_back(self):
        self.cleaned("discord")
        history.record("empty", "Emptied the Recycle Bin", freed_bytes=5)
        self.assertFalse(any(e["can_restore"] for e in history.summary()["entries"]))

    def test_an_empty_recycle_bin_ends_them_too_when_windows_emptied_it(self):
        entry = self.cleaned("discord")
        with mock.patch.object(webapp, "query_recycle_bin", lambda: {"ok": False}):
            self.assertTrue(self.ask("/api/history")[1]["entries"][0]["can_restore"], "unknown is not empty")
        with mock.patch.object(webapp, "query_recycle_bin", lambda: {"ok": True, "item_count": 0, "size_bytes": 0}):
            self.assertFalse(self.ask("/api/history")[1]["entries"][0]["can_restore"])
        self.assertIsNone(history.receipt(entry))

    def test_an_entry_id_cannot_name_another_file(self):
        secret = self.base / "secret.json"
        secret.write_text(json.dumps({"started": 0, "finished": 0, "items": []}), encoding="utf-8")
        for name in ("..\\secret", str(secret)[:-5], "", "../../secret"):
            self.assertIsNone(history.receipt(name), name)

    # --- the page's requests -----------------------------------------------------------------

    def ask(self, path, body=None, token=webapp.TOKEN):
        server = webapp.LocalThreadingHTTPServer(("127.0.0.1", 0), webapp.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}{path}", data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "X-ReconSpace-Token": token},
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return answer.status, json.load(answer)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.loads(error.read() or b"{}")

    def test_requests_for_the_new_actions(self):
        ask = self.ask
        cache = self.write("roaming/discord/Cache/data")
        scan = smartcare.run_smart_scan()
        item, = self.items(scan, "app_caches")
        with mock.patch.object(webapp.CARE, "result", scan):
            for path, body in (
                ("/api/care/keep", {"scan_id": "old", "id": item.id}), ("/api/care/keep", {"scan_id": scan.scan_id, "id": "no"}),
                ("/api/care/close-apps", {"scan_id": scan.scan_id, "programs": "chrome.exe", "confirm": True}),
                ("/api/care/close-apps", {"scan_id": scan.scan_id, "programs": ["explorer.exe"], "confirm": True}),
                ("/api/history/restore", {"id": "..\\x", "confirm": True}), ("/api/keep/release", {"id": "no"}),
            ):
                self.assertFalse(ask(path, body)[1].get("ok"), path)
            self.assertTrue(ask("/api/care/keep", {"scan_id": scan.scan_id, "id": item.id})[1]["ok"])
        kept, = ask("/api/keep")[1]["items"]
        self.assertEqual(kept["path"], str(cache.parent))
        self.assertTrue(ask("/api/keep/release", {"id": kept["id"]})[1]["ok"])
        entry = self.cleaned("discord")
        self.assertEqual(ask(f"/api/history/receipt?id={entry}")[1]["items"][0][0], str(cache.parent))
        self.assertEqual(ask("/api/history/receipt?id=nope")[0], 404)
        self.assertFalse(ask("/api/history/restore", {"id": entry})[1]["ok"], "needs a yes")
        self.assertTrue(ask("/api/history/restore", {"id": entry, "confirm": True})[1]["ok"])
        self.assertTrue(cache.exists())
        self.assertEqual(ask("/api/keep", token="wrong")[0], 403)


class FakeEntry:
    """A folder or file whose dates can all be chosen, which Windows does not allow for a real one."""

    def __init__(self, path, date, children=None):
        self.path, self.name, self.date, self.children = path, os.path.basename(path), date, children

    def is_dir(self, follow_symlinks=True):
        return self.children is not None

    def is_symlink(self):
        return False

    def stat(self, follow_symlinks=True):
        return mock.Mock(st_mtime=self.date, st_ctime=self.date, st_mode=0o40000 if self.is_dir() else 0o100000, st_file_attributes=0, st_reparse_tag=0)


class RecentFileTests(unittest.TestCase):
    def test_a_new_file_deep_inside_keeps_the_folder(self):
        def tree(date):
            path, entry = "top/a/b/c", FakeEntry("top/a/b/c/file", date)
            for _ in range(4):
                entry = FakeEntry(path, 100, [entry])
                path = os.path.dirname(path)
            return entry

        def used(entry):
            folders, waiting = {}, [entry]
            while waiting:
                one = waiting.pop()
                if one.is_dir():
                    folders[one.path] = one.children
                    waiting += one.children

            class Listing(list):
                __enter__ = lambda self: self  # noqa: E731
                __exit__ = lambda self, *_: None  # noqa: E731

            with mock.patch.object(runner.os, "scandir", lambda path: Listing(folders[path])):
                return runner._recently_used(entry, 500)

        self.assertTrue(used(tree(900)))
        self.assertFalse(used(tree(100)))
        with mock.patch.object(runner, "MAX_RECENCY_ENTRIES", 2):
            self.assertTrue(used(tree(100)), "too large to check, so it stays")


if __name__ == "__main__":
    unittest.main()
