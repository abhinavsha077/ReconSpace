"""Regression tests for the 1.6 repair: each one fails on 1.5."""

import http.client
import io
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile
from importlib.resources import files
from pathlib import Path
from unittest import mock

from reconspace import debloat, maintenance, quickclean, runner
from reconspace.actions import (
    build_action_plan,
    compute_manifest_sha256,
    execute_action_plan,
    rollback_action_ledger,
)
from reconspace.actions import service_manager, system_tuning
from reconspace.actions.base import ActionPlanItem, ActionResult, ActionStatus, ActionType
from reconspace.actions.ledger import create_ledger
from reconspace.duplicates import find_duplicate_groups
from reconspace.models import ApplicationRecord
from reconspace.scanner import ScanConfig, scan_filesystem
from reconspace.storage_correlations import collect_app_installer_correlations, collect_archive_directory_correlations
from reconspace.webapp import TOKEN, Handler, LocalThreadingHTTPServer, _html

WINDOWS = os.name == "nt"
OLD = time.time() - 3 * 86400


def write(path: Path, data: bytes = b"x", old: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if old:
        os.utime(path, (OLD, OLD))
    return path


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="rs16-"))
        self.addCleanup(shutil.rmtree, self.root, True)


@unittest.skipUnless(WINDOWS, "Windows path rules")
class ProtectedPathTests(Sandbox):
    def test_app_data_roots_and_parents_of_protected_folders_are_refused(self):
        local, roaming, profile = (os.environ[k] for k in ("LOCALAPPDATA", "APPDATA", "USERPROFILE"))
        for path in (local, roaming, os.path.dirname(local), profile, os.path.join(local, "Packages"), os.path.join(local, "Microsoft"),
                     os.path.join(profile, ".ssh"), os.path.join(local, "Google", "Chrome", "User Data"),
                     os.path.join(local, "Google", "Chrome", "User Data", "Profile 3"), os.path.join(local, "ReconSpace", "ledgers")):
            self.assertTrue(runner.is_system_protected_path(path), path)
        self.assertFalse(runner.is_system_protected_path(os.path.join(local, "Google", "Chrome", "User Data", "Profile 3", "Cache")))

    def test_reconspace_cannot_delete_itself_or_a_folder_containing_it(self):
        package = os.path.dirname(runner.__file__)
        self.assertTrue(runner.is_system_protected_path(package))
        self.assertTrue(runner.is_system_protected_path(os.path.dirname(os.path.dirname(package))))

    def test_junctions_are_refused_directly_and_as_parents(self):
        target = self.root / "target"
        write(target / "keep.txt")
        link = self.root / "link"
        made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        if made.returncode:
            self.skipTest("cannot create junctions here")
        self.addCleanup(lambda: os.path.lexists(link) and os.rmdir(link))
        self.assertTrue(runner.is_system_protected_path(str(link)))
        self.assertEqual(runner.clean_path(str(link), dry_run=False)["status"], "REJECTED_PROTECTED_PATH")
        self.assertTrue((target / "keep.txt").exists())
        system = self.root / "system"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(system), os.environ["SystemRoot"]], capture_output=True)
        self.addCleanup(lambda: os.path.lexists(system) and os.rmdir(system))
        self.assertTrue(runner.is_system_protected_path(str(system / "System32")))

    def test_git_repositories_and_virtual_disks_are_left_alone(self):
        write(self.root / "repo" / ".git" / "HEAD")
        write(self.root / "data" / "deep" / "disk.vhdx")
        self.assertEqual(runner.clean_path(str(self.root / "repo"), dry_run=False)["status"], "REJECTED_PROTECTED_PATH")
        self.assertEqual(runner.clean_path(str(self.root / "data"), dry_run=False)["status"], "REJECTED_PROTECTED_PATH")
        self.assertTrue((self.root / "data" / "deep" / "disk.vhdx").exists())

    def test_nothing_is_deleted_when_windows_would_skip_the_recycle_bin(self):
        item = write(self.root / "file.bin", b"x" * 10)
        for limits in ((True, None), (False, 5)):
            with mock.patch.object(runner, "_recycle_bin_limits", return_value=limits):
                self.assertEqual(runner.clean_path(str(item), dry_run=False)["status"], "FAILED")
        self.assertTrue(item.exists())


class CleanupBehaviourTests(Sandbox):
    def test_cleanup_never_removes_every_copy_of_a_duplicate(self):
        a, b, c = (str(write(self.root / n / "same.bin")) for n in "abc")
        group = {"paths": [a, b, c], "recommended_keep": b}
        allowed, held = runner.protect_last_copies([a, b, c], [group])
        self.assertEqual(sorted(allowed), [a, c])
        self.assertEqual(held[0]["path"], b)
        # Selecting the folder that holds the only other copy must not slip through either.
        allowed, held = runner.protect_last_copies([a, str(self.root / "b")], [{"paths": [a, b]}])
        self.assertEqual(allowed, [str(self.root / "b")])
        self.assertEqual(runner.protect_last_copies([a, c], [group])[1], [])

    def test_duplicate_groups_name_the_copy_to_keep(self):
        first = write(self.root / "original.bin", b"d" * 4096, old=True)
        copy = write(self.root / "copy.bin", b"d" * 4096)
        groups, _ = find_duplicate_groups({4096: [str(copy), str(first)]})
        self.assertEqual(groups[0].recommended_keep, str(first))
        self.assertEqual(groups[0].recyclable_paths, [str(copy)])

    @unittest.skipUnless(WINDOWS, "Recycle Bin")
    def test_temp_is_emptied_but_kept_and_recent_files_stay(self):
        temp = self.root / "Temp"
        old = write(temp / "old.tmp", b"o" * 100)
        new = write(temp / "installer" / "new.tmp")
        with mock.patch.dict(os.environ, {"TEMP": str(temp), "TMP": str(temp)}):
            with mock.patch.object(runner, "_recently_used", lambda entry, cutoff: entry.name != "old.tmp"):
                outcome = runner.clean_path(str(temp), dry_run=False)
        self.assertEqual((outcome["status"], outcome["freed_bytes"]), ("SUCCESS_RECYCLED", 100))
        self.assertTrue(temp.is_dir() and new.exists())
        self.assertFalse(old.exists())

    def test_recent_files_count_as_in_use(self):
        write(self.root / "fresh.tmp")
        with os.scandir(self.root) as entries:
            self.assertTrue(runner._recently_used(next(entries), time.time() - 3600))

    def test_process_check_matches_whole_folder_names(self):
        running = {"code.exe", "chrome.exe"}
        self.assertEqual(runner.check_active_process_locks(r"T:\codebase\project\cache", running), [])
        self.assertEqual(runner.check_active_process_locks(r"C:\Users\x\AppData\Roaming\Code\Cache", running), ["code.exe"])

    def test_nested_selections_collapse_but_a_refused_parent_hides_nothing(self):
        parent, child = self.root / "cache", self.root / "cache" / "inner"
        write(child / "f")
        self.assertEqual(runner.drop_nested_paths([str(child), str(parent), str(parent)]), [str(parent)])
        refused = os.environ.get("SystemRoot", "/")
        self.assertIn(os.path.join(refused, "Temp"), runner.drop_nested_paths([refused, os.path.join(refused, "Temp")]))

    def test_emptying_the_recycle_bin_needs_confirmation(self):
        with mock.patch.object(runner, "query_recycle_bin") as query:
            self.assertFalse(runner.empty_recycle_bin()[0])
            self.assertFalse(runner.empty_recycle_bin(confirm=1)[0])  # type: ignore[arg-type]
        query.assert_not_called()


@unittest.skipUnless(WINDOWS, "Quick Clean targets Windows folders")
class QuickCleanTests(Sandbox):
    def setUp(self):
        super().setUp()
        self.local, self.roaming, self.temp = (self.root / n for n in ("AppData/Local", "AppData/Roaming", "Temp"))
        for folder in (self.local, self.roaming, self.temp):
            folder.mkdir(parents=True)
        env = {"LOCALAPPDATA": str(self.local), "APPDATA": str(self.roaming), "TEMP": str(self.temp), "TMP": str(self.temp)}
        for name in ("GRADLE_USER_HOME", "PIP_CACHE_DIR", "CARGO_HOME"):
            env[name] = str(self.root / "none")
        for patch in (mock.patch.dict(os.environ, env), mock.patch.object(quickclean, "running_process_names", return_value=set()),
                      mock.patch.object(runner, "running_process_names", return_value=set()),
                      mock.patch.object(quickclean, "managed_cleanup_dirs", return_value={})):
            patch.start()
            self.addCleanup(patch.stop)

    def test_finds_every_browser_profile_and_cleans_only_what_was_chosen(self):
        chrome = self.local / "Google" / "Chrome" / "User Data"
        cached = [write(chrome / name / "Cache" / "data", b"c" * 500) for name in ("Default", "Profile 7")]
        login = write(chrome / "Default" / "Login Data")
        discord = write(self.roaming / "discord" / "Cache" / "data", b"d" * 300)

        items = {item["id"]: item for item in quickclean.scan()["items"]}
        self.assertEqual(items["cache-google-chrome"]["size_bytes"], 1000)
        self.assertTrue(items["cache-google-chrome"]["recommended"])

        self.assertFalse(quickclean.clean(["cache-google-chrome"])["ok"])
        self.assertTrue(cached[0].exists())
        self.assertFalse(quickclean.clean(["no-such-item"], confirm=True)["ok"])

        result = quickclean.clean(["cache-google-chrome"], confirm=True)
        self.assertEqual((result["ok"], result["cleaned"], result["moved_bytes"]), (True, 2, 1000))
        self.assertFalse(any(path.exists() for path in cached))
        self.assertTrue(login.exists() and discord.exists())

    def test_open_apps_are_reported_and_skipped(self):
        data = write(self.roaming / "discord" / "Cache" / "data")
        for module in (quickclean, runner):
            module.running_process_names.return_value = {"discord.exe"}
        item = quickclean.scan()["items"][0]
        self.assertEqual((item["close_first"], item["available"]), (["discord.exe"], False))
        self.assertEqual(quickclean.clean([item["id"]], confirm=True)["cleaned"], 0)
        self.assertTrue(data.exists())


class ActionPlanTests(Sandbox):
    def test_changes_need_confirmation_and_an_empty_selection_changes_nothing(self):
        plan = build_action_plan()
        with mock.patch("reconspace.actions._run_item") as run:
            unconfirmed = execute_action_plan(plan, dry_run=False, confirm=False, approved_ids=["DEBLOAT-ADS"])
            empty = execute_action_plan(plan, dry_run=False, confirm=True, approved_ids=[])
        run.assert_not_called()
        self.assertIn("confirmation", unconfirmed["error"])
        self.assertFalse(empty["success"])

    def test_an_edited_plan_cannot_write_something_else(self):
        plan = build_action_plan()
        item = next(i for i in plan["items"] if i["id"] == "DEBLOAT-ADS")
        item["target"] = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil"
        plan["manifest_sha256"] = compute_manifest_sha256(plan["items"])
        with mock.patch("reconspace.actions._run_item") as run:
            result = execute_action_plan(plan, dry_run=True, approved_ids=["DEBLOAT-ADS"])
        run.assert_not_called()
        self.assertEqual(result["actions"][0]["status"], "REJECTED_SAFETY_POLICY")

    def test_standard_users_can_apply_what_needs_no_admin(self):
        applied = ActionResult("x", ActionStatus.SUCCESS, "t", previous_state={"value": 1, "type": "REG_DWORD"})
        with mock.patch("reconspace.actions.is_user_admin", return_value=False), \
                mock.patch("reconspace.actions.safety.is_user_admin", return_value=False), \
                mock.patch("reconspace.actions._run_item", return_value=applied) as run:
            result = execute_action_plan(
                build_action_plan(), dry_run=False, confirm=True, approved_ids=["DEBLOAT-ADS", "DEBLOAT-RECALL"],
                create_restore_point=False, storage_dir=self.root,
            )
        self.assertEqual(run.call_count, 1)
        statuses = {a["item_id"]: a["status"] for a in result["actions"]}
        self.assertEqual(statuses["DEBLOAT-RECALL"], "SKIPPED_NEEDS_ADMIN")

    def test_undo_is_saved_before_the_next_change_runs(self):
        seen = []

        def run(item, dry_run):
            seen.append(len(list(self.root.glob("*.json"))))
            return ActionResult(item.id, ActionStatus.SUCCESS, item.target, previous_state={"value": 1, "type": "REG_DWORD"})

        with mock.patch("reconspace.actions.is_user_admin", return_value=True), \
                mock.patch("reconspace.actions.safety.is_user_admin", return_value=True), \
                mock.patch("reconspace.actions._run_item", side_effect=run):
            execute_action_plan(
                build_action_plan(), dry_run=False, confirm=True, approved_ids=["DEBLOAT-ADS", "DEBLOAT-MENU-DELAY"],
                create_restore_point=False, storage_dir=self.root,
            )
        self.assertEqual(sorted(seen), [0, 1])

    def test_rollback_refuses_paths_unsigned_ledgers_and_foreign_targets(self):
        self.assertIn("Invalid", rollback_action_ledger(r"..\..\evil", storage_dir=self.root)["error"])
        ledger = create_ledger("t", storage_dir=self.root)
        ledger.record_action(
            ActionResult("x", ActionStatus.SUCCESS, r"HKCU\Software\Foreign\Value", previous_state={"value": 1, "type": "REG_DWORD"}),
            ActionType.REGISTRY_SET,
        )
        path = ledger.save()
        with mock.patch("reconspace.actions.rollback_registry_action") as undo:
            result = rollback_action_ledger(ledger.ledger_id, storage_dir=self.root)
            self.assertFalse(result["success"])
            self.assertEqual(result["total_rolled_back"], 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            data["signature"] = ""
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertIn("signature", rollback_action_ledger(ledger.ledger_id, storage_dir=self.root)["error"])
        undo.assert_not_called()

    def test_services_are_never_made_to_start_more(self):
        item = ActionPlanItem("s", ActionType.SERVICE_CONFIG, "", "", "", "RemoteRegistry", {"startup_type": "Manual"})
        for current in (service_manager.ServiceStartupType.DISABLED, service_manager.ServiceStartupType.UNKNOWN):
            with mock.patch.object(service_manager, "get_service_startup", return_value=current), \
                    mock.patch.object(service_manager, "_set_service_startup_native") as change:
                self.assertEqual(service_manager.configure_service_startup(item).status, ActionStatus.SKIPPED_ALREADY_CONFIGURED)
            change.assert_not_called()

    def test_pagefile_change_is_blocked_when_it_could_fill_the_drive(self):
        usage = mock.Mock(free=9 * 1024**3)
        with mock.patch.object(system_tuning, "read_registry_state", return_value={"value": ["?:\\pagefile.sys"]}), \
                mock.patch.object(system_tuning.shutil, "disk_usage", return_value=usage):
            self.assertIn("could fill", system_tuning.pagefile_blocker(r"C:\pagefile.sys 4096 24576", "C:"))
        with mock.patch.object(system_tuning, "read_registry_state", return_value={"value": [r"D:\pagefile.sys 0 0"]}):
            self.assertIn("another drive", system_tuning.pagefile_blocker(r"C:\pagefile.sys 4096 24576", "C:"))


@unittest.skipUnless(WINDOWS, "registry")
class RegistryRoundTripTests(unittest.TestCase):
    KEY = r"Software\ReconSpaceUnitTest"

    def setUp(self):
        import winreg
        self.winreg = winreg
        self.addCleanup(self._remove)

    def _remove(self):
        for key in (self.KEY + r"\Inproc", self.KEY):
            try:
                self.winreg.DeleteKey(self.winreg.HKEY_CURRENT_USER, key)
            except OSError:
                pass

    def test_default_value_is_really_the_default_and_undo_removes_it(self):
        target = rf"HKCU\{self.KEY}\Inproc\(Default)"
        item = ActionPlanItem("x", ActionType.REGISTRY_SET, "", "", "", target, {"value": "", "type": "REG_SZ"})
        done = system_tuning.execute_registry_action(item)
        self.assertEqual(done.status, ActionStatus.SUCCESS)
        with self.winreg.OpenKey(self.winreg.HKEY_CURRENT_USER, self.KEY + r"\Inproc") as key:
            self.assertEqual(self.winreg.QueryValueEx(key, ""), ("", self.winreg.REG_SZ))
        system_tuning.rollback_registry_action({"target": target, "restore_state": done.previous_state})
        with self.assertRaises(FileNotFoundError):
            self.winreg.OpenKey(self.winreg.HKEY_CURRENT_USER, self.KEY + r"\Inproc")

    def test_undo_keeps_the_original_value_type(self):
        target = rf"HKCU\{self.KEY}\Blob"
        for kind, value in ((self.winreg.REG_BINARY, b"\x01\x02"), (self.winreg.REG_EXPAND_SZ, "%TEMP%"), (self.winreg.REG_QWORD, 2**40)):
            with self.winreg.CreateKey(self.winreg.HKEY_CURRENT_USER, self.KEY) as key:
                self.winreg.SetValueEx(key, "Blob", 0, kind, value)
            item = ActionPlanItem("x", ActionType.REGISTRY_SET, "", "", "", target, {"value": 0, "type": "REG_DWORD"})
            previous = json.loads(json.dumps(system_tuning.execute_registry_action(item).previous_state))
            system_tuning.rollback_registry_action({"target": target, "restore_state": previous})
            with self.winreg.OpenKey(self.winreg.HKEY_CURRENT_USER, self.KEY) as key:
                self.assertEqual(self.winreg.QueryValueEx(key, "Blob"), (value, kind))

    def test_debloat_undo_restores_what_was_there(self):
        tweak = {"id": "unit_test", "title": "t", "keys": [
            {"hive": "HKCU", "path": self.KEY, "name": name, "type": "REG_DWORD", "stripped_value": 0, "default_value": 1} for name in ("Had", "Absent")
        ]}
        with self.winreg.CreateKey(self.winreg.HKEY_CURRENT_USER, self.KEY) as key:
            self.winreg.SetValueEx(key, "Had", 0, self.winreg.REG_DWORD, 7)

        def values():
            return [debloat._read_reg_value("HKCU", self.KEY, name) for name in ("Had", "Absent")]

        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"LOCALAPPDATA": folder}), \
                mock.patch.object(debloat, "DEBLOAT_TWEAKS", [tweak]):
            self.assertTrue(debloat.apply_debloat_tweak("unit_test", True)[0])
            self.assertEqual(values(), [0, 0])
            backup = next(Path(folder).rglob("*.reg")).read_bytes()
            self.assertNotIn(b"\r\r\n", backup)
            self.assertTrue(debloat.apply_debloat_tweak("unit_test", False)[0])
            self.assertEqual(values(), [7, None])


class MaintenanceTests(unittest.TestCase):
    def test_tasks_never_claim_success_without_doing_anything(self):
        with mock.patch.object(maintenance, "_is_admin", return_value=False):
            for task in ("restart_search", "optimize_disk"):
                ok, message = maintenance.run_maintenance_task(task)
                self.assertFalse(ok)
                self.assertTrue("administrator" in message or "hard disk" in message or "Windows only" in message, message)

    def test_component_cleanup_recipe_keeps_updates_removable(self):
        commands = " ".join(r["command"] for r in maintenance.get_maintenance_recipes()).lower()
        self.assertNotIn("resetbase", commands)


class ScannerTests(Sandbox):
    def test_counts_sizes_and_exclusions(self):
        for index in range(40):
            write(self.root / f"d{index % 7}" / f"s{index}" / f"f{index}.LOG", b"z" * index)
        write(self.root / "skip" / "big.bin", b"z" * 9999)
        inventory = scan_filesystem(ScanConfig(root=str(self.root), excluded_paths=(str(self.root / "skip"),)))
        root = inventory.stats.root
        self.assertEqual((inventory.stats.files_seen, inventory.directory_file_counts[root]), (40, 40))
        self.assertEqual(inventory.directory_sizes[root], sum(range(40)))
        self.assertEqual(inventory.extension_summary[0].extension, ".log")
        self.assertEqual(len(inventory.excluded_paths), 1)

    def test_hard_links_are_detected(self):
        original = write(self.root / "a.bin", b"h" * 5000)
        os.link(original, self.root / "b.bin")
        inventory = scan_filesystem(ScanConfig(root=str(self.root)))
        self.assertEqual({row.link_count for row in inventory.top_files}, {2})
        self.assertEqual(inventory.stats.hardlink_aliases_seen, 1)

    def test_name_matching_ignores_coincidences(self):
        megabyte = b"0" * (1024 * 1024)
        (self.root / "in").mkdir()
        write(self.root / "main.zip", megabyte * 6)
        write(self.root / "toolkit-desktop-x64.exe", megabyte * 11)
        apps = [ApplicationRecord(name="Some Desktop Player", version="1", publisher="", install_location="")]
        self.assertEqual(collect_archive_directory_correlations(str(self.root)).data["correlations"], [])
        self.assertEqual(collect_app_installer_correlations(apps, str(self.root)).data["matches"], [])


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def call(self, method, path, body=None, host=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=30)
        headers = {"X-ReconSpace-Token": TOKEN}
        if host:
            headers["Host"] = host
        try:
            connection.request(method, path, None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_other_host_names_are_refused(self):
        self.assertEqual(self.call("GET", "/api/status", host="evil.example")[0], 403)
        self.assertEqual(self.call("GET", "/api/status")[0], 200)

    def test_changing_routes_refuse_without_confirmation(self):
        for path, body in (
            ("/api/execute-cleanup", {"paths": []}), ("/api/quick-clean/run", {"ids": ["temp"]}), ("/api/recycle-bin/empty", {}),
            ("/api/actions/apply", {"approved_ids": ["DEBLOAT-ADS"], "dry_run": False}),
            ("/api/quick-clean/run", {"ids": ["temp"], "confirm": "true"}),
        ):
            status, payload = self.call("POST", path, body)
            self.assertEqual(status, 400, path)
            self.assertIn("confirm", payload.decode().lower(), path)

    def test_intune_export_downloads_a_valid_package(self):
        status, payload = self.call("GET", "/api/actions/export-intune")
        self.assertEqual(status, 200)
        with zipfile.ZipFile(io.BytesIO(payload)) as package:
            script = package.read("Remediation.ps1").decode()
        self.assertIn(r"'?:\pagefile.sys'", script)

    def test_optimizer_plan_has_what_the_page_shows(self):
        plan = json.loads(self.call("GET", "/api/actions/plan")[1])
        self.assertIn("ram_gb", plan["hardware_profile"])
        self.assertIsInstance(plan["is_admin"], bool)
        for item in plan["items"]:
            self.assertLessEqual({"current", "already_applied", "recommended", "blocked_reason"}, set(item))


class PageTests(unittest.TestCase):
    def test_every_request_uses_the_real_session_token(self):
        page = _html()
        for dead in ("SESSION_TOKEN", "window.TOKEN", "X-Session-Token", "waste_bytes", "wasted_bytes"):
            self.assertNotIn(dead, page)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_review_screen_keeps_one_duplicate_and_never_recycles_apps(self):
        script = files("reconspace").joinpath("assets", "care-flow.js").read_text(encoding="utf-8")
        script = script.replace("return {enterPage,", "return {testing:{rows,canClean,cleanTargets},enterPage,")
        program = r"""
const assert=require('node:assert/strict');
let REPORT={findings:[{title:'Docker',path:'Docker daemon storage',disposition:'manual_review'}],
 duplicates:[{paths:['C:\\a\\1.iso','C:\\b\\1.iso','C:\\c\\1.iso'],recommended_keep:'C:\\b\\1.iso',recyclable_paths:['C:\\a\\1.iso','C:\\c\\1.iso']},
             {paths:['C:\\a\\2.iso','C:\\b\\2.iso']}],
 applications:[{name:'App',install_location:'C:\\Program Files\\App'}],startup:[{name:'S',command:'C:\\s.exe',path:'C:\\s.exe'}],
 top_directories:[{path:'C:\\data'}],top_files:[{path:'C:\\data\\big.iso'}]};
""" + script + r"""
const t=CareFlow.testing,first=(m,c)=>t.rows(m,c)[0];
assert.deepEqual(t.cleanTargets(t.rows('clutter','duplicates')[0]),['C:\\a\\1.iso','C:\\c\\1.iso']);
assert.deepEqual(t.cleanTargets(t.rows('clutter','duplicates')[1]),['C:\\b\\2.iso']);
assert.equal(t.canClean(first('clutter','files')),true);
for(const [m,c] of [['applications','apps'],['performance','startup'],['clutter','folders'],['cleanup','manual']])assert.equal(t.canClean(first(m,c)),false,c);
"""
        done = subprocess.run([shutil.which("node"), "-e", program], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
