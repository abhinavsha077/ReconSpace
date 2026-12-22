"""Startup manager, app removal, cleaning history and the AI provider requests."""

import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from reconspace import ai_advisor, apps, history, quickclean, startup
from reconspace.webapp import _html

WINDOWS = os.name == "nt"
if WINDOWS:
    import winreg


class HistoryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp(prefix="rs17-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.path = os.path.join(folder, "deep", "history.jsonl")
        patch = mock.patch.object(history, "_path", lambda: self.path)
        patch.start()
        self.addCleanup(patch.stop)

    def test_entries_are_newest_first_and_only_real_gains_are_totalled(self):
        history.record("clean", "Temporary files", moved_bytes=100)
        history.record("empty", "Recycle Bin emptied", freed_bytes=70)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write('{"time": 5, "tit')  # cut short by a power failure
        found = history.summary()
        self.assertEqual([e["title"] for e in found["entries"]], ["Recycle Bin emptied", "Temporary files"])
        self.assertEqual(found["freed_bytes"], 70)

    def test_a_full_disk_does_not_fail_the_cleanup(self):
        with mock.patch("builtins.open", side_effect=OSError("disk full")):
            history.record("clean", "x")
        self.assertEqual(history.entries(), [])

    def test_quick_clean_is_recorded_only_when_something_moved(self):
        folder = os.path.dirname(os.path.dirname(self.path))
        target = {"id": "a", "title": "Chrome cache", "paths": [folder]}
        for status, expected in (("FAILED", 0), ("SUCCESS_RECYCLED", 1)):
            outcome = {"actions": [{"path": folder, "status": status, "detail": "", "freed_bytes": 9}], "total_freed_bytes": 9}
            with mock.patch.object(quickclean, "_targets", return_value=[target]), \
                    mock.patch.object(quickclean, "execute_action_pipeline", return_value=outcome):
                quickclean.clean(["a"], confirm=True)
            self.assertEqual(len(history.entries()), expected)


class QuickCleanProgressTests(unittest.TestCase):
    def test_small_folders_show_before_a_huge_one_is_measured(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def measure(path):
            if path.endswith("huge"):
                release.wait(20)
            return (500 if path.endswith("huge") else 10), 1, ""

        targets = [
            {"id": name, "title": name, "group": "Apps", "description": "", "recommended": True, "paths": [f"C:\\x\\{name}"]}
            for name in ("huge", "small")
        ]
        with mock.patch.object(quickclean, "_targets", return_value=targets), mock.patch.object(quickclean, "measure_path", measure), \
                mock.patch.object(quickclean, "running_process_names", return_value=set()):
            first = quickclean.scan_progress()
            self.assertTrue(first["measuring"])
            self.assertEqual([(i["id"], i["size_bytes"], i["measuring"]) for i in first["items"]], [("small", 10, False), ("huge", 0, True)])
            release.set()
            second = quickclean.scan_progress(first["job"])
            self.assertEqual((second["job"], second["measuring"], second["recommended_bytes"]), (first["job"], False, 510))
            self.assertNotEqual(quickclean.scan_progress()["job"], first["job"])


@unittest.skipUnless(WINDOWS, "Windows registry")
class StartupTests(unittest.TestCase):
    NAME = "ReconSpaceSelfTest"

    def setUp(self):
        self.addCleanup(self._remove)
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, startup._RUN, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, self.NAME, 0, winreg.REG_SZ, '"C:\\does not exist\\selftest.exe" --x')

    def _remove(self):
        for path in (startup._RUN, startup._APPROVED + "\\Run"):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, self.NAME)
            except OSError:
                pass

    def _item(self):
        return next(i for i in startup.list_startup() if i["entry"] == self.NAME)

    def test_switching_off_and_on_keeps_the_entry(self):
        item = self._item()
        self.assertTrue(item["enabled"] and item["missing"])
        self.assertTrue(startup.set_startup(item["id"], False)["ok"])
        self.assertFalse(self._item()["enabled"])
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, startup._APPROVED + "\\Run") as key:
            data = winreg.QueryValueEx(key, self.NAME)[0]
        self.assertEqual((len(data), data[0]), (12, 3))
        self.assertNotEqual(data[4:], bytes(8))
        self.assertTrue(startup.set_startup(item["id"], True)["ok"])
        self.assertTrue(self._item()["enabled"])

    def test_unknown_and_locked_items_are_refused(self):
        self.assertFalse(startup.set_startup("nope", False)["ok"])
        with mock.patch.dict(startup._LOCKED, {self.NAME.lower(): "Needed."}):
            self.assertFalse(startup.set_startup(self._item()["id"], False)["ok"])
        self.assertTrue(self._item()["enabled"])

    def test_registry_details_never_reach_the_page(self):
        self.assertFalse([key for item in startup.public(startup.list_startup()) for key in item if key.startswith("_")])


class UninstallCommandTests(unittest.TestCase):
    def test_commands_are_split_the_way_windows_runs_them(self):
        folder = tempfile.mkdtemp(prefix="rs17 with space-")
        self.addCleanup(shutil.rmtree, folder, True)
        program = os.path.join(folder, "un install.exe")
        Path(program).touch()
        self.assertEqual(apps.split_uninstall_command(f'"{program}" /S'), (program, "/S"))
        self.assertEqual(apps.split_uninstall_command(f"{program} --remove all"), (program, "--remove all"))
        self.assertEqual(apps.split_uninstall_command("winget uninstall --id x"), ("winget", "uninstall --id x"))
        self.assertEqual(apps.split_uninstall_command(os.path.join(folder, "gone.exe")), ("", ""))

    def test_msi_repair_command_becomes_removal(self):
        guid = "{943F6D8C-08E2-4F54-8E3D-623E82DC6BF0}"
        for command in (f"MsiExec.exe /I{guid}", f"MsiExec.exe /X{guid}", f'"C:\\Windows\\System32\\msiexec.exe" /i {guid}'):
            self.assertEqual(apps.split_uninstall_command(command), ("msiexec.exe", f"/X{guid}"))

    def test_names_lose_versions_but_not_words(self):
        for raw, plain in (("Foo 2.1 (x64)", "foo"), ("LocalSend version 1.17.0", "localsend"), ("7-Zip 24.08 (x64)", "7-zip"), ("Java 8 Update 511", "java 8 update 511")):
            self.assertEqual(apps._plain(raw), plain)


@unittest.skipUnless(WINDOWS, "Windows registry")
class UninstallTests(unittest.TestCase):
    NAME = "ReconSpace Selftest App"
    KEY = apps._UNINSTALL + "\\ReconSpaceSelfTest"

    def setUp(self):
        self.sandbox = tempfile.mkdtemp(prefix="rs17-")
        self.addCleanup(shutil.rmtree, self.sandbox, True)
        self.addCleanup(self._unregister)
        self.addCleanup(apps._PENDING.clear)
        program = os.path.join(self.sandbox, "uninstall.exe")
        Path(program).touch()
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self.KEY, 0, winreg.KEY_SET_VALUE) as key:
            for name, value in (("DisplayName", self.NAME + " 1.0"), ("UninstallString", f'"{program}"'), ("Publisher", "Selftest")):
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        self.data = Path(self.sandbox, "local", self.NAME)
        self.data.mkdir(parents=True)
        (self.data / "settings.json").write_text("{}")
        self.near = Path(self.sandbox, "local", self.NAME + " Pro")
        self.near.mkdir()
        env = mock.patch.dict(os.environ, {"LOCALAPPDATA": os.path.join(self.sandbox, "local")})
        env.start()
        self.addCleanup(env.stop)

    def _unregister(self):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.KEY)
        except OSError:
            pass

    def _app(self):
        return next(a for a in apps.list_apps() if a["name"].startswith(self.NAME))

    def test_uninstall_then_leftovers(self):
        app = self._app()
        self.assertFalse(apps.uninstall(app["id"])["ok"])
        self.assertFalse(apps.leftovers(app["id"])["ok"])
        with mock.patch.object(apps, "_open_uninstaller", return_value=(True, "")) as opened:
            self.assertTrue(apps.uninstall(app["id"], confirm=True)["ok"])
        self.assertTrue(opened.call_args.args[0].endswith("uninstall.exe"))
        # Nothing is offered, or removed, while the app is still registered.
        self.assertTrue(apps.leftovers(app["id"])["installed"])
        self.assertFalse(apps.clean_leftovers(app["id"], confirm=True)["ok"])
        self._unregister()
        found = apps.leftovers(app["id"])
        self.assertEqual([os.path.normcase(f["path"]) for f in found["folders"]], [os.path.normcase(os.path.realpath(self.data))])
        self.assertFalse(apps.clean_leftovers(app["id"])["ok"])
        self.assertTrue(self.data.exists())
        self.assertTrue(apps.clean_leftovers(app["id"], confirm=True)["ok"])
        self.assertFalse(self.data.exists())
        self.assertTrue(self.near.exists())

    def test_shared_names_get_no_leftovers(self):
        app = self._app()
        for other in (self.NAME, self.NAME + " Launcher", "ReconSpace"):
            self.assertEqual(apps._data_folders(app, [{"name": other}]), [], other)
        self.assertEqual(len(apps._data_folders(app, [{"name": "Other"}])), 1)

    def test_a_declined_permission_request_is_reported(self):
        app = self._app()
        with mock.patch.object(apps, "_open_uninstaller", return_value=(False, "declined")):
            self.assertEqual(apps.uninstall(app["id"], confirm=True)["error"], "declined")
        self.assertFalse(apps.leftovers(app["id"])["ok"])

    def test_windows_parts_cannot_be_removed(self):
        locked = {"id": "x", "kind": "store", "name": "Store", "locked_reason": "Part of Windows.", "_package": "a"}
        with mock.patch.object(apps, "list_apps", return_value=[locked]), mock.patch("reconspace.windows_collectors.run_ai_cli_command") as run:
            self.assertFalse(apps.uninstall("x", confirm=True)["ok"])
            locked.update(locked_reason="", _package="a'; Remove-Item C:\\")
            self.assertFalse(apps.uninstall("x", confirm=True)["ok"])
            run.assert_not_called()


class AIRequestTests(unittest.TestCase):
    def _ask(self, provider, answer, **options):
        sent = {}

        def urlopen(request, timeout):
            sent.update(url=request.full_url, headers={k.lower(): v for k, v in request.header_items()}, body=json.loads(request.data))
            return io.BytesIO(json.dumps(answer).encode())

        with mock.patch("urllib.request.urlopen", urlopen):
            result = ai_advisor.query_ai_advisor({"stats": {}}, ai_advisor.AIProviderConfig(provider=provider, api_key="k3y", **options))
        return result, sent

    def test_claude_request_uses_fields_current_models_accept(self):
        text = json.dumps({"overall_score": 80, "summary_verdict": "Fine"})
        result, sent = self._ask("anthropic", {"stop_reason": "end_turn", "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text}]})
        self.assertTrue(result.ok)
        self.assertEqual(sent["body"]["model"], "claude-opus-5-5")
        self.assertNotIn("temperature", sent["body"])
        self.assertGreaterEqual(sent["body"]["max_tokens"], 16000)

    def test_claude_refusals_and_cut_off_answers_are_explained(self):
        for reason in ("refusal", "max_tokens"):
            result, _ = self._ask("anthropic", {"stop_reason": reason, "content": []})
            self.assertFalse(result.ok)
            self.assertIn("built-in review", result.error)

    def test_gemini_key_stays_out_of_the_address(self):
        _, sent = self._ask("gemini", {"candidates": [{"content": {"parts": [{"text": "{}"}]}}]})
        self.assertNotIn("k3y", sent["url"])
        self.assertEqual(sent["headers"]["x-goog-api-key"], "k3y")

    def test_changing_provider_forgets_the_other_providers_key(self):
        page = _html()
        handler = page[page.index("function onAIProviderChange("):]
        self.assertLess(handler.index("removeItem"), handler.index("setItem"))


if __name__ == "__main__":
    unittest.main()
