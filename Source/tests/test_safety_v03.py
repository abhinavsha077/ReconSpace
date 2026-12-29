import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "reconspace"
CORE = [
    "scanner.py", "duplicates.py", "engine.py", "classify.py", "insights.py",
    "system_insights.py", "windows_collectors.py", "commandline.py", "doctor.py",
    "webapp.py", "models.py", "reclaim.py", "compare.py",
]

# These APIs would be strong evidence of destructive behavior in the audit engine.
BANNED_CALL_SUFFIXES = {
    "remove", "unlink", "rmdir", "removedirs", "rename", "truncate",
    "chmod", "chown", "rmtree", "move", "copytree", "makedirs",
    "DeleteKey", "DeleteValue", "SetValue", "SetValueEx", "CreateKey", "CreateKeyEx",
}

# Query commands containing words like Cleanup-Image are permitted only in the
# explicitly allowlisted query forms below. Mutating command fragments are banned.
BANNED_COMMAND_FRAGMENTS = [
    "docker system prune", "docker image prune", "docker volume prune", "docker container prune",
    "wsl --unregister", "remove-item", "clear-content", "del /", "rd /", "rmdir /",
    "uninstall-package", "remove-appxpackage", "disable-windowsoptionalfeature",
    "/startcomponentcleanup", "/resetbase", "vssadmin delete", "wmic shadowcopy delete",
    "schtasks /delete", "sc.exe delete", "stop-service", "set-service", "disable-scheduledtask",
    "powercfg /hibernate off", "compact /c", "diskpart",
]

# Every route that can change the PC. Adding one here is a deliberate decision: it must go
# through Handler._change (one at a time) and refuse to act without confirm=true.
CHANGING_ROUTES = {
    "/api/execute-cleanup", "/api/action/apply", "/api/action/execute", "/api/quick-clean/run", "/api/care/clean", "/api/recycle-bin/empty",
    "/api/actions/apply", "/api/actions/execute", "/api/actions/rollback", "/api/debloat/toggle",
    "/api/startup/toggle", "/api/apps/uninstall", "/api/apps/leftovers/clean",
    "/api/care/close-apps", "/api/care/keep", "/api/keep/release", "/api/history/restore",
}
CHANGE_WORDS = ("delete", "cleanup", "uninstall", "prune", "remove", "execute", "empty", "apply", "rollback", "toggle", "run", "clean", "close", "keep", "release", "restore")


def server_routes() -> set[str]:
    source = (ROOT / "webapp.py").read_text(encoding="utf-8")
    server = source[:source.index("def _html(")] + source[source.index("class Handler("):]
    return {route for route in re.findall(r'"(/api/[a-z/-]+)"', server)}


class SafetyTests(unittest.TestCase):
    def test_core_has_no_destructive_python_calls(self):
        hits = []
        for name in CORE:
            path = ROOT / name
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    if isinstance(fn, ast.Name):
                        call = fn.id
                    elif isinstance(fn, ast.Attribute):
                        call = fn.attr
                    else:
                        continue
                    if call in BANNED_CALL_SUFFIXES:
                        hits.append(f"{name}:{getattr(node,'lineno','?')}:{call}")
        self.assertEqual(hits, [], "destructive-looking Python calls found: " + ", ".join(hits))

    def test_no_banned_mutating_command_fragments(self):
        hits = []
        for name in CORE:
            text = (ROOT / name).read_text(encoding="utf-8").casefold()
            for fragment in BANNED_COMMAND_FRAGMENTS:
                if fragment.casefold() in text:
                    hits.append(f"{name}:{fragment}")
        self.assertEqual(hits, [], "mutating command fragments found: " + ", ".join(hits))

    def test_subprocess_is_centralized_and_shell_false(self):
        subprocess_users = []
        for path in ROOT.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            if "subprocess.run" in text:
                subprocess_users.append(path.name)
        self.assertEqual(subprocess_users, ["windows_collectors.py"])
        text = (ROOT / "windows_collectors.py").read_text(encoding="utf-8")
        self.assertIn("shell=False", text)

    def test_only_listed_routes_can_change_the_pc(self):
        # The keep list is ReconSpace's own file. It changes no other file and needs no confirmation.
        suspicious = {route for route in server_routes() if any(word in route for word in CHANGE_WORDS)}
        # Maintenance tasks (flush DNS, trim memory) delete nothing and need no confirmation;
        # /api/quick-clean only measures.
        self.assertEqual(suspicious - {"/api/maintenance/run", "/api/quick-clean", "/api/keep"}, CHANGING_ROUTES)

    def test_changing_routes_run_through_the_shared_guard(self):
        server = (ROOT / "webapp.py").read_text(encoding="utf-8")
        server = server[server.index("    def do_POST("):]
        for route in CHANGING_ROUTES - {"/api/execute-cleanup"}:
            branch = server[server.index(f'"{route}"'):]
            branch = branch[:branch.index("            return\n")]
            self.assertIn("self._change(", branch, route)

    def test_windows_inventory_command_allowlist_is_query_only(self):
        text = (ROOT / "windows_collectors.py").read_text(encoding="utf-8").casefold()
        # These query forms are deliberately present and should remain recognizable.
        self.assertIn('/analyzecomponentstore', text)
        self.assertIn('"system", "df"', text)
        self.assertIn('"usn", "queryjournal"', text)
        self.assertIn('"list", "shadowstorage"', text)
        self.assertNotIn('/startcomponentcleanup', text)
        self.assertNotIn('"system", "prune"', text)


if __name__ == "__main__":
    unittest.main()
