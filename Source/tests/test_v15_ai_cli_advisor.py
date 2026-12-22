from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from reconspace.ai_advisor import (
    CLI_PROVIDERS,
    AIProviderConfig,
    AIRecommendation,
    AIReviewResult,
    ai_review_to_json,
    detect_available_clis,
    find_cli_executable,
    query_ai_advisor,
    query_cli_advisor,
    _extract_json_object,
    _parse_markdown_ai_response,
)
from reconspace.cli import _main
from tests.test_v11_ai_advisor import sample_report


class AICLIDetectionAndResolutionTests(unittest.TestCase):
    def test_cli_providers_set(self):
        self.assertIn("codex", CLI_PROVIDERS)
        self.assertIn("antigravity", CLI_PROVIDERS)
        self.assertIn("ags", CLI_PROVIDERS)
        self.assertIn("gemini_cli", CLI_PROVIDERS)
        self.assertIn("claude_cli", CLI_PROVIDERS)
        self.assertIn("custom_cli", CLI_PROVIDERS)

    def test_ai_provider_config_cli_methods(self):
        cfg_codex = AIProviderConfig(provider="codex")
        self.assertTrue(cfg_codex.is_cli_provider())
        self.assertEqual(cfg_codex.resolve_model(), "codex-cli-agent")

        cfg_ag = AIProviderConfig(provider="antigravity")
        self.assertTrue(cfg_ag.is_cli_provider())
        self.assertEqual(cfg_ag.resolve_model(), "antigravity-agent")

        cfg_ags = AIProviderConfig(provider="ags")
        self.assertTrue(cfg_ags.is_cli_provider())
        self.assertEqual(cfg_ags.resolve_model(), "antigravity-agent")

        cfg_gemini = AIProviderConfig(provider="gemini-cli", model="gemini-2.0")
        self.assertTrue(cfg_gemini.is_cli_provider())
        self.assertEqual(cfg_gemini.resolve_model(), "gemini-2.0")

        cfg_custom = AIProviderConfig(provider="custom_cli", cli_command="my-cli.exe", cli_args="--exec")
        self.assertTrue(cfg_custom.is_cli_provider())
        self.assertEqual(cfg_custom.resolve_model(), "custom-cli-agent")

    def test_detect_available_clis_structure(self):
        clis = detect_available_clis()
        self.assertIsInstance(clis, list)
        self.assertGreaterEqual(len(clis), 4)
        ids = [c["id"] for c in clis]
        self.assertIn("antigravity", ids)
        self.assertIn("codex", ids)
        self.assertIn("gemini_cli", ids)
        for c in clis:
            self.assertIn("name", c)
            self.assertIn("available", c)
            self.assertIn("path", c)
            self.assertIn("description", c)
            self.assertIsInstance(c["available"], bool)

    def test_find_cli_executable_custom_command(self):
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            tf.write(b"mock binary")
            temp_path = tf.name

        try:
            found = find_cli_executable("custom_cli", custom_command=temp_path)
            self.assertEqual(os.path.normcase(found), os.path.normcase(temp_path))
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    @patch("shutil.which")
    def test_find_cli_executable_mocked_which(self, mock_which):
        mock_which.side_effect = lambda cmd: "C:\\MockTools\\" + cmd if "codex" in cmd else None
        found = find_cli_executable("codex")
        self.assertIsNotNone(found)
        self.assertIn("codex", found)


class AICLIExecutionAndParsingTests(unittest.TestCase):
    def test_extract_json_object_clean(self):
        raw = '```json\n{"overall_score": 92, "summary_verdict": "All systems operational"}\n```'
        extracted = _extract_json_object(raw)
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted["overall_score"], 92)

    def test_extract_json_object_surrounded_by_text(self):
        raw = 'Here is the analysis:\n{"overall_score": 85, "critical_actions": []}\nHope that helps!'
        extracted = _extract_json_object(raw)
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted["overall_score"], 85)

    def test_parse_markdown_ai_response_structured_sections(self):
        markdown_text = """# ReconSpace Audit Advisory
Health Score: 88/100

## Executive Summary
> Host storage and posture review complete with 2 actionable findings.

## Critical Actions
- Defender real-time monitoring should remain active at all times.

## Quick Wins
- Purge crash dumps storage to reclaim 500MB.

## Safety Warnings
- Never delete node_modules or Python virtual environments in dev workspaces.

## Explainers
- Windows hiberfil reduced mode frees kernel ram allocation.
"""
        res = _parse_markdown_ai_response(
            markdown_text,
            provider="antigravity",
            model="antigravity-agent",
            sanitization_summary={"redacted": True},
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.overall_score, 88)
        self.assertIn("Host storage and posture review complete", res.summary_verdict)
        self.assertGreater(len(res.recommendations), 0)
        self.assertEqual(res.provider, "antigravity")

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_codex_mock_json(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\codex.exe"
        expected_json = {
            "overall_score": 90,
            "summary_verdict": "Codex CLI agent evaluated Windows storage successfully.",
            "critical_actions": [
                {
                    "id": "AIR-C01",
                    "title": "Enable Defender Real-Time Scanning",
                    "impact_reclaim_bytes": 0,
                    "safety_rating": "high_safety",
                    "summary": "Activate real-time protection",
                    "technical_detail": "Get-MpComputerStatus indicated disabled",
                    "suggested_action": "Set-MpPreference -DisableRealtimeMonitoring $false",
                    "affected_paths": [],
                }
            ],
            "quick_wins": [
                {
                    "id": "AIR-Q01",
                    "title": "Clear Delivery Optimization Cache",
                    "impact_reclaim_bytes": 2000000000,
                    "safety_rating": "high_safety",
                    "summary": "Clear safe P2P update cache",
                    "technical_detail": "Cached chunks safe to remove",
                    "suggested_action": "Delete-DeliveryOptimizationCache",
                    "affected_paths": [],
                }
            ],
            "safety_warnings": [],
            "explainers": [],
        }

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps(expected_json)
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="codex")
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "codex")
        self.assertEqual(result.overall_score, 90)
        self.assertEqual(len(result.critical_actions), 1)
        self.assertEqual(len(result.quick_wins), 1)
        self.assertEqual(result.total_potential_reclaim_bytes, 2000000000)

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_antigravity_mock(self, mock_find, mock_run):
        mock_find.return_value = "T:\\Soft Installed\\Antigravity\\bin\\antigravity.cmd"
        expected_json = {
            "overall_score": 94,
            "summary_verdict": "Antigravity AGS analysis verified system health.",
            "critical_actions": [],
            "quick_wins": [],
            "safety_warnings": [],
            "explainers": [],
        }

        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps(expected_json)
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="antigravity")
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "antigravity")
        self.assertEqual(result.overall_score, 94)

    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_executable_not_found_fallback(self, mock_find):
        mock_find.return_value = None
        rep = sample_report()
        cfg = AIProviderConfig(provider="codex", fallback_to_heuristic=True)
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "heuristic")
        self.assertIn("note", result.sanitization_summary)
        self.assertIn("was not found", result.sanitization_summary["note"])

    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_executable_not_found_no_fallback(self, mock_find):
        mock_find.return_value = None
        rep = sample_report()
        cfg = AIProviderConfig(provider="codex", fallback_to_heuristic=False)
        result = query_ai_advisor(rep, config=cfg)

        self.assertFalse(result.ok)
        self.assertIn("CLI executable not found", result.error)

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_process_error_fallback(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\codex.exe"
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = ""
        mock_proc.stderr = "Authentication required. Please login."
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="codex", fallback_to_heuristic=True)
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "heuristic")
        self.assertIn("note", result.sanitization_summary)
        self.assertIn("Authentication required", result.sanitization_summary["note"])

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_nonzero_exit_with_stdout_error_no_fallback(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\codex.exe"
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = "Error: Please authenticate with codex login before continuing."
        mock_proc.stderr = "OpenAI Codex v0.153.4\n--------\nworkdir: T:\\test\n"
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="codex", fallback_to_heuristic=False)
        result = query_ai_advisor(rep, config=cfg)

        self.assertFalse(result.ok)
        self.assertEqual(result.overall_score, 0)
        self.assertIn("Error: Please authenticate with codex login", result.error)

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_nonzero_exit_with_stdout_error_with_fallback(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\codex.exe"
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = "Error: please authenticate with codex login."
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="codex", fallback_to_heuristic=True)
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "heuristic")
        self.assertIn("note", result.sanitization_summary)
        self.assertIn("please authenticate", result.sanitization_summary["note"])

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_launcher_noise_fallback(self, mock_find, mock_run):
        mock_find.return_value = "T:\\Soft Installed\\Antigravity\\bin\\antigravity.cmd"
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "Reading from stdin via: C:\\Users\\user\\AppData\\Local\\Temp\\code-stdin-t6K"
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="antigravity", fallback_to_heuristic=True)
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "heuristic")
        self.assertIn("note", result.sanitization_summary)
        self.assertIn("interactive editor session", result.sanitization_summary["note"])

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_ansi_escape_stripping(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\custom.exe"
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "\x1b[32m# ReconSpace Audit Advisory\x1b[0m\nScore: \x1b[1m93/100\x1b[0m\n\n## Quick Wins\n- \x1b[34mClear Delivery Optimization Cache\x1b[0m\n"
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        rep = sample_report()
        cfg = AIProviderConfig(provider="custom_cli", cli_command="C:\\Tools\\custom.exe")
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(result.overall_score, 93)
        self.assertEqual(len(result.quick_wins), 1)
        self.assertNotIn("\x1b", result.quick_wins[0].title)
        self.assertEqual(result.quick_wins[0].title, "Clear Delivery Optimization Cache")

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_query_cli_advisor_stdin_streaming_large_payload(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\codex.exe"
        captured_input = []

        def side_effect(cmd, **kwargs):
            captured_input.append(kwargs.get("input"))
            m = MagicMock()
            m.returncode = 0
            m.stdout = '{"overall_score": 95, "summary_verdict": "Large audit passed"}'
            m.stderr = ""
            return m

        mock_run.side_effect = side_effect

        rep = sample_report()
        rep["findings"] = [{"title": f"Finding {i}", "path": f"C:\\path\\{i}" * 50} for i in range(100)]
        cfg = AIProviderConfig(provider="codex")
        result = query_ai_advisor(rep, config=cfg)

        self.assertTrue(result.ok)
        self.assertEqual(len(captured_input), 1)
        self.assertIsNotNone(captured_input[0])
        self.assertGreater(len(captured_input[0]), 5000)


class CLIAIReviewCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.report_path = os.path.join(self.temp_dir.name, "report.json")
        with open(self.report_path, "w", encoding="utf-8") as f:
            json.dump(sample_report(), f)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_cli_detect_clis_flag(self):
        with patch("sys.argv", ["reconspace", "ai-review", "--detect-clis"]), patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            _main()
            out = mock_stdout.getvalue()
            self.assertIn("ReconSpace AI Advisor", out)
            self.assertIn("Antigravity", out)
            self.assertIn("Codex", out)

    def test_cli_detect_clis_json_flag(self):
        with patch("sys.argv", ["reconspace", "ai-review", "--detect-clis", "--json"]), patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            _main()
            data = json.loads(mock_stdout.getvalue())
            self.assertIsInstance(data, list)
            ids = [x["id"] for x in data]
            self.assertIn("antigravity", ids)
            self.assertIn("codex", ids)

    @patch("subprocess.run")
    @patch("reconspace.ai_advisor.find_cli_executable")
    def test_cli_ai_review_provider_codex(self, mock_find, mock_run):
        mock_find.return_value = "C:\\Tools\\codex.exe"
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({
            "overall_score": 91,
            "summary_verdict": "CLI Review executed via command line.",
            "critical_actions": [],
            "quick_wins": [],
            "safety_warnings": [],
            "explainers": [],
        })
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        out_file = os.path.join(self.temp_dir.name, "cli_review.json")
        with patch("sys.argv", ["reconspace", "ai-review", "--provider", "codex", "--json", "--output", out_file, self.report_path]):
            _main()
            self.assertTrue(os.path.exists(out_file))
            with open(out_file, "r", encoding="utf-8") as f:
                res = json.load(f)
            self.assertTrue(res["ok"])
            self.assertEqual(res["provider"], "codex")
            self.assertEqual(res["overall_score"], 91)


if __name__ == "__main__":
    unittest.main()
