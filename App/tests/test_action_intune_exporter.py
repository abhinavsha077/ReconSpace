import tempfile
import zipfile
from pathlib import Path
import pytest

from reconspace.actions.intune_exporter import (
    generate_detection_script,
    generate_remediation_script,
    export_intune_package,
)


def test_generate_detection_script_content():
    script = generate_detection_script(version="1.5.0")
    assert "$ScriptVersion = '1.5.0'" in script
    assert "HKLM:\\SOFTWARE\\ReconSpace-Optimizer" in script
    assert "Win32_PhysicalMemory" in script
    assert "PagingFiles" in script
    assert "exit 0" in script
    assert "exit 1" in script


def test_generate_remediation_script_content():
    script = generate_remediation_script(version="1.5.0")
    assert "#Requires -RunAsAdministrator" in script
    assert "$ScriptVersion = '1.5.0'" in script
    assert "Checkpoint-Computer" in script
    assert "SvcHostSplitThresholdInKB" in script
    assert "PagingFiles" in script
    assert "TaskbarEndTask" in script
    assert "86ca1aa0-34aa-4e8b-a509-50c905bae2a2" in script
    assert "^S-1-(5-21|12-1)(-\\d+)+$" in script


def test_export_intune_package():
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_zip = Path(tmp_dir) / "ReconSpace-Intune-Remediation.zip"
        res_path = export_intune_package(out_zip, version="1.5.0")
        assert res_path.exists()
        assert res_path.suffix == ".zip"

        with zipfile.ZipFile(res_path, "r") as zf:
            namelist = zf.namelist()
            assert "Detection.ps1" in namelist
            assert "Remediation.ps1" in namelist
            assert "DEPLOYMENT_GUIDE.md" in namelist

            det_content = zf.read("Detection.ps1").decode("utf-8")
            assert "1.5.0" in det_content

            rem_content = zf.read("Remediation.ps1").decode("utf-8")
            assert "1.5.0" in rem_content
