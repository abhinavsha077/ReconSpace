import json
import tempfile
from pathlib import Path
import pytest

from reconspace.actions.base import ActionType, ActionStatus, ActionResult, ActionPlanItem
from reconspace.actions.ledger import ReversibleLedger, create_ledger, load_ledger, compute_ledger_hash, list_ledgers


def test_action_item_and_result_dataclasses():
    item = ActionPlanItem(
        id="ACT-0001",
        action_type=ActionType.REGISTRY_SET,
        category="system_tuning",
        title="Set SvcHostSplitThreshold",
        description="Optimize svchost splitting according to physical RAM",
        target=r"HKLM\SYSTEM\CurrentControlSet\Control\SvcHostSplitThresholdInKB",
        desired_state={"value": 16777216, "type": "REG_DWORD"},
        estimated_benefit="Isolates service crashes without excessive memory overhead",
        requires_elevation=True,
    )
    assert item.id == "ACT-0001"
    assert item.action_type == ActionType.REGISTRY_SET

    res = ActionResult(
        item_id=item.id,
        status=ActionStatus.SUCCESS,
        target=item.target,
        previous_state={"value": 380000, "type": "REG_DWORD"},
        applied_state={"value": 16777216, "type": "REG_DWORD"},
        message="Configured successfully",
    )
    assert res.status == ActionStatus.SUCCESS
    assert res.previous_state["value"] == 380000


def test_ledger_creation_and_inverse_actions():
    with tempfile.TemporaryDirectory() as tmp_dir:
        ledger = create_ledger("test_session_1", storage_dir=Path(tmp_dir))
        assert ledger.ledger_id.startswith("ledger_")

        # Record a successful registry change
        res1 = ActionResult(
            item_id="ACT-0001",
            status=ActionStatus.SUCCESS,
            target=r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\AllowRecallEnablement",
            previous_state={"value": 1, "type": "REG_DWORD"},
            applied_state={"value": 0, "type": "REG_DWORD"},
            message="Disabled Windows Recall",
        )
        ledger.record_action(res1, action_type=ActionType.REGISTRY_SET)

        # Record a service startup change
        res2 = ActionResult(
            item_id="ACT-0002",
            status=ActionStatus.SUCCESS,
            target="RetailDemo",
            previous_state={"startup_type": "Manual"},
            applied_state={"startup_type": "Disabled"},
            message="Disabled RetailDemo service",
        )
        ledger.record_action(res2, action_type=ActionType.SERVICE_CONFIG)

        # Record a skipped action (should not generate inverse rollback)
        res3 = ActionResult(
            item_id="ACT-0003",
            status=ActionStatus.SKIPPED_ALREADY_CONFIGURED,
            target="WinDefend",
            previous_state={"startup_type": "Automatic"},
            applied_state={"startup_type": "Automatic"},
            message="Already configured",
        )
        ledger.record_action(res3, action_type=ActionType.SERVICE_CONFIG)

        assert len(ledger.actions) == 3
        assert len(ledger.inverse_actions) == 2

        # Check inverse order (LIFO: last applied must be rolled back first)
        assert ledger.inverse_actions[0]["target"] == "RetailDemo"
        assert ledger.inverse_actions[0]["restore_state"]["startup_type"] == "Manual"
        assert ledger.inverse_actions[1]["target"] == r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\AllowRecallEnablement"
        assert ledger.inverse_actions[1]["restore_state"]["value"] == 1

        # Save and verify signature
        saved_path = ledger.save()
        assert saved_path.exists()

        # Reload ledger
        loaded = load_ledger(saved_path)
        assert loaded.ledger_id == ledger.ledger_id
        assert len(loaded.inverse_actions) == 2
        assert loaded.verify_integrity() is True

        # Test list_ledgers
        ledgers = list_ledgers(storage_dir=Path(tmp_dir))
        assert len(ledgers) == 1
        assert ledgers[0]["ledger_id"] == ledger.ledger_id
        assert ledgers[0]["total_reversibles"] == 2

