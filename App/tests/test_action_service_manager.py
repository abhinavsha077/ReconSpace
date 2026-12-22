import pytest
from unittest.mock import patch

from reconspace.actions.service_manager import (
    ServiceStartupType,
    ServiceManagerEngine,
    PROTECTED_SERVICES,
    get_service_startup,
    configure_service_startup,
    rollback_service_action,
)
from reconspace.actions.base import ActionPlanItem, ActionType, ActionStatus


def test_protected_services_guard():
    # Protected services MUST never be altered
    for svc in ["WinDefend", "AppIDSvc", "RpcSs", "EventLog", "MpsSvc"]:
        assert svc in PROTECTED_SERVICES

    item = ActionPlanItem(
        id="SVC-0001",
        action_type=ActionType.SERVICE_CONFIG,
        category="service_tuning",
        title="Disable AppIDSvc",
        description="Try disabling AppIDSvc",
        target="AppIDSvc",
        desired_state={"startup_type": "Disabled"},
    )

    res = configure_service_startup(item)
    assert res.status == ActionStatus.SKIPPED_PROTECTED
    assert "protected system service" in res.message


def test_service_plan_generation():
    items = ServiceManagerEngine.generate_plan()
    assert len(items) > 0
    # Ensure all targets are valid and none are in protected list
    for it in items:
        assert it.action_type == ActionType.SERVICE_CONFIG
        assert it.target not in PROTECTED_SERVICES


def test_service_execution_already_configured_and_dry_run():
    # If service is already in desired state, should report SKIPPED_ALREADY_CONFIGURED
    with patch("reconspace.actions.service_manager.get_service_startup", return_value=ServiceStartupType.DISABLED):
        item = ActionPlanItem(
            id="SVC-0002",
            action_type=ActionType.SERVICE_CONFIG,
            category="service_tuning",
            title="Disable RetailDemo",
            description="Disable RetailDemo",
            target="RetailDemo",
            desired_state={"startup_type": "Disabled"},
        )
        res = configure_service_startup(item)
        assert res.status == ActionStatus.SKIPPED_ALREADY_CONFIGURED

    # Dry-run execution
    with patch("reconspace.actions.service_manager.get_service_startup", return_value=ServiceStartupType.MANUAL):
        item = ActionPlanItem(
            id="SVC-0003",
            action_type=ActionType.SERVICE_CONFIG,
            category="service_tuning",
            title="Disable MapsBroker",
            description="Disable MapsBroker",
            target="MapsBroker",
            desired_state={"startup_type": "Disabled"},
        )
        res_dry = configure_service_startup(item, dry_run=True)
        assert res_dry.status == ActionStatus.SUCCESS
        assert res_dry.previous_state["startup_type"] == "Manual"
        assert "Dry run" in res_dry.message


def test_service_rollback_action():
    inverse_record = {
        "item_id": "SVC-0003",
        "action_type": "SERVICE_CONFIG",
        "target": "MapsBroker",
        "restore_state": {"startup_type": "Manual"},
    }
    with patch("reconspace.actions.service_manager._set_service_startup_native", return_value=(True, "Restored")):
        res = rollback_service_action(inverse_record)
        assert res.status == ActionStatus.ROLLED_BACK
        assert res.target == "MapsBroker"
