import re
import pytest
from unittest.mock import patch, MagicMock

from reconspace.actions.debloat_registry import (
    USER_SID_REGEX,
    filter_user_sids,
    DebloatRegistryEngine,
    apply_classic_context_menu_plan,
    apply_recall_disable_plan,
)
from reconspace.actions.base import ActionType, ActionStatus


def test_user_sid_regex_filtering():
    pattern = re.compile(USER_SID_REGEX)

    # Valid user profile SIDs
    assert pattern.match("S-1-5-21-1234567890-1234567890-1234567890-1001")
    assert pattern.match("S-1-12-1-9876543210-9876543210-1002")

    # Invalid / Special / Classes SIDs that must be filtered out
    assert not pattern.match("S-1-5-18")  # Local System
    assert not pattern.match("S-1-5-19")  # Local Service
    assert not pattern.match("S-1-5-20")  # Network Service
    assert not pattern.match("S-1-5-21-1234567890-1234567890-1234567890-1001_Classes")  # Classes
    assert not pattern.match("S-1-5-110-123456")  # Virtual Account (EPM)


def test_filter_user_sids():
    input_sids = [
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-21-111-222-333-1001",
        "S-1-5-21-111-222-333-1001_Classes",
        ".DEFAULT",
        "S-1-12-1-444-555-1002",
    ]
    filtered = filter_user_sids(input_sids)
    assert filtered == [
        "S-1-5-21-111-222-333-1001",
        "S-1-12-1-444-555-1002",
    ]


def test_debloat_plan_generation():
    items = DebloatRegistryEngine.generate_plan()
    assert len(items) > 0
    ids = [it.id for it in items]
    assert "DEBLOAT-CLASSIC-MENU" in ids
    assert "DEBLOAT-TASKBAR-ENDTASK" in ids
    assert "DEBLOAT-EXPLORER-THISPC" in ids
    assert "DEBLOAT-RECALL" in ids
    assert "DEBLOAT-ADS" in ids
    assert "DEBLOAT-BING-SEARCH" in ids


def test_classic_menu_action_attributes():
    item = apply_classic_context_menu_plan()
    assert item.id == "DEBLOAT-CLASSIC-MENU"
    assert "86ca1aa0-34aa-4e8b-a509-50c905bae2a2" in item.target
    assert item.desired_state["value"] == ""
