from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Protocol


class ActionType(str, enum.Enum):
    REGISTRY_SET = "REGISTRY_SET"
    REGISTRY_DELETE = "REGISTRY_DELETE"
    SERVICE_CONFIG = "SERVICE_CONFIG"
    POWER_HIBERNATION = "POWER_HIBERNATION"
    DISM_CLEANUP = "DISM_CLEANUP"
    RECYCLE_PATH = "RECYCLE_PATH"
    COMMAND_EXECUTE = "COMMAND_EXECUTE"


class ActionStatus(str, enum.Enum):
    PENDING = "PENDING"
    SUCCESS = "SUCCESS"
    SKIPPED_ALREADY_CONFIGURED = "SKIPPED_ALREADY_CONFIGURED"
    SKIPPED_PROTECTED = "SKIPPED_PROTECTED"
    SKIPPED_NEEDS_ADMIN = "SKIPPED_NEEDS_ADMIN"
    REJECTED_SAFETY_POLICY = "REJECTED_SAFETY_POLICY"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"


@dataclass
class ActionPlanItem:
    id: str
    action_type: ActionType
    category: str
    title: str
    description: str
    target: str
    desired_state: dict[str, Any]
    estimated_benefit: str = ""
    requires_elevation: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type.value if isinstance(self.action_type, enum.Enum) else str(self.action_type),
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "target": self.target,
            "desired_state": self.desired_state,
            "estimated_benefit": self.estimated_benefit,
            "requires_elevation": self.requires_elevation,
            "metadata": self.metadata,
        }


@dataclass
class ActionResult:
    item_id: str
    status: ActionStatus
    target: str
    previous_state: dict[str, Any] = field(default_factory=dict)
    applied_state: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "status": self.status.value if isinstance(self.status, enum.Enum) else str(self.status),
            "target": self.target,
            "previous_state": self.previous_state,
            "applied_state": self.applied_state,
            "message": self.message,
            "timestamp": self.timestamp,
        }


class BaseActionHandler(Protocol):
    def can_handle(self, item: ActionPlanItem) -> bool:
        ...

    def execute(self, item: ActionPlanItem, dry_run: bool = False) -> ActionResult:
        ...

    def rollback(self, inverse_record: dict[str, Any]) -> ActionResult:
        ...
