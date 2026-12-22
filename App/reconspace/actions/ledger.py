from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from .base import ActionStatus, ActionType, ActionResult


def compute_ledger_hash(payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 integrity hash of ledger entries."""
    canonical_items: list[str] = []
    for item in payload.get("inverse_actions") or []:
        if isinstance(item, dict):
            canonical_items.append(
                f"{item.get('action_type')}:{item.get('target')}:{json.dumps(item.get('restore_state'), sort_keys=True)}"
            )
    raw = "|".join(canonical_items).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class ReversibleLedger:
    def __init__(self, ledger_id: str, session_id: str, storage_dir: Path | None = None) -> None:
        self.ledger_id = ledger_id
        self.session_id = session_id
        self.created_at = time.time()
        self.actions: list[dict[str, Any]] = []
        self.inverse_actions: list[dict[str, Any]] = []
        self.storage_dir = storage_dir or Path(os.environ.get("LOCALAPPDATA", ".")) / "ReconSpace" / "ledgers"
        self.signature: str = ""

    def record_action(
        self,
        result: ActionResult,
        action_type: ActionType,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Record an executed action result and compute its inverse rollback step."""
        entry = result.to_dict()
        entry["action_type"] = action_type.value if isinstance(action_type, ActionType) else str(action_type)
        entry["metadata"] = metadata or {}
        self.actions.append(entry)

        # Generate inverse rollback only for successful state changes
        if result.status == ActionStatus.SUCCESS and result.previous_state:
            inverse_entry = {
                "item_id": result.item_id,
                "action_type": entry["action_type"],
                "target": result.target,
                "restore_state": result.previous_state,
                "replaces_state": result.applied_state,
                "recorded_at": time.time(),
            }
            # LIFO: insert at start so rollback executes in reverse order of application
            self.inverse_actions.insert(0, inverse_entry)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "ledger_id": self.ledger_id,
            "session_id": self.session_id,
            "created_at": self.created_at,
            "total_actions": len(self.actions),
            "total_reversibles": len(self.inverse_actions),
            "actions": self.actions,
            "inverse_actions": self.inverse_actions,
        }
        payload["signature"] = compute_ledger_hash(payload)
        return payload

    def save(self) -> Path:
        """Persist signed ledger to disk."""
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        file_path = self.storage_dir / f"{self.ledger_id}.json"
        data = self.to_dict()
        self.signature = data["signature"]
        # Replace atomically: a crash mid-write must not lose the only rollback record.
        partial = file_path.with_suffix(".tmp")
        partial.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(partial, file_path)
        return file_path

    def verify_integrity(self) -> bool:
        """Detect corruption or hand edits. A missing checksum counts as altered.

        This is a checksum, not a secret signature: rollback separately refuses any target
        that ReconSpace itself does not manage.
        """
        return bool(self.signature) and compute_ledger_hash(self.to_dict()) == self.signature


def create_ledger(session_id: str, storage_dir: Path | None = None) -> ReversibleLedger:
    timestamp_slug = time.strftime("%Y%m%d_%H%M%S")
    ledger_id = f"ledger_{session_id}_{timestamp_slug}_{int(time.time() * 1000) % 10000:04d}"
    return ReversibleLedger(ledger_id=ledger_id, session_id=session_id, storage_dir=storage_dir)


def load_ledger(file_path: Path | str) -> ReversibleLedger:
    path = Path(file_path)
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    ledger = ReversibleLedger(
        ledger_id=data.get("ledger_id", ""),
        session_id=data.get("session_id", ""),
        storage_dir=path.parent,
    )
    ledger.created_at = data.get("created_at", time.time())
    ledger.actions = data.get("actions", [])
    ledger.inverse_actions = data.get("inverse_actions", [])
    ledger.signature = data.get("signature", "")
    return ledger


def list_ledgers(storage_dir: Path | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Return summary metadata for stored ledgers, sorted newest first with bounded parsing."""
    base_dir = storage_dir or Path(os.environ.get("LOCALAPPDATA", ".")) / "ReconSpace" / "ledgers"
    if not base_dir.exists():
        return []

    # Sort files by filesystem modification time first to avoid parsing old files
    try:
        files = sorted(base_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    except Exception:
        files = list(base_dir.glob("*.json"))

    summaries: list[dict[str, Any]] = []
    for f in files[:limit]:
        try:
            with open(f, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            summaries.append({
                "ledger_id": data.get("ledger_id", f.stem),
                "session_id": data.get("session_id", ""),
                "created_at": data.get("created_at", f.stat().st_mtime),
                "total_actions": data.get("total_actions", len(data.get("actions", []))),
                "total_reversibles": data.get("total_reversibles", len(data.get("inverse_actions", []))),
                "signature": data.get("signature", ""),
            })
        except Exception:
            continue
    summaries.sort(key=lambda x: x.get("created_at", 0), reverse=True)
    return summaries


