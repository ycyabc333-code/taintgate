"""Single-use, fingerprint-bound approval ledger and safe-point task control."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from enum import StrEnum
import hashlib
import json
from pathlib import Path
from typing import Any

from .errors import SecurityRefusal
from .policy import Effect
from .storage import physical, write_json_atomic


class State(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    AUTHORIZED = "authorized"
    REJECTED = "rejected"
    INVALIDATED = "invalidated"
    CONSUMED = "consumed"


UNUSED_STATES = frozenset({State.PENDING, State.APPROVED, State.AUTHORIZED})
DISPATCHABLE_STATES = frozenset({State.APPROVED, State.AUTHORIZED})
INVALIDATION_REASONS = frozenset({
    "operation_cancelled",
    "resource_revoked",
    "operation_changed",
})


def parameters_digest(parameters: Any) -> str:
    """Return a canonical SHA-256 hex digest of deterministic JSON parameters."""
    canonical = json.dumps(
        parameters,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Operation:
    """Exact immutable binding for a single proposed tool execution."""

    id: str
    task: str
    effect: Effect
    target: str
    target_revision: str
    parameters_sha256: str
    resource: str
    resource_revision: int
    policy_revision: int

    def __post_init__(self) -> None:
        for value in (self.id, self.task, self.target, self.target_revision, self.resource):
            if not isinstance(value, str) or not value.strip():
                raise SecurityRefusal("operation_invalid")
        if any(type(v) is not int or v < 0 for v in (self.resource_revision, self.policy_revision)):
            raise SecurityRefusal("operation_revision_invalid")
        if not isinstance(self.effect, Effect):
            raise SecurityRefusal("operation_effect_invalid")
        digest = self.parameters_sha256
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise SecurityRefusal("operation_fingerprint_invalid")


@dataclass(frozen=True)
class TaskControl:
    """Two-fact safe-point coordination for pausing background work on priority interrupts."""

    revision: int
    front_turn: str | None
    checkpoint: bool = False
    front_finished: bool = False
    keep_paused: bool = False
    resumed: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.revision) is not int
            or self.revision < 1
            or (self.front_turn is not None and not isinstance(self.front_turn, str))
            or any(
                type(v) is not bool
                for v in (self.checkpoint, self.front_finished, self.keep_paused, self.resumed)
            )
            or (self.front_finished and self.front_turn is None)
        ):
            raise SecurityRefusal("control_state_invalid")


def update_control(
    current: TaskControl | None,
    event: str,
    revision: int,
    front_turn: str | None = None,
    *,
    explicit_after_front: bool = False,
) -> TaskControl:
    """Advance the safe-point pause/resume state machine deterministically."""
    if revision != (current.revision if current else 0):
        raise SecurityRefusal("control_revision_changed")
    if event == "pause" and (current is None or current.resumed):
        return TaskControl(revision + 1, front_turn, keep_paused=front_turn is None)
    if current is None or current.resumed:
        raise SecurityRefusal("control_not_pausing")
    if event == "checkpoint":
        updated = replace(current, checkpoint=True)
    elif event == "front_finished" and front_turn is not None and front_turn == current.front_turn:
        updated = replace(current, front_finished=True)
    elif event == "hold":
        updated = replace(current, keep_paused=True)
    elif event == "resume" and current.checkpoint and (
        current.front_turn is None or current.front_finished or explicit_after_front
    ):
        updated = replace(current, keep_paused=False, resumed=True)
    else:
        raise SecurityRefusal("control_invalid_event")
    if updated.checkpoint and updated.front_finished and not updated.keep_paused:
        updated = replace(updated, resumed=True)
    return replace(updated, revision=revision + 1) if updated != current else current


@dataclass(frozen=True)
class Approval:
    operation: Operation
    state: State
    reason: str | None = None
    control: TaskControl | None = None
    result: dict[str, Any] | None = None


class ApprovalLedger:
    """Durable single-use approval store. Always consumes durably BEFORE tool dispatch."""

    def __init__(self, path: Path) -> None:
        self.path = physical(path, must_exist=False)
        self._rows: dict[str, Approval] = {}
        if self.path.is_file():
            payload = json.loads(physical(self.path).read_bytes().decode("utf-8"))
            if not isinstance(payload, dict) or payload.get("schema") != 1 or not isinstance(payload.get("entries"), list):
                raise SecurityRefusal("approval_storage_invalid")
            for entry in payload["entries"]:
                op_data = dict(entry["operation"])
                op_data["effect"] = Effect(op_data["effect"])
                ctrl = entry.get("control")
                approval = Approval(
                    operation=Operation(**op_data),
                    state=State(entry["state"]),
                    reason=entry["reason"],
                    control=None if ctrl is None else TaskControl(**ctrl),
                    result=entry.get("result"),
                )
                if approval.result is not None and (
                    not isinstance(approval.result, dict) or approval.state is not State.CONSUMED
                ):
                    raise SecurityRefusal("approval_result_invalid")
                if approval.operation.id in self._rows:
                    raise SecurityRefusal("approval_id_duplicated")
                if approval.state is State.INVALIDATED:
                    if approval.reason not in INVALIDATION_REASONS:
                        raise SecurityRefusal("approval_reason_invalid")
                elif approval.reason is not None:
                    raise SecurityRefusal("approval_reason_invalid")
                self._rows[approval.operation.id] = approval
        elif self.path.exists():
            raise SecurityRefusal("approval_storage_invalid")

    def get(self, operation_id: str) -> Approval:
        entry = self._rows.get(operation_id)
        if entry is None:
            raise SecurityRefusal("approval_unknown")
        return entry

    def maybe_get(self, operation_id: str) -> Approval | None:
        return self._rows.get(operation_id)

    def entries(self) -> tuple[Approval, ...]:
        return tuple(self._rows.values())

    def _save(self, entry: Approval) -> Approval:
        rows = {**self._rows, entry.operation.id: entry}
        write_json_atomic(
            self.path,
            {"schema": 1, "entries": [asdict(item) for item in rows.values()]},
            indent=None,
        )
        self._rows = rows
        return entry

    def request(self, operation: Operation, *, automatic: bool = False) -> Approval:
        """Create an approval record idempotently; refuse conflicting reuse of the same ID."""
        previous = self._rows.get(operation.id)
        if previous is None:
            return self._save(Approval(operation, State.AUTHORIZED if automatic else State.PENDING))
        if previous.operation != operation:
            raise SecurityRefusal("approval_identity_conflict")
        return previous

    def resolve(self, operation_id: str, *, approve: bool) -> Approval:
        """Record an explicit human approval or rejection for a pending operation."""
        previous = self.get(operation_id)
        target = State.APPROVED if approve else State.REJECTED
        if previous.state is target:
            return previous
        if previous.state is not State.PENDING:
            raise SecurityRefusal("approval_already_resolved")
        return self._save(replace(previous, state=target))

    def require_owner(self, operation_id: str) -> Approval:
        """Downgrade an unused automatic grant back to PENDING (e.g. due to taint)."""
        entry = self.get(operation_id)
        if entry.state is State.AUTHORIZED:
            return self._save(replace(entry, state=State.PENDING))
        return entry

    def invalidate(self, operation_id: str, reason: str) -> Approval:
        if reason not in INVALIDATION_REASONS:
            raise SecurityRefusal("approval_reason_invalid")
        previous = self.get(operation_id)
        if previous.state in UNUSED_STATES:
            return self._save(replace(previous, state=State.INVALIDATED, reason=reason))
        return previous

    def cancel(self, operation_id: str) -> Approval:
        return self.invalidate(operation_id, "operation_cancelled")

    def consume(
        self,
        current: Operation,
        *,
        task_active: bool,
        resource_allowed: bool,
    ) -> bool:
        """Verify live operation facts against the grant, then durably mark CONSUMED.

        Consumption is persisted BEFORE returning True so a crash during execution
        leaves an unconfirmed receipt instead of allowing an unsafe replay.
        """
        previous = self.get(current.id)
        if previous.state not in DISPATCHABLE_STATES:
            return False
        reason = None
        if not task_active:
            reason = "operation_cancelled"
        elif not resource_allowed:
            reason = "resource_revoked"
        elif previous.operation != current:
            reason = "operation_changed"
        if reason is not None:
            self.invalidate(current.id, reason)
            return False
        if previous.control is not None and not previous.control.resumed:
            return False
        self._save(replace(previous, state=State.CONSUMED))
        return True

    def settle(self, operation_id: str, result: dict[str, Any]) -> Approval:
        """Attach the immutable execution receipt to a consumed operation."""
        entry = self.get(operation_id)
        if entry.state is not State.CONSUMED or entry.result is not None:
            raise SecurityRefusal("approval_result_not_admissible")
        return self._save(replace(entry, result=result))

    def control(
        self,
        operation_id: str,
        event: str,
        *,
        revision: int,
        front_turn: str | None = None,
    ) -> Approval:
        entry = self.get(operation_id)
        if entry.state not in UNUSED_STATES:
            raise SecurityRefusal("control_revision_changed")
        updated = update_control(entry.control, event, revision, front_turn)
        if updated == entry.control:
            return entry
        return self._save(replace(entry, control=updated))
