"""Resource authorization decoupled from the four-tier approval policy."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from enum import StrEnum
import json
import os
from pathlib import Path

from .errors import SecurityRefusal
from .storage import physical, write_json_atomic


class Mode(StrEnum):
    ASK = "ask"
    ASSISTED = "assisted"
    FULL = "full"
    CUSTOM = "custom"


class Effect(StrEnum):
    READ_FILE = "read_file"
    READ_PUBLIC_SERVICE = "read_public_service"
    CREATE_ARTIFACT = "create_artifact"
    CHANGE_EXISTING = "change_existing"
    DELETE = "delete"
    BULK_CHANGE = "bulk_change"
    EXTERNAL_SUBMIT = "external_submit"


class Decision(StrEnum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY_RESOURCE = "deny_resource"
    DENY_RULE = "deny_rule"
    RULE_PENDING = "rule_pending"


class Rule(StrEnum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY = "deny"


PERSONAL_CONFIRMATION = frozenset({
    Effect.DELETE,
    Effect.BULK_CHANGE,
    Effect.EXTERNAL_SUBMIT,
})
READ_EFFECTS = frozenset({
    Effect.READ_FILE,
    Effect.READ_PUBLIC_SERVICE,
})


@dataclass(frozen=True)
class ResourceCheck:
    """Trusted facts derived by the host from the authorized resource."""

    allowed: bool
    low_risk: bool = False
    designated_artifact_directory: bool = False
    target_absent: bool = False


def decide(
    mode: Mode,
    effect: Effect,
    resource: ResourceCheck,
    *,
    custom: Rule | None = None,
) -> Decision:
    """Evaluate a tool effect against resource authorization and approval profile."""
    if not resource.allowed:
        return Decision.DENY_RESOURCE
    # High-impact actions ALWAYS require explicit human confirmation, even in FULL mode.
    if effect in PERSONAL_CONFIRMATION or mode is Mode.ASK:
        return Decision.CONFIRM
    if mode is Mode.ASSISTED:
        if resource.low_risk and effect in READ_EFFECTS:
            return Decision.ALLOW
        if (
            resource.low_risk
            and effect is Effect.CREATE_ARTIFACT
            and resource.designated_artifact_directory
            and resource.target_absent
        ):
            return Decision.ALLOW
        return Decision.CONFIRM
    if mode is Mode.FULL:
        return Decision.ALLOW
    return {
        Rule.ALLOW: Decision.ALLOW,
        Rule.CONFIRM: Decision.CONFIRM,
        Rule.DENY: Decision.DENY_RULE,
    }.get(custom, Decision.RULE_PENDING)


@dataclass(frozen=True)
class Policy:
    mode: Mode = Mode.ASK
    revision: int = 1
    resource_revision: int = 1
    workspace_access: bool = False
    artifact_access: bool = True
    custom_read: Rule = Rule.CONFIRM
    custom_create: Rule = Rule.CONFIRM
    custom_change: Rule = Rule.CONFIRM

    def decide(self, effect: Effect, resource: ResourceCheck) -> Decision:
        custom_rules = {
            Effect.READ_FILE: self.custom_read,
            Effect.READ_PUBLIC_SERVICE: self.custom_read,
            Effect.CREATE_ARTIFACT: self.custom_create,
            Effect.CHANGE_EXISTING: self.custom_change,
        }
        return decide(self.mode, effect, resource, custom=custom_rules.get(effect))


class PolicyStore:
    """Durable store for resource grants and approval policy with optimistic concurrency."""

    def __init__(self, path: Path) -> None:
        self.path = physical(path, must_exist=False)
        self.current = Policy()
        if os.path.lexists(self.path):
            raw = json.loads(physical(self.path).read_bytes().decode("utf-8"))
            required = {"schema", "mode", "revision", "resource_revision", "workspace_access"}
            optional = {"artifact_access", "custom_read", "custom_create", "custom_change"}
            if (
                not isinstance(raw, dict)
                or not required <= set(raw) <= required | optional
                or raw.pop("schema") != 1
                or type(raw["workspace_access"]) is not bool
                or type(raw.get("artifact_access", True)) is not bool
                or any(type(raw[k]) is not int or raw[k] < 1 for k in ("revision", "resource_revision"))
                or raw["resource_revision"] > raw["revision"]
            ):
                raise SecurityRefusal("policy_storage_invalid")
            for key in ("custom_read", "custom_create", "custom_change"):
                if key in raw:
                    raw[key] = Rule(raw[key])
            self.current = Policy(**{**raw, "mode": Mode(raw["mode"])})

    def update(self, expected_revision: int, **changes: object) -> bool:
        """Atomically update policy fields if expected_revision matches current revision."""
        previous = self.current
        if expected_revision != previous.revision:
            return False
        candidate = replace(previous, **changes)
        if candidate == previous:
            return True
        resource_changed = (
            candidate.workspace_access != previous.workspace_access
            or candidate.artifact_access != previous.artifact_access
        )
        updated = replace(
            candidate,
            revision=previous.revision + 1,
            resource_revision=previous.resource_revision + int(resource_changed),
        )
        write_json_atomic(self.path, {"schema": 1, **asdict(updated)})
        self.current = updated
        return True
