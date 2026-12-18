"""Taint-based privilege drop for indirect prompt-injection defense."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .ledger import Approval
from .policy import Effect, READ_EFFECTS


@dataclass(frozen=True)
class TaintAssessment:
    """Result of evaluating whether a proposed tool step requires owner confirmation."""

    tainted: bool
    outbound: bool
    reason: str | None = None

    @property
    def requires_owner(self) -> bool:
        return self.tainted or self.outbound


def assess_taint(
    *,
    is_model_driven: bool,
    steps: Sequence[dict[str, Any]],
    current_step_id: str,
    current_effect: Effect,
    outbound_host: str | None,
    is_taint_source: Callable[[str], bool],
    get_approval: Callable[[str], Approval | None],
) -> TaintAssessment:
    """Drop automatic write privileges once untrusted external data entered the context.

    Rule 1 (Outbound read disclosure): Reading data that will be sent to a remote model
    endpoint requires explicit confirmation when outbound tracking is enabled.
    Rule 2 (Read-then-write privilege drop): Once any prior step in a model-driven task
    successfully read untrusted external data (e.g. a file or directory listing), every
    subsequent non-read tool call in that task MUST be confirmed by a human owner, even
    under FULL or ASSISTED policy modes.
    """
    if not is_model_driven:
        return TaintAssessment(tainted=False, outbound=False)
    if outbound_host is not None:
        return TaintAssessment(tainted=False, outbound=True, reason="outbound_data_disclosure")
    if current_effect in READ_EFFECTS:
        return TaintAssessment(tainted=False, outbound=False)
    for prior in steps:
        if prior["id"] == current_step_id:
            break
        if not is_taint_source(prior["tool"]):
            continue
        entry = get_approval(prior["id"])
        if entry is not None and entry.result is not None and "error" not in entry.result:
            return TaintAssessment(tainted=True, outbound=False, reason="untrusted_source_in_context")
    return TaintAssessment(tainted=False, outbound=False)
