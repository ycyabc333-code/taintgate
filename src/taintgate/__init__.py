"""taintgate: Taint-aware, fingerprint-bound tool execution gate for AI agents."""

from .engine import GateEngine, ModelClient, step_id
from .errors import GateError, SecurityRefusal
from .ledger import (
    Approval,
    ApprovalLedger,
    Operation,
    State,
    TaskControl,
    parameters_digest,
    update_control,
)
from .policy import (
    Decision,
    Effect,
    Mode,
    PERSONAL_CONFIRMATION,
    Policy,
    PolicyStore,
    READ_EFFECTS,
    ResourceCheck,
    Rule,
    decide,
)
from .sandbox import ToolAdapter, WORKSPACE_TOOLS, WorkspaceSandbox
from .taint import TaintAssessment, assess_taint

__all__ = [
    "Approval",
    "ApprovalLedger",
    "Decision",
    "Effect",
    "GateEngine",
    "GateError",
    "Mode",
    "ModelClient",
    "Operation",
    "PERSONAL_CONFIRMATION",
    "Policy",
    "PolicyStore",
    "READ_EFFECTS",
    "ResourceCheck",
    "Rule",
    "SecurityRefusal",
    "State",
    "TaintAssessment",
    "TaskControl",
    "ToolAdapter",
    "WORKSPACE_TOOLS",
    "WorkspaceSandbox",
    "assess_taint",
    "decide",
    "parameters_digest",
    "step_id",
    "update_control",
]
__version__ = "0.1.0"
