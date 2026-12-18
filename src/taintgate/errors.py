"""Structured error types for taintgate."""

from __future__ import annotations


class SecurityRefusal(RuntimeError):
    """Fail-closed refusal raised when a storage, path, or approval invariant fails."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class GateError(RuntimeError):
    """Operational error with a stable machine-readable code and HTTP-like status."""

    def __init__(self, code: str, status: int = 409) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
