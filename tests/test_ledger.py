"""Unit tests for the single-use approval ledger and TaskControl state machine."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from taintgate import (
    ApprovalLedger,
    Effect,
    Operation,
    SecurityRefusal,
    State,
    parameters_digest,
    update_control,
)


def make_op(op_id: str = "op-1", *, target_revision: str = "rev-1", policy_revision: int = 1) -> Operation:
    return Operation(
        id=op_id,
        task="task-1",
        effect=Effect.CREATE_ARTIFACT,
        target="artifacts/out.txt",
        target_revision=target_revision,
        parameters_sha256=parameters_digest({"path": "artifacts/out.txt", "text": "hello"}),
        resource="managed-workspace",
        resource_revision=1,
        policy_revision=policy_revision,
    )


class LedgerTests(unittest.TestCase):
    def test_consume_is_durable_and_single_use(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "approvals.json"
            ledger = ApprovalLedger(path)
            op = make_op()
            ledger.request(op, automatic=False)
            self.assertFalse(ledger.consume(op, task_active=True, resource_allowed=True))

            ledger.resolve(op.id, approve=True)
            self.assertTrue(ledger.consume(op, task_active=True, resource_allowed=True))
            # A second consume attempt must fail even after reload (no crash replay).
            reloaded = ApprovalLedger(path)
            self.assertIs(reloaded.get(op.id).state, State.CONSUMED)
            self.assertIsNone(reloaded.get(op.id).result)
            self.assertFalse(reloaded.consume(op, task_active=True, resource_allowed=True))

            reloaded.settle(op.id, {"ok": True})
            with self.assertRaises(SecurityRefusal):
                reloaded.settle(op.id, {"ok": False})

    def test_fingerprint_or_policy_drift_invalidates_grant(self):
        with TemporaryDirectory() as tmp:
            ledger = ApprovalLedger(Path(tmp) / "approvals.json")
            op = make_op()
            ledger.request(op, automatic=True)
            drifted = replace(op, target_revision="rev-2")
            self.assertFalse(ledger.consume(drifted, task_active=True, resource_allowed=True))
            entry = ledger.get(op.id)
            self.assertIs(entry.state, State.INVALIDATED)
            self.assertEqual(entry.reason, "operation_changed")

    def test_require_owner_downgrades_automatic_grant(self):
        with TemporaryDirectory() as tmp:
            ledger = ApprovalLedger(Path(tmp) / "approvals.json")
            op = make_op()
            ledger.request(op, automatic=True)
            self.assertIs(ledger.get(op.id).state, State.AUTHORIZED)
            ledger.require_owner(op.id)
            self.assertIs(ledger.get(op.id).state, State.PENDING)
            self.assertFalse(ledger.consume(op, task_active=True, resource_allowed=True))

    def test_task_control_two_fact_safe_point_resume(self):
        # Priority interrupt resumes only when BOTH checkpoint and front_finished arrive.
        c = update_control(None, "pause", 0, front_turn="turn-42")
        self.assertFalse(c.resumed)
        c = update_control(c, "checkpoint", c.revision)
        self.assertTrue(c.checkpoint)
        self.assertFalse(c.resumed)
        c = update_control(c, "front_finished", c.revision, front_turn="turn-42")
        self.assertTrue(c.front_finished)
        self.assertTrue(c.resumed)

        # If hold is requested, arriving facts keep the task paused until explicit resume.
        h = update_control(None, "pause", 0, front_turn="turn-99")
        h = update_control(h, "hold", h.revision)
        h = update_control(h, "checkpoint", h.revision)
        h = update_control(h, "front_finished", h.revision, front_turn="turn-99")
        self.assertFalse(h.resumed)
        h = update_control(h, "resume", h.revision)
        self.assertTrue(h.resumed)


if __name__ == "__main__":
    unittest.main()
