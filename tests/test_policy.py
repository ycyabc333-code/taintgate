"""Unit tests for resource authorization and four-tier policy evaluation."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from taintgate import (
    Decision,
    Effect,
    Mode,
    PERSONAL_CONFIRMATION,
    PolicyStore,
    ResourceCheck,
    Rule,
    decide,
)


class PolicyTests(unittest.TestCase):
    def test_denied_resource_overrides_every_mode(self):
        denied = ResourceCheck(allowed=False, low_risk=True, designated_artifact_directory=True, target_absent=True)
        for mode in Mode:
            for effect in Effect:
                self.assertIs(decide(mode, effect, denied, custom=Rule.ALLOW), Decision.DENY_RESOURCE)

    def test_personal_confirmation_cannot_be_bypassed_by_full_mode(self):
        ok = ResourceCheck(allowed=True, low_risk=True, designated_artifact_directory=True, target_absent=True)
        for effect in PERSONAL_CONFIRMATION:
            self.assertIs(decide(Mode.FULL, effect, ok), Decision.CONFIRM)
            self.assertIs(decide(Mode.ASSISTED, effect, ok), Decision.CONFIRM)
            self.assertIs(decide(Mode.CUSTOM, effect, ok, custom=Rule.ALLOW), Decision.CONFIRM)

    def test_assisted_mode_allows_low_risk_reads_and_exclusive_creates_only(self):
        new_artifact = ResourceCheck(allowed=True, low_risk=True, designated_artifact_directory=True, target_absent=True)
        existing_artifact = ResourceCheck(allowed=True, low_risk=True, designated_artifact_directory=True, target_absent=False)
        self.assertIs(decide(Mode.ASSISTED, Effect.READ_FILE, new_artifact), Decision.ALLOW)
        self.assertIs(decide(Mode.ASSISTED, Effect.CREATE_ARTIFACT, new_artifact), Decision.ALLOW)
        self.assertIs(decide(Mode.ASSISTED, Effect.CREATE_ARTIFACT, existing_artifact), Decision.CONFIRM)
        self.assertIs(decide(Mode.ASSISTED, Effect.CHANGE_EXISTING, new_artifact), Decision.CONFIRM)

    def test_policy_store_tracks_independent_revisions_with_optimistic_locking(self):
        with TemporaryDirectory() as tmp:
            store = PolicyStore(Path(tmp) / "policy.json")
            self.assertEqual((store.current.revision, store.current.resource_revision), (1, 1))
            self.assertFalse(store.update(999, mode=Mode.FULL))

            # Mode change bumps policy revision only.
            self.assertTrue(store.update(1, mode=Mode.FULL))
            self.assertEqual((store.current.revision, store.current.resource_revision), (2, 1))

            # Resource grant bumps both revisions.
            self.assertTrue(store.update(2, workspace_access=True))
            self.assertEqual((store.current.revision, store.current.resource_revision), (3, 2))

            reloaded = PolicyStore(Path(tmp) / "policy.json")
            self.assertEqual(reloaded.current, store.current)


if __name__ == "__main__":
    unittest.main()
