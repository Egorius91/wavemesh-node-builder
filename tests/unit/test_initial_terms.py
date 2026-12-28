"""First lease must belong to this exact paid period, before started."""
import unittest
from one_access_device import OwnerHookFixture
from scoped_deadline import DeadlineStop


class TermsTests(unittest.TestCase):
    def reject(self, f):
        with self.assertRaisesRegex(DeadlineStop, "INITIAL_OWNER_BINDING_LOST_NO_REPLAY"):
            f.executor.cycle(preparation_session=f.owner)
        self.assertTrue(f.deadline.unknown)
        self.assertEqual(f.events, ["lock", "check", "lease", "unlock"])
        self.assertFalse(f.agent.execute_access_runtime.called)
        self.assertEqual(f.data[f.journal / "execution.json"]["phase"], "LEASE_UNKNOWN")
        self.assertFalse(f.data[f.journal / "execution.json"]["commands"])

    def test_expiry_from_other_period(self):
        f = OwnerHookFixture(self)
        f.command["payload"]["expires_at"] = "2099-01-01T00:00:00.000Z"
        self.reject(f)

    def test_limit_zero_instead_of_one(self):
        f = OwnerHookFixture(self)
        f.command["payload"]["device_limit"] = 0
        self.reject(f)

    def test_different_legacy_revision(self):
        f = OwnerHookFixture(self, "A_DENY")
        f.command["expected_version"] += 1
        f.command["payload"]["desired_version"] += 1
        self.reject(f)

    def test_missing_limit_before_preparation(self):
        f = OwnerHookFixture(self, initialize=False)
        del f.saas_scope["deviceLimit"]
        with self.assertRaisesRegex(DeadlineStop, "INITIAL_OWNER_BINDING_LOST_NO_REPLAY"):
            f.executor.bind_initial_owner(f.session, saas_scope=f.saas_scope, retain_pin=f.retain)
        self.assertTrue(f.deadline.unknown)
        self.assertFalse(f.events)
        self.assertFalse((f.journal / "execution.json").exists())

    def test_same_window_with_different_paid_period_cannot_inherit_clock(self):
        f = OwnerHookFixture(self, initialize=False)
        # Still covers the same command window and passes date validation.
        f.saas_scope["periodExpiresAt"] = f.stamp(1801)
        with self.assertRaisesRegex(DeadlineStop, "INITIAL_OWNER_BINDING_LOST_NO_REPLAY"):
            f.executor.bind_initial_owner(f.session, saas_scope=f.saas_scope, retain_pin=f.retain)
        self.assertTrue(f.deadline.unknown)
        self.assertFalse(f.transport.api_json.called)
        self.assertFalse((f.journal / "execution.json").exists())


if __name__ == "__main__":
    unittest.main()
