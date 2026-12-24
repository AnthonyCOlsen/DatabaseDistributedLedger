"""Offline orchestration checks. No child, registry, console, or fixture writes."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import replay_case as case
from owner_preflight import Hold


class CaseChecks(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path("fixture")
        self.review = SimpleNamespace(config="config", package={"userdimensions.ledger.dll": "ledger"})
        self.bundle = (self.root, self.review, "seed", "observer")
        self.scope = SimpleNamespace(state="fresh", profile={"pipe_name": "trial"}, deadline=2010)
        self.observer = SimpleNamespace(pending=False)
        self.lease = SimpleNamespace(used=False, pending_read=False, prepare=AsyncMock())
        self.calls = []
        self.removed = True

        @asynccontextmanager
        async def holder(*args):
            self.calls.append("reserve")
            yield self.scope
            self.assertEqual(self.scope.state, "finished")
            self.calls.append("stop")
            if self.removed:
                self.scope.state = "removed"

        @asynccontextmanager
        async def actors():
            self.assertEqual(self.scope.state, "bound")
            self.scope.state = "active"
            yield
            self.scope.state = "finished"

        async def offline(*args):
            self.calls.append("offline")
            self.scope.state = "bound"
            return "fixture", "target", "genesis", self.review

        async def seed(*args):
            self.assertEqual(self.scope.state, "active")
            self.assertEqual(args[-1], self.scope.deadline)
            self.assertIs(args[-3], self.observer)
            self.calls.append("seed")
            return "history", "position"

        async def run(lease, point):
            self.lease.prepare.assert_awaited_once()
            self.assertIs(lease, self.lease)
            self.assertFalse(lease.used)
            lease.used = True
            self.calls.append(point)
            return point, "original"

        self.scope.actors = actors
        self.trial = AsyncMock(side_effect=run)
        self.factory = Mock(return_value=self.lease)
        self.enterContext(patch.multiple(case, digest=Mock(return_value="config"), reservation=holder,
                                        offline=offline, predecessor=seed, OwnerLease=self.factory,
                                        Rundown=Mock(return_value=self.observer), trial=self.trial))
        self.output = self.enterContext(patch("builtins.print"))

    async def exercise(self, point):
        await case.exercise(self.root, point, self.root / "config", self.bundle, "verifier")

    async def success(self, point):
        await self.exercise(point)
        self.assertEqual(self.calls, ["reserve", "offline", "seed", point, "stop"])
        self.assertEqual(self.factory.call_args.args[4:6], ("history", "position"))
        self.assertIs(self.factory.call_args.kwargs["collect_clr"], self.observer)
        self.trial.assert_awaited_once_with(self.lease, point)
        self.assertEqual(self.output.call_count, 2 if point in ("BEFORE", "AFTER") else 1)

    async def test_before(self):
        await self.success("BEFORE")

    async def test_after(self):
        await self.success("AFTER")

    async def test_cancel_not_interruption(self):
        await self.success("CANCEL")

    async def test_unknown_case_refused_before_reservation(self):
        with self.assertRaises(Hold):
            await self.exercise("BOTH")
        self.assertEqual(self.calls, [])

    async def test_wrong_config_refused_before_reservation(self):
        self.review.config = "other"
        with self.assertRaises(Hold):
            await self.exercise("BEFORE")
        self.assertEqual(self.calls, [])

    async def test_mismatched_point(self):
        self.trial.side_effect = None
        self.trial.return_value = ("BEFORE", "original")
        self.lease.used = True
        with self.assertRaises(Hold):
            await self.exercise("AFTER")
        self.output.assert_not_called()

    async def test_no_retry_or_success_on_uncertain_exit(self):
        self.trial.side_effect = asyncio.TimeoutError()
        with self.assertRaises(asyncio.TimeoutError):
            await self.exercise("BEFORE")
        self.trial.assert_awaited_once()
        self.assertEqual(self.scope.state, "active")
        self.output.assert_not_called()

    async def test_observer_pending(self):
        self.observer.pending = True
        with self.assertRaises(Hold):
            await self.exercise("AFTER")
        self.assertEqual(self.scope.state, "active")
        self.output.assert_not_called()

    async def test_missing_removal(self):
        self.removed = False
        with self.assertRaises(Hold):
            await self.exercise("AFTER")
        self.output.assert_not_called()

    def test_wrong_build_pin(self):
        with patch.object(case, "digest", return_value="b"*64), self.assertRaises(Hold):
            case.expected_build(self.root, "f"*40, "a"*64)


if __name__ == "__main__":
    unittest.main()
