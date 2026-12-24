"""Offline orchestration checks. No child, registry, console, or fixture writes."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

import replay_case as case
from owner_preflight import Hold
import controller
import replay_host
import replay_trial
from replay_lease import ReplayLease
from replay_host import cleanup
from replay_reservation import Scope
import windows_channel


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
        self.output.assert_called_once_with("HOLD TRIAL_FIRST", "TRIAL", "UNSETTLED", flush=True)

    async def test_no_retry_or_success_on_uncertain_exit(self):
        self.trial.side_effect = asyncio.TimeoutError()
        with self.assertRaises(asyncio.TimeoutError):
            await self.exercise("BEFORE")
        self.trial.assert_awaited_once()
        self.assertEqual(self.scope.state, "active")
        self.output.assert_called_once_with("HOLD TRIAL_FIRST", "TRIAL", "TIMEOUT", flush=True)

    async def test_observer_pending(self):
        self.observer.pending = True
        with self.assertRaises(Hold):
            await self.exercise("AFTER")
        self.assertEqual(self.scope.state, "active")
        self.output.assert_called_once_with("HOLD TRIAL_FIRST", "TRIAL", "UNSETTLED", flush=True)

    async def test_missing_removal(self):
        self.removed = False
        with self.assertRaises(Hold):
            await self.exercise("AFTER")
        self.output.assert_not_called()

    async def test_trial_error_precedes_unconfirmed_holder_cleanup(self):
        raw = Hold("secret\nHOLD PRIMARY STOP_BARRIER")
        self.trial.side_effect = raw
        self.scope.raw = b"private"
        proc = Mock(returncode=1, wait=AsyncMock(return_value=1))
        proc.stdout.read = AsyncMock(return_value=b"")
        proc.stderr.read = AsyncMock(return_value=(
            b"HOLD PRIMARY STOP_BARRIER\r\nHOLD RESERVATION_CLEANUP\r\nHOLD RESERVATION STOP_BARRIER\r\n"))
        self.scope.proc = proc

        @asynccontextmanager
        async def holder(*args):
            try:
                yield self.scope
            except BaseException as primary:
                with cleanup(primary, "unconfirmed"):
                    await Scope.close(self.scope)
                raise

        with patch.object(case, "reservation", holder), self.assertRaises(Hold) as raised:
            await self.exercise("BEFORE")
        self.assertIs(raised.exception, raw)
        self.assertTrue(raw.__notes__)
        self.trial.assert_awaited_once()
        proc.stdin.write.assert_not_called()
        proc.stdin.close.assert_called_once()
        self.assertEqual(self.output.call_args_list, [
            call("HOLD TRIAL_FIRST", "TRIAL", "REFUSED", flush=True),
            call("HOLD PRIMARY STOP_BARRIER"), call("HOLD RESERVATION_CLEANUP"),
            call("HOLD RESERVATION STOP_BARRIER")])

    async def test_report_failure_preserves_primary(self):
        raw = Hold("sensitive")
        self.trial.side_effect = raw
        self.output.side_effect = BrokenPipeError()
        with self.assertRaises(Hold) as raised:
            await self.exercise("BEFORE")
        self.assertIs(raised.exception, raw)
        self.assertEqual(self.scope.state, "active")

    async def test_cancel_preserved(self):
        self.trial.side_effect = asyncio.CancelledError("private")
        with self.assertRaises(asyncio.CancelledError):
            await self.exercise("BEFORE")
        self.output.assert_called_once_with("HOLD TRIAL_FIRST", "TRIAL", "CANCELLED", flush=True)

    async def test_pretrial_error_has_no_trial_label(self):
        self.lease.prepare.side_effect = Hold("unrelated")
        with self.assertRaises(Hold):
            await self.exercise("BEFORE")
        self.trial.assert_not_awaited()
        self.output.assert_not_called()

    async def test_host_and_client_sites_use_only_mocks(self):
        lease = SimpleNamespace(package=self.root, fixture=SimpleNamespace(registry=self.root),
                                client=self.root, root=self.root, before_client=AsyncMock())
        process_api = SimpleNamespace(Popen=Mock(side_effect=OSError("sensitive")), PIPE=-1,
                                      DEVNULL=-2, CREATE_NEW_PROCESS_GROUP=0)
        with patch.object(replay_host, "subprocess", process_api):
            try:
                replay_host.Foreground(lease, None).start()
            except OSError as exc:
                self.assertEqual(case.first_failure(exc), ("HOST_LAUNCH", "OS_ERROR"))
            else:
                self.fail("expected synthetic launch refusal")
        process_api.Popen.assert_called_once()
        lease.modules = AsyncMock(return_value=())
        try:
            await ReplayLease.verify_host(lease, Mock(pid=1))
        except ValueError as exc:
            self.assertEqual(case.first_failure(exc), ("HOST_VERIFY", "VALUE"))
        else:
            self.fail("expected synthetic module refusal")
        create = AsyncMock(side_effect=OSError("sensitive"))
        with patch.object(controller, "asyncio", SimpleNamespace(
                create_subprocess_exec=create, subprocess=SimpleNamespace(PIPE=-1))):
            try:
                async with controller.client(lease, "hold"):
                    self.fail("unexpected client")
            except OSError as exc:
                self.assertEqual(case.first_failure(exc), ("CLIENT_LAUNCH", "OS_ERROR"))
        create.assert_awaited_once()

    async def test_route_history_and_exchange_sites(self):
        lease = SimpleNamespace(fixture=SimpleNamespace(root=self.root), root=self.root)
        try:
            replay_host.check_route(lease)
        except Hold as exc:
            self.assertEqual(case.first_failure(exc), ("ROUTE", "REFUSED"))
        else:
            self.fail("expected synthetic route refusal")
        lease.read = AsyncMock(side_effect=Hold("private"))
        lease.target = lease.verifier = None
        try:
            await ReplayLease.verified_history(lease)
        except Hold as exc:
            self.assertEqual(case.first_failure(exc), ("HISTORY", "REFUSED"))
        else:
            self.fail("expected synthetic history refusal")
        channel = SimpleNamespace(receive=AsyncMock(return_value="private"))
        try:
            await replay_trial.expect(channel, 0, "ARMED", "fixed")
        except Hold as exc:
            self.assertEqual(case.first_failure(exc), ("CONTROL_REPLY", "REPLY"))
        else:
            self.fail("expected synthetic reply refusal")

    def test_fixed_sites_and_reasons_only(self):
        def classify(fn, *args):
            try:
                fn(*args)
            except Exception as exc:
                return case.first_failure(exc)
            self.fail("expected error")
        host = Mock()
        host.stdout.readline.return_value = b"private"
        self.assertEqual(classify(replay_host.receipt, host, "operation", "id"),
                         ("HOST_RECEIPT", "FRAMING"))
        with patch.object(replay_host, "profile_path", side_effect=OSError("private")):
            self.assertEqual(classify(replay_host.profile_bytes), ("PROFILE", "OS_ERROR"))
        with patch.object(windows_channel, "_Kernel", side_effect=OSError("private")):
            self.assertEqual(classify(windows_channel.private_channel().__enter__),
                             ("CHANNEL_CREATE", "OS_ERROR"))
        for err in (ValueError("raw"), KeyError("raw"), TypeError("raw"), Hold("not retired\nraw"),
                    RuntimeError("x"*1000), Exception("raw")):
            self.assertNotIn("raw", " ".join(case.first_failure(err)))
        self.assertEqual(case.first_failure(Hold("not retired")), ("TRIAL", "RETIRE"))
        self.assertEqual(case.first_failure(Hold("not retired\nraw")), ("TRIAL", "REFUSED"))
        denied = OSError("private")
        denied.winerror = 5
        self.assertEqual(case.first_failure(denied), ("TRIAL", "ACCESS_DENIED"))
        denied.winerror = 12345
        self.assertEqual(case.first_failure(denied), ("TRIAL", "OS_ERROR"))

    def test_wrong_build_pin(self):
        with patch.object(case, "digest", return_value="b"*64), self.assertRaises(Hold):
            case.expected_build(self.root, "f"*40, "a"*64)


if __name__ == "__main__":
    unittest.main()
