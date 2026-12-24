"""Offline protocol tests only. No Windows APIs, filesystem fixtures or process starts."""
import io
import json
import unittest
from unittest.mock import AsyncMock, Mock, patch
from contextlib import nullcontext
import time

import replay_host
from windows_channel import Channel
from test_windows_channel import Memory
from types import SimpleNamespace
from uuid import UUID

from owner_preflight import Hold
from replay_evidence import parse_notice
from replay_trial import before_recovery_open, expect


def uid(n):
    return str(UUID(int=n))


class Receipt(unittest.TestCase):
    start = "service.host_created"
    stop = "service.stopped"
    healthy = dict(ok=True, operation=start, registry_id="private-id", degraded=False,
                   contexts=1, configured_contexts=1)

    def read(self, fields, operation=start, *phase):
        line = (json.dumps(fields) + "\n").encode()
        replay_host.receipt(SimpleNamespace(stdout=io.BytesIO(line)), operation, "private-id", *phase)

    def test_success_silent(self):
        with patch("builtins.print") as report:
            self.read(self.healthy)
            self.read(dict(ok=True, operation=self.stop, registry_id="private-id"), self.stop, "RECOVERY")
        report.assert_not_called()

    def test_failure_receipts_without_registry(self):
        for operation, code, op, label in (
            (self.start, "EVENT_LOG_PERSISTENCE_FAILED", "OP_MATCH", "CODE_EVENT_LOG"),
            ("service.run", "IO_ERROR", "OP_MISMATCH_RUN", "CODE_IO"),
            ("service.run", "INTERNAL_ERROR", "OP_MISMATCH_RUN", "CODE_INTERNAL"),
            ("service.run", "SERVICE_CONFIGURATION_UNAVAILABLE", "OP_MISMATCH_RUN", "CODE_CONFIGURATION"),
            ("service.run", "SERVICE_REGISTRY_INVALID", "OP_MISMATCH_RUN", "CODE_REGISTRY"),
            ("service.run", "SERVICE_IDENTITY_REQUIRED", "OP_MISMATCH_RUN", "CODE_IDENTITY"),
            ("service.run", "SERVICE_BINDING_MISMATCH", "OP_MISMATCH_RUN", "CODE_BINDING"),
        ):
            with self.subTest(code=code), patch("builtins.print") as report:
                with self.assertRaisesRegex(Hold, "^host receipt$"):
                    self.read(dict(ok=False, operation=operation, code=code), self.start, "ARMED")
                report.assert_called_once_with("HOLD HOST_RECEIPT", "ARMED", "EXPECT_HOST_CREATED",
                                               "OK_FALSE", op, "REGISTRY_ABSENT", label, flush=True)

    def test_distinct_binding_failures_and_redaction(self):
        for delta, ok, op, registry in (
            (dict(ok=1), "OK_INVALID", "OP_MATCH", "REGISTRY_MATCH"),
            (dict(operation="private\nvalue"), "OK_TRUE", "OP_MISMATCH", "REGISTRY_MATCH"),
            (dict(registry_id="private-path"), "OK_TRUE", "OP_MATCH", "REGISTRY_MISMATCH"),
        ):
            with self.subTest(delta=delta), patch("builtins.print") as report:
                with self.assertRaisesRegex(Hold, "^host receipt$"):
                    self.read({**self.healthy, **delta, "code": "bad\nHOLD", "message": "private"})
                report.assert_called_once_with("HOLD HOST_RECEIPT", "PREDECESSOR", "EXPECT_HOST_CREATED",
                                               ok, op, registry, "CODE_OTHER", flush=True)

    def test_stop_failure_preserves_missing_field(self):
        with patch("builtins.print") as report, self.assertRaises(KeyError) as caught:
            self.read(dict(ok=True, operation=self.stop, code=["private"]), self.stop, "RECOVERY")
        self.assertEqual(caught.exception.args, ("registry_id",))
        report.assert_called_once_with("HOLD HOST_RECEIPT", "RECOVERY", "EXPECT_STOPPED",
                                       "OK_TRUE", "OP_MATCH", "REGISTRY_ABSENT", "CODE_OTHER", flush=True)

    def test_reporting_failure_preserves_binding_and_health(self):
        with patch("builtins.print", side_effect=OSError("sink")):
            with self.assertRaisesRegex(Hold, "^host receipt$"):
                self.read(dict(ok=False))
            with self.assertRaisesRegex(Hold, "^single healthy host required$"):
                self.read(dict(self.healthy, degraded=True))


class Publication(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.previous = dict(id=uid(7), generation=uid(8))
        self.parts = ["BEFORE", uid(1), uid(2), uid(3), uid(4), uid(5),
                      ".uddl-projection-" + "f"*32 + ".stage", "a"*128, "b"*128, uid(6)]

    def parse(self, parts, selected="BEFORE"):
        return parse_notice(" ".join(parts), selected, uid(6), uid(1), self.previous)

    def test_only_exact_notice(self):
        for point in ("BEFORE", "AFTER"):
            self.assertEqual(self.parse([point, *self.parts[1:]], point).point, point)
        for parts in (self.parts[1:], self.parts[:-1], [*self.parts, "other"],
                      [*self.parts, ""], ["", *self.parts], ["X"*640]):
            with self.assertRaises((Hold, ValueError)):
                self.parse(parts)

    def test_binding(self):
        for index, wrong in ((0, "AFTER"), (1, uid(10)), (2, uid(8)), (3, uid(7)),
                             (4, uid(0)), (5, uid(11).upper()), (5, uid(5).replace("-", "")),
                             (6, "../" + self.parts[6]), (6, self.parts[6].upper()),
                             (6, self.parts[6].replace("f"*32, "0"*32)),
                             (7, "A"*128), (7, "a"*127), (8, "a"*128), (8, "b"*129),
                             (9, uid(1)), (9, uid(6) + "\r"), (9, uid(6) + "\n")):
            with self.subTest(field=index, value=wrong):
                changed = self.parts[:]
                changed[index] = wrong
                with self.assertRaises((Hold, ValueError)):
                    self.parse(changed)

    async def test_admission_is_separate(self):
        channel = SimpleNamespace(receive=AsyncMock(return_value="RELEASED " + uid(6)))
        await expect(channel, 99, "RELEASED", uid(6))
        channel.receive.assert_awaited_once_with(128, 99)
        for line in ("CANCELED " + uid(6), " ".join(self.parts), "RELEASED " + uid(1)):
            channel.receive.return_value = line
            with self.assertRaises(Hold):
                await expect(channel, 99, "RELEASED", uid(6))

    async def test_restart_gate(self):
        cut = self.parse(self.parts)
        item = dict(state="pending", replay_id=cut.replay, result_generation=None)
        projection = dict(read_gate=dict(state="blocked"), generation=None, state="rebuilding")
        state = dict(projection=projection, replay_lookup=dict(result="found", replay=item))
        with patch("replay_trial.manage", new=AsyncMock(return_value=state)) as manage:
            self.assertFalse(await before_recovery_open(None, cut, None))
            manage.assert_awaited_once_with(None, "status", "--replay-id", cut.replay)
            for change in (dict(generation=cut.generation), dict(state="ready"), dict(read_gate=dict(state="open"))):
                with patch.dict(projection, change), self.assertRaises(Hold):
                    await before_recovery_open(None, cut, None)
            for change in (dict(result_generation=cut.generation), dict(replay_id=uid(11)), dict(state="failed")):
                with patch.dict(item, change), self.assertRaises(Hold):
                    await before_recovery_open(None, cut, None)


class TransportLimits(unittest.IsolatedAsyncioTestCase):
    async def test_quiet_and_publication_lengths(self):
        fake = Memory()
        ch = Channel(fake, 7, 9, fake)
        ch.used = True
        end = time.monotonic() + 5
        ch.require_quiet(end)
        fake.data[:] = b"A"*639 + b"\n"
        with self.assertRaises(ValueError):
            ch.require_quiet(end)
        self.assertEqual(await ch.receive(640, end), "A"*639)
        for bound in (128, 640):
            fake.data[:] = b"A"*bound + b"\n"
            with self.assertRaises(ValueError):
                await ch.receive(bound, end)
        with self.assertRaises(ValueError):
            await ch.receive(641, end)
        ch.owner = Mock()
        ch.disconnect()
        ch.disconnect()
        ch.owner.close.assert_called_once_with()
        with self.assertRaises(RuntimeError):
            ch.require_quiet(end)

    async def test_early_eof_is_not_expiry(self):
        fake = Memory()
        ch = Channel(fake, 7, 9, fake)
        ch.used = True
        pipe_error = OSError()
        pipe_error.winerror = 109
        with patch.object(ch, "require_quiet", side_effect=pipe_error):
            now = time.monotonic()
            with self.assertRaises(OSError):
                await ch.expect_expiry(now + 120, now + 125)
            await ch.expect_expiry(now - 1, now + 4)
            pipe_error.winerror = 5
            with self.assertRaises(OSError):
                await ch.expect_expiry(now - 1, now + 4)


class InterruptionCleanup(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # No launch, system handle, signal, Windows API, or live control pipe.
        self.proc = Mock(pid=17, returncode=None)
        self.proc.poll.side_effect = lambda: self.proc.returncode
        self.proc.stdout.read.return_value = b""
        self.control = Mock()
        self.kernel = Mock()
        self.kernel.OpenProcess.return_value = 23
        self.kernel.CloseHandle.return_value = True
        self.kernel.TerminateProcess.return_value = False
        self.lease = SimpleNamespace(fixture=SimpleNamespace(registry_id="id"),
                                     pending_read=False, read=AsyncMock(side_effect=["route", None, None]),
                                     verify_build=AsyncMock(), before_host=AsyncMock(), verify_host=AsyncMock())
        self.wait = AsyncMock(side_effect=self.clean_stop)
        self.order = []
        self.control.disconnect.side_effect = lambda: self.order.append("disconnect")
        self.proc.send_signal.side_effect = lambda event: self.order.append("stop")
        for ctx in (
            patch.object(replay_host, "private_channel", return_value=nullcontext(self.control)),
            patch.object(replay_host.Foreground, "start", new=lambda owner: setattr(owner, 'child', self.proc)),
            patch.object(replay_host.c, "WinDLL", return_value=self.kernel, create=True),
            patch.object(replay_host.signal, "CTRL_BREAK_EVENT", 1, create=True),
            patch.object(replay_host, "wait_exit", self.wait),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)

    def clean_stop(self, proc, deadline):
        self.assertIs(proc, self.proc)
        self.assertLessEqual(deadline, time.monotonic() + 30)
        self.proc.returncode = 0

    async def attempt(self):
        async with replay_host.foreground(self.lease, "route", armed=True) as owner:
            self.owner = owner
            await owner.interrupt(time.monotonic() + 120)

    def check_one_call(self):
        self.kernel.OpenProcess.assert_called_once_with(1, False, self.proc.pid)
        self.kernel.TerminateProcess.assert_called_once_with(23, 0x5A17)
        self.kernel.CloseHandle.assert_called_once_with(23)
        self.control.disconnect.assert_called_once_with()
        self.proc.stdout.close.assert_called_once_with()

    async def test_receipt_phase_tracks_armed_and_unarmed_hosts(self):
        for armed, phase in ((True, "ARMED"), (False, "RECOVERY")):
            self.proc.returncode = None
            self.lease.read = AsyncMock(side_effect=["route", None, None])
            async with replay_host.foreground(self.lease, "route", armed=armed):
                pass
            start, stop = self.lease.read.await_args_list[1:]
            self.assertEqual(start.args, (replay_host.receipt, self.proc, "service.host_created", "id", phase))
            self.assertEqual(stop.args, (replay_host.receipt, self.proc, "service.stopped", "id", phase))

    async def test_explicit_refusal_while_live(self):
        with self.assertRaisesRegex(Hold, "^interruption refused$") as caught:
            await self.attempt()
        self.assertFalse(getattr(caught.exception, "__notes__", []))
        self.assertEqual(self.owner.termination, "refused")
        self.assertEqual(self.order, ["disconnect", "stop"])
        self.proc.send_signal.assert_called_once_with(1)
        self.wait.assert_awaited_once()
        self.lease.read.assert_awaited_with(replay_host.receipt, self.proc, "service.stopped", "id", "ARMED")
        self.check_one_call()

    async def test_refusal_and_cleanup_failure_preserve_first_error(self):
        self.kernel.CloseHandle.return_value = False
        self.control.disconnect.side_effect = OSError("pipe")
        self.wait.side_effect = TimeoutError("delayed stop")
        with self.assertRaisesRegex(Hold, "^interruption refused$") as caught:
            await self.attempt()
        self.assertEqual(caught.exception.__notes__, [
            "termination handle cleanup failed (Hold)", "control disconnect failed (OSError)",
            "foreground cleanup failed (TimeoutError)"])
        self.proc.send_signal.assert_called_once_with(1)
        self.check_one_call()

    async def test_refusal_already_exited(self):
        def exited(handle, status):
            self.proc.returncode = 1
            return False
        self.kernel.TerminateProcess.side_effect = exited
        with self.assertRaisesRegex(Hold, "^interruption refused$") as caught:
            await self.attempt()
        self.assertIn("foreground cleanup failed (Hold)", caught.exception.__notes__)
        self.proc.send_signal.assert_not_called()
        self.wait.assert_not_awaited()
        self.check_one_call()

    async def test_uncertain_call_waits_only(self):
        primary = OSError("uncertain")
        self.kernel.TerminateProcess.side_effect = primary
        self.wait.side_effect = TimeoutError("not confirmed")
        with self.assertRaises(OSError) as caught:
            await self.attempt()
        self.assertIs(caught.exception, primary)
        self.assertEqual(self.owner.termination, "unknown")
        self.assertIn("foreground cleanup failed (TimeoutError)", primary.__notes__)
        self.wait.assert_awaited_once()
        self.proc.send_signal.assert_not_called()
        with self.assertRaisesRegex(Hold, "not a live trial"):
            await self.owner.interrupt(time.monotonic() + 120)
        self.check_one_call()

    async def test_late_exit_cannot_rescue_trial(self):
        primary = TimeoutError("missed interruption")
        self.kernel.TerminateProcess.return_value = True

        def delayed(proc, deadline):
            self.assertIs(proc, self.proc)
            self.assertLessEqual(deadline, time.monotonic() + 30)
            if self.wait.await_count == 1:
                raise primary
            proc.returncode = 0x5A17

        self.wait.side_effect = delayed
        with self.assertRaises(TimeoutError) as caught:
            await self.attempt()
        self.assertIs(caught.exception, primary)
        self.assertEqual(self.owner.termination, "accepted")
        self.assertEqual(self.wait.await_count, 2)
        self.assertEqual(self.proc.returncode, 0x5A17)
        self.proc.send_signal.assert_not_called()
        self.check_one_call()

    async def test_accepted_still_live_after_cleanup(self):
        self.kernel.TerminateProcess.return_value = True
        self.wait.side_effect = [TimeoutError("primary"), TimeoutError("secondary")]
        with self.assertRaisesRegex(TimeoutError, "^primary$") as caught:
            await self.attempt()
        self.assertIn("foreground cleanup failed (TimeoutError)", caught.exception.__notes__)
        self.assertEqual(self.wait.await_count, 2)
        self.proc.send_signal.assert_not_called()
        self.check_one_call()

    async def test_confirmed_exit_no_extra_stop(self):
        self.kernel.TerminateProcess.return_value = True
        self.wait.side_effect = lambda proc, deadline: setattr(proc, "returncode", 0x5A17)
        self.lease.read.side_effect = ["route", None, b""]
        await self.attempt()
        self.assertEqual(self.owner.termination, "accepted")
        self.wait.assert_awaited_once()
        self.proc.send_signal.assert_not_called()
        self.check_one_call()


if __name__ == "__main__":
    unittest.main()
