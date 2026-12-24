"""In-memory observer transport and owner deadline checks only."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, Mock, patch

from owner_preflight import Hold
import replay_reservation
from replay_predecessor import Rundown


class Settlement(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.loop = asyncio.get_running_loop()
        self.proc = Mock(returncode=None)
        self.proc.wait = AsyncMock()
        self.launched = asyncio.Event()
        self.complete = asyncio.Event()
        self.result = b"REPLAY_CLR_MATCH_NO_LOSS_STOPPED\r\n", b""

        async def communicate():
            self.launched.set()
            await self.complete.wait()
            return self.result

        self.proc.communicate = AsyncMock(side_effect=communicate)
        self.spawn = self.enterContext(patch("replay_predecessor.asyncio.create_subprocess_exec",
                                            AsyncMock(return_value=self.proc)))
        self.enterContext(patch("replay_predecessor.digest", return_value="p"))
        self.assembly = Path("library")
        self.probe = Rundown(Path("collector"), "p", self.assembly, "p", deadline=self.loop.time()+60)

    def exit(self, rc=0):
        self.proc.returncode = rc
        self.complete.set()

    async def test_insufficient_reserve(self):
        self.probe.deadline = self.loop.time()+7
        with self.assertRaises(Hold):
            await self.probe(11, 22, self.assembly)
        self.spawn.assert_not_awaited()

    async def test_drain_after_cancel(self):
        task = asyncio.create_task(self.probe(11, 22, self.assembly))
        await self.launched.wait()
        task.cancel()
        self.loop.call_soon(self.exit)
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(self.probe.pending)
        self.assertTrue(self.probe.work.done())
        self.proc.terminate.assert_not_called()

    async def test_deadline_preserved_after_delayed_exit(self):
        self.probe.deadline = self.loop.time()+8.10
        async def late(*args, **kwargs):
            self.exit()
        with patch("replay_predecessor.asyncio.wait", side_effect=late):
            with self.assertRaises(TimeoutError):
                await self.probe(11, 22, self.assembly)
        self.proc.terminate.assert_not_called()
        self.assertTrue(self.probe.pending)
        with self.assertRaises(Hold):
            await self.probe(11, 22, self.assembly)
        self.spawn.assert_awaited_once()

    async def after_grace(self, refusal, unobserved):
        if refusal:
            self.proc.terminate.side_effect = PermissionError()
        if unobserved:
            self.proc.wait.side_effect = TimeoutError()
        else:
            self.proc.wait.side_effect = lambda: self.exit(1)
        with patch("replay_predecessor.asyncio.wait", AsyncMock()):
            task = asyncio.create_task(self.probe(11, 22, self.assembly))
            await self.launched.wait()
            task.cancel("primary")
            with self.assertRaises(asyncio.CancelledError) as error:
                await task
        self.assertEqual(str(error.exception), "primary")
        notes = " ".join(error.exception.__notes__)
        self.assertIn("trace closure unconfirmed", notes)
        self.assertEqual("drain unconfirmed" in notes, unobserved)
        self.assertEqual(self.probe.stop, "uncertain" if refusal else "requested")
        self.assertTrue(self.probe.pending)
        with self.assertRaises(Hold):
            await self.probe(11, 22, self.assembly)
        self.spawn.assert_awaited_once()
        self.proc.terminate.assert_called_once_with()
        self.proc.wait.assert_awaited_once()
        self.proc.kill.assert_not_called()
        self.assertIs(self.probe.child, self.proc)
        if unobserved:
            self.exit(1)
            await self.probe.work

    async def test_observer_only(self):
        await self.after_grace(False, False)

    async def test_refused_then_exit(self):
        await self.after_grace(True, False)

    async def test_uncertain_exit(self):
        await self.after_grace(False, True)

    async def test_refused_and_uncertain_exit(self):
        await self.after_grace(True, True)

    async def test_launch_failed(self):
        self.spawn.side_effect = FileNotFoundError("original")
        with self.assertRaisesRegex(FileNotFoundError, "original"):
            await self.probe(11, 22, self.assembly)
        self.proc.terminate.assert_not_called()
        self.assertTrue(self.probe.pending)


class OwnerBudget(IsolatedAsyncioTestCase):
    async def test_single_budget(self):
        loop = asyncio.get_running_loop()
        start = loop.time()
        events = []

        @asynccontextmanager
        async def holder(*args):
            events.append("start")
            try:
                yield SimpleNamespace(deadline=args[-1])
            finally:
                events.append("close")

        with patch.object(replay_reservation, "_holder", holder):
            async with replay_reservation.reservation(None, None, None, None, None) as scope:
                self.assertLessEqual(start + 2010, scope.deadline)
                self.assertLessEqual(scope.deadline, loop.time() + 2010)
            with self.assertRaises(Hold):
                async with replay_reservation.reservation(None, None, None, None, None) as scope:
                    scope.deadline += 1
        self.assertEqual(events, ["start", "close", "start", "close"])
