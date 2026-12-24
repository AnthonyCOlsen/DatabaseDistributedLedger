"""No process, registry, filesystem fixture, account or trace session."""
import asyncio
import hashlib
import json
from pathlib import Path
from uuid import UUID
import unittest
from unittest.mock import AsyncMock, Mock, patch

from owner_preflight import Hold
from replay_predecessor import Rundown
import replay_reservation as owner


class ReservationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.scope = "8287fb49-8c14-44f6-8304-683e10651378"
        self.root = Path("example")
        self.profile = dict(version=1, scope_id=self.scope, pipe_name="uddl-replay-"+UUID(self.scope).hex,
                            service_principal="mock", root=str(self.root))
        self.raw = json.dumps(self.profile).encode()
        self.header = {k:self.profile[k] for k in ("scope_id", "pipe_name", "service_principal")}
        self.header["profile_sha256"] = hashlib.sha256(self.raw).hexdigest()
        self.proc = Mock(returncode=None)
        self.proc.wait = AsyncMock(return_value=0)
        self.proc.stdin.drain = AsyncMock()
        self.proc.stdout.readline = AsyncMock(side_effect=[
            f"VERIFIED {self.scope}\r\n".encode(), f"REMOVED {self.scope}\r\n".encode()])
        self.proc.stdout.read = self.proc.stderr.read = AsyncMock(return_value=b"")
        self.holder = owner.Scope(self.proc, self.root, self.profile, self.raw, "offline")
        self.file = self.root / "registry/registry.json"
        self.get = self.enterContext(patch.object(owner, "value", return_value=self.raw))
        self.enterContext(patch.object(owner, "digest", return_value="e"*64))

    def verify(self, data):
        return owner.verify_profile(json.dumps(data).encode(), self.raw, self.root)

    def test_profile(self):
        self.assertEqual(self.verify(self.header), self.profile)

    def test_profile_tamper(self):
        for k, v in (("scope_id", str(UUID(int=1))), ("pipe_name", "uddl-ledger-service-v1"),
                     ("service_principal", "other"), ("profile_sha256", "0"*64), ("extra", 4)):
            with self.assertRaises(Hold):
                self.verify({**self.header, k:v})
        self.root = Path("other")
        with self.assertRaises(Hold):
            self.verify(self.header)

    def test_bounded(self):
        for n, m in ((1025, 1), (1, 4097)):
            with self.assertRaises(Hold):
                owner.verify_profile(b"x"*n, b"x"*m, self.root)

    async def test_verified_closed(self):
        await self.holder.bind(self.file)
        async with self.holder.actors():
            self.assertEqual(self.holder.state, "active")
        await self.holder.close()
        self.assertEqual(self.holder.state, "removed")
        self.assertEqual([c.args[0] for c in self.proc.stdin.write.call_args_list],
                         [f"BOUND {self.scope} {'e'*64}\n".encode(), f"STOPPED {self.scope}\n".encode()])
        with self.assertRaises(Hold):
            await self.holder.close()
        self.assertEqual(self.proc.stdin.write.call_count, 2)

    async def test_unconfirmed_actors_keep_reservation(self):
        await self.holder.bind(self.file)
        with self.assertRaisesRegex(ValueError, "primary"):
            async with self.holder.actors():
                raise ValueError("primary")
        with self.assertRaises(Hold):
            await self.holder.close()
        self.assertEqual(self.proc.stdin.write.call_count, 1)
        self.proc.stdin.close.assert_called_once()

    async def test_wrong_path(self):
        with self.assertRaises(Hold):
            await self.holder.bind(self.root / "registry.json")
        self.proc.stdin.write.assert_not_called()

    async def test_changed_value(self):
        await self.holder.bind(self.file)
        self.get.return_value = b"changed"
        with self.assertRaises(Hold):
            await self.holder.close()
        self.assertEqual(self.proc.stdin.write.call_count, 1)

    async def test_early_exit(self):
        self.proc.returncode = 0
        with self.assertRaises(Hold):
            await self.holder.bind(self.file)
        self.proc.stdin.write.assert_not_called()

    async def test_wrong_receipt(self):
        self.proc.stdout.readline.side_effect = [b"VERIFIED other\r\n"]
        with self.assertRaises(Hold):
            await self.holder.bind(self.file)
        with self.assertRaises(Hold):
            await self.holder.close()
        self.assertEqual(self.proc.stdin.write.call_count, 1)

    async def test_exit_hold(self):
        await self.holder.bind(self.file)
        self.proc.wait.return_value = 1
        with self.assertRaises(Hold):
            await self.holder.close()
        self.assertNotEqual(self.holder.state, "removed")

    async def test_no_reported_cleanup(self):
        await self.holder.bind(self.file)
        self.proc.stdout.readline.side_effect = [b""]
        with self.assertRaises(Hold):
            await self.holder.close()
        self.assertNotEqual(self.holder.state, "removed")

    async def test_observer(self):
        tool, assembly = Path("observer"), Path("Ledger")
        proc = Mock(returncode=0)
        with patch("replay_predecessor.digest", return_value="abc"), \
                patch("replay_predecessor.asyncio.create_subprocess_exec", AsyncMock(return_value=proc)):
            ok = b"REPLAY_CLR_MATCH_NO_LOSS_STOPPED\r\n"
            for code, out, err in [(0, ok, b""), (1, ok, b""), (0, b"other", b""), (0, ok, b"unexpected")]:
                probe = Rundown(tool, "abc", assembly, "abc", deadline=asyncio.get_running_loop().time()+60)
                proc.returncode = code
                proc.communicate = AsyncMock(return_value=(out, err))
                if code or err or out != ok:
                    with self.assertRaises(Hold):
                        await probe(1, 2, assembly)
                    self.assertTrue(probe.pending)
                    with self.assertRaises(Hold):
                        await probe(1, 2, assembly)
                else:
                    self.assertEqual((await probe(1, 2, assembly))[-3:],
                                     ("CLR_LEDGER_MATCH", "NO_LOSS", "STOPPED"))
                    self.assertFalse(probe.pending)
                proc.communicate.assert_awaited_once()
