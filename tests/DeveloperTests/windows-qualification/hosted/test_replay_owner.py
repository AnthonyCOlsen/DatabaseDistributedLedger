"""Pure mocks only. Never start a process or access a registry, console or service."""
import asyncio
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, Mock, patch
from uuid import UUID

import replay_owner as owner
from owner_preflight import Hold


class OwnerChecks(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.exe = Path.cwd() / "ledgerctl.exe"
        self.dll = self.exe.parent / "UserDimensions.Ledger.dll"
        self.f = NS(root=Path("database/trial/ABC"), service=Path("service/trial"),
                    checkpoint=Path("checkpoints/trial"), registry_id=str(UUID(int=1)), service_sid="example")
        self.target = dict(database_path=str(self.f.root.with_suffix(".DLDB")), instance_root=str(self.f.root),
                           instance_guid=str(UUID(int=2)), public_key_hex="ab", ledger_id_hex="cd",
                           genesis_sha512="ef")
        self.pins = {owner.WRITER: "a"*64, "sqlite3.dll": "b"*64, owner.LEDGER: "c"*64, "nethost.dll": "d"*64}
        self.helper = {owner.LEDGER: "c"*64}
        stock = {**self.pins, owner.LEDGER: "e"*64}
        self.manifest = dict(format="uddl-step2-build-package-v1", platform="win-x64",
                             nativeSelection="UDDL_NATIVE=1 UDDL_WIN_REGISTERED_WAL=1",
                             qualification="compile_and_link_only", tests="NOT_RUN", installed=False,
                             serviceStarted=False, files=[dict(path=k, sha256=v.upper()) for k, v in stock.items()],
                             wal=dict(installed=False, projector_sha256="a"*64, reader_sha256="b"*64))

    def test_inputs_only_explicit_route(self):
        reg, location, endpoint = owner.inputs(self.f, self.target, "trial_1")
        self.assertEqual((4, self.f.registry_id, self.f.service_sid, {"pipe_name": "trial_1"}),
                         (reg["version"], reg["registry_id"], reg["service_principal"], reg["endpoint"]))
        self.assertEqual(endpoint, {"version": 1, "pipe_name": "trial_1"})
        self.assertEqual(location, self.f.root / "ABC.DLDB.uddl-endpoint.json")
        row, = reg["databases"]
        self.assertIs(row["automatic_first_setup"], False)
        self.assertEqual(row["target"]["instance_id"], self.target["instance_guid"])

    def test_no_default_or_invalid_pipe(self):
        for pipe in ("uddl-ledger-service-v1", "", "Trial", "x/", "x"*97):
            with self.assertRaises(Hold):
                owner.inputs(self.f, self.target, pipe)

    def test_target_mismatch(self):
        with self.assertRaises(Hold):
            owner.inputs(self.f, dict(self.target, database_path="different"), "trial")

    def test_actual_writer_role(self):
        self.assertEqual(owner.package_binding(self.manifest, self.pins, self.helper), "a"*64)

    def test_package_mismatch(self):
        for name in (owner.WRITER, "sqlite3.dll", "nethost.dll", owner.LEDGER, "extra"):
            with self.assertRaises(Hold):
                owner.package_binding(self.manifest, {**self.pins, name: "f"*64}, self.helper)

    def test_wrong_build(self):
        for key, value in (("platform", "linux"), ("installed", True), ("nativeSelection", "UDDL_NATIVE=1"),
                           ("serviceStarted", True), ("files", self.manifest["files"]*2)):
            with self.assertRaises(Hold):
                owner.package_binding({**self.manifest, key: value}, self.pins, self.helper)

    def test_zero_projector(self):
        m = deepcopy(self.manifest)
        m["files"][0]["sha256"] = m["wal"]["projector_sha256"] = "0"*64
        with self.assertRaises(Hold):
            owner.package_binding(m, {**self.pins, owner.WRITER: "0"*64}, self.helper)

    def test_assembly_attribution(self):
        row = dict(pid=7, stamp=11, image=str(self.exe), modules=[str(self.exe)])
        receipt = (7, 11, self.dll, "c"*64, "CLR_LEDGER_MATCH", "NO_LOSS", "STOPPED")
        args = (7, self.exe, self.dll, "c"*64)
        self.assertEqual(owner.attribution(row, row, receipt, *args), (self.exe,))
        for i in range(len(receipt)):
            bad = (*receipt[:i], None, *receipt[i+1:])
            with self.assertRaises(Hold):
                owner.attribution(row, row, bad, *args)
        for bad in (dict(pid=8), dict(stamp=12), dict(image="other"), dict(modules=[])):
            with self.assertRaises(Hold):
                owner.attribution(row, {**row, **bad}, receipt, *args)

    async def test_probe_ack(self):
        p = Mock(pid=7, returncode=None)
        p.stdout.readline = AsyncMock(side_effect=[b"READY 7\r\n", b"BREAK 7\r\n"])
        with patch.object(owner.signal, "CTRL_BREAK_EVENT", 1, create=True):
            await owner.console_exchange(p)
        p.send_signal.assert_called_once_with(1)

    async def test_probe_wrong_or_gone(self):
        for code, response in ((None, b"READY 8\r\n"), (0, b"READY 7\r\n")):
            p = Mock(pid=7, returncode=code)
            p.stdout.readline = AsyncMock(return_value=response)
            with self.assertRaises(Hold):
                await owner.console_exchange(p)
            p.send_signal.assert_not_called()

    async def test_wrong_break_no_retry(self):
        p = Mock(pid=7, returncode=None)
        p.stdout.readline = AsyncMock(side_effect=[b"READY 7\r\n", b"BREAK 8\r\n"])
        with patch.object(owner.signal, "CTRL_BREAK_EVENT", 1, create=True), self.assertRaises(Hold):
            await owner.console_exchange(p)
        p.send_signal.assert_called_once_with(1)

    def lease(self):
        self.f.client = self.exe
        self.f.registry = Path("registry/trial/registry.json")
        lease = owner.OwnerLease(self.f, self.exe.parent, self.dll, self.target, {"a": 1}, {}, None,
                                 asyncio.get_running_loop().time()+10, approval=NS(package=self.pins),
                                 pipe="trial", checks=self.exe.parent, collect_clr=AsyncMock())
        lease.verify_build = AsyncMock()
        lease.verified_history = AsyncMock(return_value=lease.original_history)
        lease._command = AsyncMock(return_value=[self.exe])
        return lease

    async def test_preflight_required(self):
        lease = self.lease()
        with self.assertRaises(Hold):
            await lease.before_host()
        with self.assertRaises(Hold):
            await lease.before_client("hold")
        lease.collect_clr = None
        with self.assertRaises(Hold):
            await lease.prepare()
        self.assertFalse(lease.prepared)
        lease.verify_build.assert_not_called()

    async def test_preflight_order_and_once(self):
        for index in (None, 0, 1, 2, 3):
            replies = [b"RESERVED\r\n", b"ROUTED\r\n", b"", b"ROUTED\r\n"]
            if index is not None:
                replies[index] = b"wrong"
            lease = self.lease()
            with patch.object(owner, "os", NS(name="nt", environ={}, getpid=lambda: 9)), \
                    patch.object(owner, "probe", AsyncMock(side_effect=replies)) as check:
                if index is None:
                    await lease.prepare()
                    self.assertTrue(lease.prepared)
                    self.assertEqual([c.args[0][1] for c in check.call_args_list],
                                     ["reservation", "route", "console", "route"])
                else:
                    with self.assertRaises(Hold):
                        await lease.prepare()
                    self.assertFalse(lease.prepared)
                    self.assertEqual(check.await_count, index+1)
                with self.assertRaises(Hold):
                    await lease.prepare()
