"""Offline management envelope controls using only in-memory streams."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, call, patch

import controller


class ManagementDiagnostic(unittest.IsolatedAsyncioTestCase):
    async def observe(self, reply, rc, failure=None):
        lease = SimpleNamespace(package=Path("package"), root=Path("fixture"), target="selected")
        proc = SimpleNamespace(stdout=asyncio.StreamReader(), stderr=asyncio.StreamReader(),
                               stdin=None, returncode=rc, wait=AsyncMock(return_value=rc))
        proc.stdout.feed_data(json.dumps(reply).encode("utf-8"))
        proc.stdout.feed_eof()
        proc.stderr.feed_data(b"private-sentinel")
        proc.stderr.feed_eof()
        with patch.object(controller.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)) as start, \
                patch.object(controller, "writer_stage", "INITIAL_STATUS"), patch("builtins.print") as output:
            query = controller.manage(lease, "status", "--replay-id", "private-sentinel")
            if failure:
                with self.assertRaisesRegex(RuntimeError, failure):
                    await query
            else:
                self.assertEqual(await query, reply["data"])
            self.assertEqual(controller.writer_stage, "STATUS_REPLY" if failure == self.refusal else "INITIAL_STATUS")
        start.assert_awaited_once()
        proc.wait.assert_awaited_once()
        self.assertTrue(proc.stdout.at_eof() and proc.stderr.at_eof())
        output.assert_any_call("status", "exit", rc)
        self.assertNotIn("private-sentinel", repr(output.call_args_list))
        return output.call_args_list

    refusal = "^management failure, do not retry mutations$"

    async def test_known_nested_codes(self):
        for code in ("REPLAY_IN_PROGRESS", "PROJECTOR_UNAVAILABLE", "SERVICE_OPERATION_REQUIRED",
                     "PROJECTION_RECOVERY_REQUIRED", "EVENT_LOG_PERSISTENCE_FAILED", "IO_ERROR",
                     "INTERNAL_ERROR", "DURABILITY_UNCERTAIN"):
            with self.subTest(code=code):
                error = dict(code=code, message="private-sentinel", retryable=False,
                             details={"path": "private-sentinel"})
                calls = await self.observe(dict(ok=False, data=None, error=error), 6, self.refusal)
                self.assertEqual(calls[-1], call("status", code))

    async def test_unknown_or_malformed_stays_redacted(self):
        for error in (None, [], "private-sentinel", {}, {"code": None}, {"code": 6}, {"code": True},
                      {"code": ["IO_ERROR"]}, {"code": {"value": "IO_ERROR"}}, {"code": "io_error"},
                      {"code": "IO_ERROR\nprivate-sentinel"}, {"code": "private-sentinel"}):
            with self.subTest(error=error):
                calls = await self.observe(dict(ok=False, code="IO_ERROR", error=error), 6, self.refusal)
                self.assertEqual(calls[-1], call("status", "REDACTED"))

    async def test_exit_and_envelope_are_independent(self):
        for ok in (True, None, 0):
            calls = await self.observe(dict(ok=ok, error={"code": "IO_ERROR"}), 6, self.refusal)
            self.assertEqual(calls[-1], call("status", "REDACTED"))
        calls = await self.observe(dict(ok=False, error={"code": "IO_ERROR"}), 0, self.refusal)
        self.assertEqual(calls[-1], call("status", "IO_ERROR"))

    async def test_success_requires_original_target(self):
        await self.observe(dict(ok=True, data={"target": "selected"}, error=None), 0)
        await self.observe(dict(ok=True, data={"target": "other"}, error=None), 0, "^management binding$")


if __name__ == "__main__":
    unittest.main()
