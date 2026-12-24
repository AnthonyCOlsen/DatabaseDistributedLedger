"""Pure control tests. No Windows calls, filesystem setup or process launches."""
from contextlib import nullcontext
from pathlib import Path
import subprocess
import unittest
from unittest.mock import AsyncMock, Mock, call, patch
from uuid import UUID

import replay_pipe_control as pc


class PipeControl(unittest.IsolatedAsyncioTestCase):
    def test_sizes_and_mask_on_same_endpoint(self):
        with patch.object(pc, "query", side_effect=[(0xC0000004, 0, 0), (0, 56, 3)]) as query, \
                patch("builtins.print"):
            self.assertEqual(pc.verify_handle(19, True), 0xC0000004)
            self.assertEqual(query.call_args_list, [call(19, 128), call(19, 56)])
        with patch.object(pc, "query", return_value=(0, 56, 1)) as query:
            self.assertIsNone(pc.verify_handle(21, False))
            query.assert_called_once_with(21, 56)

    def test_reject_wrong_access_or_length(self):
        for duplex, result in [(True, (0, 56, 1)), (False, (0, 56, 3)),
                               (True, (1, 56, 3)), (True, (0, 55, 3))]:
            with patch.object(pc, "query", return_value=result), self.assertRaises(pc.Refusal):
                pc.verify_handle(1, duplex)

    def test_exact_exit(self):
        pc.verify_exit(True, 0, b"READY\r\n", b"")
        pc.verify_exit(False, 2, b"", b"InvalidDataException\n")
        for case in [(True, 0, b"READY\nextra", b""), (True, 0, b"DISABLED\n", b""),
                     (True, 1, b"READY\n", b""), (True, 0, b"READY\n", b"error"),
                     (False, 2, b"READY\n", b"InvalidDataException\n"),
                     (False, 2, b"", b"IOException\n"), (False, 0, b"", b"InvalidDataException\n")]:
            with self.assertRaises(pc.Refusal):
                pc.verify_exit(*case)

    async def test_protocol_and_boundaries(self):
        run, replay = UUID(int=1), UUID(int=2)
        for replies in ((f"ARMED {run}", f"CANCELED {run}"), (f"ARMED {replay}",),
                        (f"ARMED {run}", f"CANCELED {replay}")):
            channel = Mock(receive=AsyncMock(side_effect=replies))
            with patch.object(pc, "uuid4", side_effect=[run, replay]):
                if replies[-1] != f"CANCELED {run}":
                    with self.assertRaises(pc.Refusal):
                        await pc.exchange(channel, 99)
                    continue
                await pc.exchange(channel, 99)
                self.assertEqual(channel.send.call_args_list,
                                 [call(f"ARM {run} {replay}", 99), call(f"CANCEL {run}", 99)])
                self.assertEqual(channel.receive.await_args_list, [call(128, 99)] * 2)
                channel.require_quiet.assert_called_once_with(99)

    async def test_timeout_never_passes_or_relaunches(self):
        proc = Mock()
        proc.communicate.side_effect = subprocess.TimeoutExpired("driver", 1)
        proc.poll.return_value = None
        channel = Mock()
        channel.launch_options.return_value = nullcontext({})
        with patch.object(pc, "one_way", return_value=nullcontext(channel)), \
                patch.object(pc, "verify_handle"), \
                patch.object(subprocess, "CREATE_NEW_PROCESS_GROUP", 0, create=True), \
                patch.object(subprocess, "Popen", return_value=proc) as launch, \
                self.assertRaises(subprocess.TimeoutExpired):
            await pc.check(Path("driver"), Path("config"), False)
        launch.assert_called_once()
        proc.terminate.assert_called_once_with()
        proc.wait.assert_called_once_with(timeout=5)

    async def test_unexpected_original_result_cannot_qualify(self):
        for old in (0, 0xC0000008):
            with patch.object(pc.os, "name", "nt"), patch.object(pc, "Path") as path, \
                    patch.object(pc.sys, "argv", ["control"]), \
                    patch.dict(pc.os.environ, RUNNER_TEMP="temp", GITHUB_RUN_ID="1"), \
                    patch.object(pc, "check", new=AsyncMock(side_effect=[old, None])), \
                    self.assertRaisesRegex(pc.Refusal, "OVERSIZED_RESULT"):
                config = path.return_value.__truediv__.return_value.__truediv__.return_value
                config.read_bytes.return_value = b'{"version":1,"enabled_hooks":["REPLAY_HOLD"]}'
                await pc.main()
