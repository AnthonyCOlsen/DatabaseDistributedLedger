"""Offline diagnostic checks only. Do not invoke the OpenSSL CLI."""
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import openssl_verifier as original


OUT = b"Signature Verification Failure\r\n"
ERR = (b"AA000000:error:030000EA:digital envelope routines:"
       b"EVP_DigestVerify:provider signature failure:"
       b"crypto\\evp\\m_sigver.c:785:ED25519 digest_verify:\r\n")


class NegativeDiagnosticTests(unittest.TestCase):
    def test_records(self):
        def result(rc=1, out=OUT, err=ERR, phase="NEGATIVE", version="3.6.5"):
            return original.exact_negative_record(
                phase, version, CompletedProcess([], rc, out, err))

        self.assertTrue(result())
        self.assertTrue(result(out=OUT.replace(b"\r", b""),
                               err=ERR.replace(b"\\", b"/").replace(b"\r", b"")))
        for phase in ("POSITIVE", "DISCOVERY"):
            self.assertFalse(result(phase=phase))
        self.assertFalse(result(version="3.6.4"))
        for rc in (0, 2, -1):
            self.assertFalse(result(rc=rc))
        for out in (b"", OUT + b"\n", OUT + b" ", b"Signature Verified Successfully\n"):
            self.assertFalse(result(out=out))
        for err in (b"", ERR + ERR, ERR[:-1], ERR + b"\0", ERR + b"warning\n",
                    b"warning\n" + ERR, ERR + b"\n", ERR.replace(b"EA:", b"EB:"),
                    ERR.replace(b"785:", b"784:"), ERR.replace(b"ED25519", b"ED448"),
                    ERR.replace(b"EVP_DigestVerify", b"EVP_DigestVerifyFinal"),
                    ERR.replace(b"crypto\\", b"other\\"),
                    ERR.replace(b"digest_verify:", b"digest_verify:extra")):
            self.assertFalse(result(err=err))

    def test_hold_kept(self):
        tool = original.Verifier(Path("synthetic"), b"pin", "3.6.5")
        token = original._observation.set(("NEGATIVE", "NO_RESULT", "UNKNOWN", "UNKNOWN"))
        try:
            with patch.object(original, "fingerprint", return_value=tool.digest), \
                 patch.object(original.subprocess, "run", return_value=CompletedProcess([], 1, OUT, ERR)):
                with self.assertRaisesRegex(original.Unavailable, "^UNEXPECTED_TOOL_DIAGNOSTIC$"):
                    tool.run([], Path("."))
            self.assertEqual(original._observation.get(),
                             ("NEGATIVE", "ONE", "REJECTED", "ED25519_365_SINGLE"))
        finally:
            original._observation.reset(token)


SUCCESS = b"Signature Verified Successfully\r\n"
MATCH = ("NEGATIVE", "ONE", "REJECTED", "ED25519_365_SINGLE")


class PublicVectorTests(unittest.TestCase):
    def setUp(self):
        self.tool = original.Verifier(Path("synthetic"), b"pin", "3.6.5")
        self.good = CompletedProcess([], 0, SUCCESS, b"")
        self.bad = CompletedProcess([], 1, OUT, ERR)
        self.clean = CompletedProcess([], 1, OUT, b"")
        self.enterContext(patch.object(original, "fingerprint", return_value=b"pin"))
        scratch = self.enterContext(patch.object(original, "TemporaryDirectory"))
        scratch.return_value.__enter__.return_value = "synthetic"
        self.writes = self.enterContext(patch.object(Path, "write_bytes"))
        self.run = self.enterContext(patch.object(original.subprocess, "run"))

    def test_fixed_vector_expected_error(self):
        self.run.side_effect = [self.good, self.bad]
        self.assertIsNone(self.tool.check_vector())
        self.assertEqual(self.run.call_count, 2)
        data = [call.args[0] for call in self.writes.call_args_list]
        self.assertEqual(data[1::3], [b"\x72", b"\x73"])
        self.assertEqual(data[0], data[3])
        self.assertEqual(data[2], data[5])
        self.assertIsNone(original._observation.get())

    def test_clean_rejection_still_supported(self):
        self.run.side_effect = [self.good, self.clean]
        self.tool.check_vector()

    def test_positive_failure_stops_before_negative(self):
        for result, reason in ((self.clean, "PUBLIC_VECTOR_REJECTED"),
                               (self.bad, "UNEXPECTED_TOOL_DIAGNOSTIC"),
                               (CompletedProcess([], 0, SUCCESS, ERR), "UNEXPECTED_TOOL_DIAGNOSTIC")):
            with self.subTest(reason=reason):
                self.run.reset_mock()
                self.run.side_effect = [result]
                with self.assertRaisesRegex(original.Unavailable, "^" + reason + "$"):
                    self.tool.check_vector()
                self.assertEqual(self.run.call_count, 1)

    def test_negative_success_is_failure(self):
        self.run.side_effect = [self.good, self.good]
        with self.assertRaisesRegex(original.Unavailable, "^NEGATIVE_CONTROL_ACCEPTED$"):
            self.tool.check_vector()

    def test_mismatched_negative_reports_fail(self):
        for rc, out, err in ((2, OUT, ERR), (0, SUCCESS, ERR), (1, OUT + b" ", ERR),
                             (1, OUT, ERR + ERR), (1, OUT, ERR + b"warning\n"),
                             (1, OUT, ERR[:-2]), (1, OUT, ERR.replace(b"785:", b"784:"))):
            with self.subTest(rc=rc, size=len(err)):
                self.run.side_effect = [self.good, CompletedProcess([], rc, out, err)]
                with self.assertRaisesRegex(original.Unavailable, "^UNEXPECTED_TOOL_DIAGNOSTIC$"):
                    self.tool.check_vector()

    def test_other_version_fails(self):
        self.run.side_effect = [self.good, self.bad]
        with self.assertRaisesRegex(original.Unavailable, "^UNEXPECTED_TOOL_DIAGNOSTIC$"):
            original.Verifier(self.tool.path, self.tool.digest, "3.6.4").check_vector()

    def test_generic_verifier_still_refuses(self):
        token = original._observation.set(MATCH)
        try:
            self.run.side_effect = [self.bad]
            with self.assertRaisesRegex(original.Unavailable, "^UNEXPECTED_TOOL_DIAGNOSTIC$"):
                self.tool.accepts(bytes(32), b"other", bytes(64))
        finally:
            original._observation.reset(token)

    def test_stale_observation_cannot_satisfy_control(self):
        token = original._observation.set(MATCH)
        try:
            error = original.Unavailable("UNEXPECTED_TOOL_DIAGNOSTIC")
            with patch.object(original.Verifier, "accepts", side_effect=[True, error]):
                with self.assertRaisesRegex(original.Unavailable, "^UNEXPECTED_TOOL_DIAGNOSTIC$"):
                    self.tool.check_vector()
        finally:
            original._observation.reset(token)

    def test_cleanup_error_after_match_is_failure(self):
        from unittest.mock import MagicMock

        positive, negative = MagicMock(), MagicMock()
        positive.__enter__.return_value = "synthetic-positive"
        negative.__enter__.return_value = "synthetic-negative"
        original.TemporaryDirectory.side_effect = [positive, negative]

        def fail_negative_cleanup(exc_type, exc, traceback):
            self.assertEqual(original._observation.get(), MATCH)
            self.assertIs(exc_type, original.Unavailable)
            self.assertEqual(exc.args, ("UNEXPECTED_TOOL_DIAGNOSTIC",))
            raise OSError("synthetic cleanup")

        negative.__exit__.side_effect = fail_negative_cleanup
        self.run.side_effect = [self.good, self.bad]
        with self.assertRaisesRegex(original.Unavailable, "^VERIFIER_OR_SCRATCH_UNAVAILABLE$"):
            self.tool.check_vector()
        self.assertEqual(self.run.call_count, 2)
        positive.__exit__.assert_called_once_with(None, None, None)
        negative.__exit__.assert_called_once()

    def test_cli_report(self):
        from contextlib import redirect_stdout
        from io import StringIO

        for result, status in ((self.bad, 0), (CompletedProcess([], 1, OUT, ERR + ERR), 1)):
            with self.subTest(status=status), patch.object(original, "bound_tool", return_value=self.tool), \
                    patch.object(original.sys, "argv", ["synthetic", "--public-vector"]), \
                    redirect_stdout(StringIO()) as report:
                self.run.side_effect = [self.good, result]
                self.assertEqual(original.main(), status)
                lines = report.getvalue().splitlines()
                if status == 0:
                    self.assertEqual(lines[2:], ["PUBLIC_VECTOR PASS NEGATIVE_CONTROL PASS"])
                else:
                    self.assertEqual(lines[2:], ["TOOL_DIAGNOSTIC NEGATIVE RC_ONE OUT_REJECTED ERR_SIGNATURE",
                                                 "HOLD UNEXPECTED_TOOL_DIAGNOSTIC"])
                self.assertIsNone(original._observation.get())
