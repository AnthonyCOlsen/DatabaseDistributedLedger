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
