"""Private Windows qualification helper. No product, client or SCM operations."""
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache, wraps
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory


class Unavailable(RuntimeError):
    """No trustworthy independent verification result."""


# Retain only fixed labels for the current CLI invocation. Never keep raw output.
_observation = ContextVar("observation", default=None)


def begin_control(phase):
    if _observation.get() is not None:
        _observation.set((phase, "NO_RESULT", "UNKNOWN", "UNKNOWN"))


# OpenSSL 3.6.5, EVP_DigestVerify, default Ed25519. This identifies a
# diagnostic for the fixed negative control only, never a valid signature.
def exact_negative_record(phase, version, result):
    return (
        phase == "NEGATIVE" and version == "3.6.5"
        and result.returncode == 1
        and result.stdout in (b"Signature Verification Failure\n",
                              b"Signature Verification Failure\r\n")
        and re.fullmatch(
            rb"[0-9A-F]{8}:error:030000EA:digital envelope routines:"
            rb"EVP_DigestVerify:provider signature failure:"
            rb"(?:crypto\\evp\\m_sigver\.c|crypto/evp/m_sigver\.c)"
            rb":785:ED25519 digest_verify:\r?\n",
            result.stderr) is not None
    )


def observe_result(result, version):
    current = _observation.get()
    if current is None:
        return
    rc = {0: "ZERO", 1: "ONE"}.get(result.returncode, "OTHER")
    stdout = result.stdout.strip()
    out = {b"Signature Verified Successfully": "VERIFIED",
           b"Signature Verification Failure": "REJECTED", b"": "EMPTY"}.get(stdout, "OTHER")
    if current[0] == "DISCOVERY" and re.match(rb"OpenSSL (3\.\d+\.\d+)(?:\s|$)", stdout):
        out = "VERSION"
    # Prefix categories are clues only. Any stderr still fails the original check.
    prefix = result.stderr[:2048].lower()
    err = "EMPTY" if not prefix else "OTHER"
    for marker, category in ((b"signature", "SIGNATURE"), (b"provider", "PROVIDER"),
                             (b"config", "CONFIG"), (b"could not open", "OPEN"),
                             (b"unable to load", "LOAD"), (b"warning", "WARNING"),
                             (b"error:", "ERROR")):
        if marker in prefix:
            err = category
            break
    if exact_negative_record(current[0], version, result):
        err = "ED25519_365_SINGLE"
    _observation.set((current[0], rc, out, err))


def report_failure():
    phase, rc, out, err = _observation.get()
    print(f"TOOL_DIAGNOSTIC {phase} RC_{rc} OUT_{out} ERR_{err}")


def fingerprint(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").digest()


def sanitized(operation):
    @wraps(operation)
    def checked(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except OSError:
            raise Unavailable("VERIFIER_OR_SCRATCH_UNAVAILABLE") from None
    return checked


@dataclass(frozen=True)
class Verifier:
    path: Path
    digest: bytes
    version: str

    @classmethod
    @sanitized
    def discover(cls):
        # Use one existing tool on the controlled runner. Do not search the
        # working directory, download tools, or fall back after any failure.
        if os.name != "nt":
            raise Unavailable("WINDOWS_REQUIRED")
        for directory in os.get_exec_path():
            candidate = Path(directory) / "openssl.exe"
            if not candidate.is_absolute() or not candidate.drive.endswith(":"):
                continue
            try:
                path = candidate.resolve(strict=True)
            except FileNotFoundError:
                continue
            if path.parent == Path.cwd() or not path.is_file():
                raise Unavailable("TOOL_PATH")
            tool = cls(path, fingerprint(path), "")
            rc, output = tool.run(["version"], path.parent)
            version = re.match(rb"OpenSSL (3\.\d+\.\d+)(?:\s|$)", output)
            if rc or not version:
                raise Unavailable("VERSION_UNCONFIRMED")
            return cls(path, tool.digest, version[1].decode("ascii"))
        raise Unavailable("TOOL_ABSENT")

    def run(self, arguments, directory):
        if fingerprint(self.path) != self.digest:
            raise Unavailable("TOOL_CHANGED")
        try:
            result = subprocess.run(
                [str(self.path), *arguments], cwd=directory, timeout=10,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, check=False)
        except subprocess.TimeoutExpired:
            raise Unavailable("TOOL_TIMEOUT") from None
        if fingerprint(self.path) != self.digest:
            raise Unavailable("TOOL_CHANGED")
        observe_result(result, self.version)
        if result.stderr:
            raise Unavailable("UNEXPECTED_TOOL_DIAGNOSTIC")
        return result.returncode, result.stdout.strip()

    @sanitized
    def accepts(self, public, message, signature):
        # Same Ed25519 SPKI and exact signed bytes as installed/scenario.py.
        if len(public) != 32 or len(signature) != 64:
            raise Unavailable("INVALID_ENVELOPE")
        with TemporaryDirectory(prefix="uddl-verify-") as scratch:
            work = Path(scratch)
            (work / "public.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
            (work / "message").write_bytes(message)
            (work / "signature").write_bytes(signature)
            rc, output = self.run(
                ["pkeyutl", "-verify", "-pubin", "-inkey", "public.der", "-keyform", "DER",
                 "-rawin", "-in", "message", "-sigfile", "signature"], work)
        if rc == 0 and output == b"Signature Verified Successfully":
            return True
        if rc == 1 and output == b"Signature Verification Failure":
            return False
        raise Unavailable("UNCLASSIFIED_VERIFY_RESULT")

    def check_vector(self):
        # RFC 8032 section 7.1, TEST 2. Public material only.
        public = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        signature = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        begin_control("POSITIVE")
        if not self.accepts(public, b"\x72", signature):
            raise Unavailable("PUBLIC_VECTOR_REJECTED")

        # Only the fixed changed-message control can expect this refusal.
        # Start with a fresh observation even when called outside main().
        standalone = _observation.get() is None
        token = _observation.set(("NEGATIVE", "NO_RESULT", "UNKNOWN", "UNKNOWN"))
        try:
            accepted = self.accepts(public, b"\x73", signature)
        except Unavailable as error:
            if (error.args != ("UNEXPECTED_TOOL_DIAGNOSTIC",)
                    or _observation.get() != ("NEGATIVE", "ONE", "REJECTED", "ED25519_365_SINGLE")):
                raise
            return
        finally:
            if standalone:
                _observation.reset(token)
        if accepted:
            raise Unavailable("NEGATIVE_CONTROL_ACCEPTED")


@lru_cache(maxsize=1)
def bound_tool():
    # Pin only the executable identity for this single-fixture process.
    # Recheck its bytes on every invocation. Never cache a verification decision.
    return Verifier.discover()


def main():
    if sys.argv[1:] not in (["--metadata"], ["--public-vector"]):
        print("HOLD UNKNOWN_OPTION")
        return 2
    print("PYTHON_VERSION", ".".join(map(str, sys.version_info[:3])))
    if sys.version_info < (3, 11):
        print("HOLD PYTHON_VERSION")
        return 1
    token = _observation.set(("DISCOVERY", "NO_RESULT", "UNKNOWN", "UNKNOWN"))
    try:
        tool = bound_tool()
        print("OPENSSL_VERSION", tool.version)
        if sys.argv[1] == "--public-vector":
            tool.check_vector()
            print("PUBLIC_VECTOR PASS NEGATIVE_CONTROL PASS")
        else:
            print("PUBLIC_VECTOR NOT_RUN")
        return 0
    except Unavailable as error:
        report_failure()
        print("HOLD", str(error))
    except Exception:
        report_failure()
        print("HOLD VERIFIER_OR_SCRATCH_UNAVAILABLE")
    finally:
        _observation.reset(token)
    return 1


if __name__ == "__main__":
    print("INSTALLED HOLD CLIENT NOT_RUN SERVICE NOT_RUN")
    raise SystemExit(main())
