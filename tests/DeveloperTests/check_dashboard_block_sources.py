"""Static guard for the fresh local path. Does not run a service or exercise storage."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2] / "src" / "UserDimensions.Ledger"


def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


# Mask braces and call-like text in comments and quoted literals in these methods.
def code_only(code):
    return re.sub(r'//[^\n]*|/\*.*?\*/|@"(?:""|[^"])*"|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                  " ", code, flags=re.S)


def split_block(code):
    """Consume one braced C# branch, including its nested try/catch blocks."""
    code = code.lstrip()
    if not code.startswith("{"):
        raise AssertionError("Expected a braced branch")
    depth = 0
    for i, char in enumerate(code):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return code[1:i], code[i + 1:].lstrip()
    raise AssertionError("Unclosed branch")


def exempt_once(code, signature, statement):
    """Allow one reviewed expression only inside its current method."""
    # These source guards follow the repository's C# brace indentation.
    # Keep checking the rest of the method, including any additional calls.
    header = re.search(r"^( *)" + re.escape(signature), code, re.M)
    if not header:
        raise AssertionError("Missing method " + signature)
    end = code.index("\n" + header[1] + "}", header.end())
    body = code[header.end():end]
    return code[:header.end()] + body.replace(statement, "", 1) + code[end:]


class PublicationBoundaries(unittest.TestCase):
    def test_origin(self):
        signing = source("Service/MutationPublication.cs").split("internal BlockDisposition PublishMutationEvent(", 1)[1]
        transitions = ["identity.CreateBlock(", "BlockCodec.Parse(raw", "RequireIncomingAuthority(disposition)",
                       "beforePersistence(prospective, candidate, candidateDigest)", "Import(raw, out duplicate)"]
        observed = [signing.index(step) for step in transitions]
        self.assertEqual(observed, sorted(observed))

    def test_only_fresh_branch(self):
        self.check_fresh(source("Service/MutationService.cs"))
        for path in ["LedgerInstance.cs", "Service/Recovery/MutationImportRecovery.cs",
                     "Service/MutationHistoricalPublication.cs", "Management/MutationAdvisoryStatus.cs"]:
            self.check_nonpublishing(path, source(path))

    def check_fresh(self, service):
        advance = service.split("internal MutationRequestObservation Advance(Guid request)", 1)[1]
        advance = advance.split("private bool HasConfirmationCustody(", 1)[0]
        self.assertIn("if (TryCompleteCandidate(request) is { } recovered) return recovered;", advance)
        branch = "if (currentPublicationReceipts.TryGetValue((request, position), out var currentHash))"
        body = code_only(advance)
        self.assertEqual(body.count(branch), 1)
        retained, rest = split_block(body.split(branch, 1)[1])
        self.assertNotIn("BlockSource", retained)
        self.assertTrue(rest.startswith("else"))
        fresh, tail = split_block(rest[4:])
        self.assertNotIn("PublicationEventLog.Durable(", fresh)
        self.assertIn("PublicationEventLog.Durable(", tail)
        self.assertNotIn("BlockSource", tail)
        points = ["ledger.PublishMutationEvent(", "BlockSource?.Invoke()?.Validated(",
                  "history.StagePublication(", "out publicationStarted, out duplicate",
                  "hash = published.Hash", "history.Complete(ledger.EvaluateRetained())",
                  "currentPublicationReceipts.Add((request, position), hash)",
                  "BlockSource?.Invoke()?.Published(validation, published, hash, duplicate);"]
        for step in points:
            self.assertIn(step, fresh)
        observed = [fresh.index(step) for step in points]
        self.assertEqual(observed, sorted(observed))
        # Recovery can enter Import or return a retained original. Neither may
        # create an observation. An actual fresh signature in a later turn can.
        self.assertEqual(service.count("BlockSource?.Invoke()"), 2)
        self.assertEqual(service.count("BlockSource"), 3)  # declaration and two calls
        self.assertEqual(re.findall(r"\b(Validated|Published)\s*\(", service), ["Validated", "Published"])

    def check_nonpublishing(self, path, code):
        if path == "Management/MutationAdvisoryStatus.cs":
            # The status owner reads a bounded snapshot to correlate projection effects.
            signature = "private ProjectionServiceStatus CaptureProjectionStatus("
            read = "try { window = BlockSource?.Invoke()?.Capture(); }"
            # Check the whole method before exempting the one bounded read.
            body = code_only(code).split(signature, 1)[1]
            method, _ = split_block(body[body.index("{"):])
            self.assertNotRegex(method, r"\b(?:lock|Wait\w*|GetAwaiter|GetResult|Sleep|Result)\b|"
                                        r"\bMonitor\s*\.\s*(?:Enter|TryEnter)\b")
            self.assertRegex(method, r"BlockWindow\? window = null;\s*" + re.escape(read) +
                             r"\s*catch \(Exception\) \{\s*\}\s*var ages = window\?\.Recent")
            code = exempt_once(code, signature, read)
        self.assertNotIn("BlockSource", code)
        self.assertNotRegex(code, r"\b(?:Validated|Published)\s*\(")

    def check_passive(self, name, code):
        if name == "DashboardDisplay":
            # Only telemetry view membership changes use these reader-local locks.
            for signature, expression in [
                ("internal void Revoke()", "lock (views)"),
                ("public void Dispose()", "lock (reader.views)"),
                ("public IDashboardTelemetryView? WatchTelemetry(", "lock (views)"),
            ]:
                code = exempt_once(code, signature, expression)
        self.assertNotRegex(code, r"(?:Inventory|Status|ReadAllBytes|OpenDatabase|GetAwaiter|"
                                  r"Task\s*\.\s*Run|Monitor\s*\.\s*(?:TryEnter|Enter|Wait)|"
                                  r"\block|\.Wait|\.WaitOne|Thread\.Sleep)\s*\(|\.Result\b")

    def test_display_is_passive(self):
        for name in ["DashboardDisplay", "DashboardObservations", "BlockActivity", "RegistrationView"]:
            with self.subTest(name=name):
                self.check_passive(name, source("Service/" + name + ".cs"))

    def test_capture_controls(self):
        display = source("Service/DashboardDisplay.cs")
        self.check_passive("DashboardDisplay", display)
        for signature in ("public DashboardDisplay? Capture()", "public JsonElement? Capture()"):
            start = display.index("{", display.index(signature)) + 1
            for call in ("lock (views) {}", "lock(reader.views) {}", "job.Wait();", "Inventory();"):
                with self.subTest(signature=signature, call=call), self.assertRaises(AssertionError):
                    self.check_passive("DashboardDisplay", display[:start] + call + display[start:])
        with self.assertRaises(AssertionError):
            self.check_passive("DashboardDisplay", display.replace("views.Clear();", "Task.Run(work);"))

    def test_credit_controls(self):
        path = "Management/MutationAdvisoryStatus.cs"
        status = source(path)
        self.check_nonpublishing(path, status)
        read = "try { window = BlockSource?.Invoke()?.Capture(); }"
        self.assertIn(read, status)
        for call in ("BlockSource?.Invoke()?.Validated(id, hash);", "blocks.Published(ticket, b, hash, false);",
                     read):
            with self.subTest(call=call), self.assertRaises(AssertionError):
                self.check_nonpublishing(path, status.replace(read, read + "\n" + call))
        service = source("Service/MutationService.cs")
        self.check_fresh(service)
        marker = "if (TryCompleteCandidate(request) is { } recovered) return recovered;"
        with self.assertRaises(AssertionError):
            self.check_fresh(service.replace(marker, "blocks.Published(ticket, b, hash, false);" + marker))

    def test_advisory_blocking_controls(self):
        path = "Management/MutationAdvisoryStatus.cs"
        status = source(path)
        read = "try { window = BlockSource?.Invoke()?.Capture(); }"
        self.assertEqual(status.count(read), 1)
        for guard in ("lock (this)", "if (signal.Wait(100))", "lock /* guard */ (this)"):
            with self.subTest(guard=guard), self.assertRaises(AssertionError):
                self.check_nonpublishing(path, status.replace(read, guard + " { " + read + " }"))
        # An outer wait can leave the whole local try/catch unchanged.
        start = status.index("var active = RequireAdmittedProjection(")
        with self.assertRaises(AssertionError):
            self.check_nonpublishing(path, status[:start] + "signal.Wait();\n                " + status[start:])

    def test_relocated_handoff(self):
        service = source("Service/MutationService.cs")
        handoff = "BlockSource?.Invoke()?.Published(validation, published, hash, duplicate);"
        self.assertEqual(service.count(handoff), 1)
        # Hoist all three locals so the exact call can run on the retained path too.
        declarations = ("BlockActivity.Validation? validation = null;", "SignedBlock published;", "bool duplicate;")
        for line in declarations:
            service = service.replace(line, "", 1)
        branch = "if (currentPublicationReceipts.TryGetValue((request, position)"
        service = service.replace(branch, declarations[0] + "\n            SignedBlock published = null!;\n"
                                  "            bool duplicate = false;\n            " + branch, 1)
        marker = "PublicationEventLog.Durable(request,e.BlockId,position,"
        self.assertIn(marker, service)
        moved = service.replace(handoff, "").replace(marker, handoff + "\n            " + marker, 1)
        self.assertEqual(moved.count(handoff), 1)
        with self.assertRaises(AssertionError):
            self.check_fresh(moved)


if __name__ == "__main__":
    unittest.main()
