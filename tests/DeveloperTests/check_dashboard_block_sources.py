"""Static guard for the fresh local path. Does not run a service or exercise storage."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2] / "src" / "UserDimensions.Ledger"


def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


class PublicationBoundaries(unittest.TestCase):
    def test_origin(self):
        signing = source("Service/MutationPublication.cs").split("internal BlockDisposition PublishMutationEvent(", 1)[1]
        transitions = ["identity.CreateBlock(", "BlockCodec.Parse(raw", "RequireIncomingAuthority(disposition)",
                       "beforePersistence(prospective, candidate, candidateDigest)", "Import(raw, out duplicate)"]
        observed = [signing.index(step) for step in transitions]
        self.assertEqual(observed, sorted(observed))

    def test_only_fresh_branch(self):
        service = source("Service/MutationService.cs")
        advance = service.split("internal MutationRequestObservation Advance(Guid request)", 1)[1]
        advance = advance.split("private bool HasConfirmationCustody(", 1)[0]
        self.assertIn("if (TryCompleteCandidate(request) is { } recovered) return recovered;", advance)
        fresh = advance.split("if (currentPublicationReceipts.TryGetValue((request, position)", 1)[1]
        retained, fresh = fresh.split("else", 1)
        self.assertNotIn("BlockSource", retained)
        fresh = fresh.split("PublicationEventLog.Durable(", 1)[0]
        points = ["ledger.PublishMutationEvent(", "BlockSource?.Invoke()?.Validated(",
                  "history.StagePublication(", "out publicationStarted, out duplicate",
                  "hash = published.Hash", "history.Complete(ledger.EvaluateRetained())",
                  "currentPublicationReceipts.Add((request, position), hash)",
                  "BlockSource?.Invoke()?.Published(validation, published, hash, duplicate);"]
        observed = [fresh.index(step) for step in points]
        self.assertEqual(observed, sorted(observed))
        # Recovery can enter Import or return a retained original. Neither may
        # create an observation. An actual fresh signature in a later turn can.
        self.assertEqual(service.count("BlockSource?.Invoke()"), 2)
        for path in ["LedgerInstance.cs", "Service/Recovery/MutationImportRecovery.cs",
                     "Service/MutationHistoricalPublication.cs", "Management/MutationAdvisoryStatus.cs"]:
            self.assertNotIn("BlockSource", source(path))

    def test_display_is_passive(self):
        for name in ["DashboardDisplay", "DashboardObservations", "BlockActivity", "RegistrationView"]:
            code = source("Service/" + name + ".cs")
            for call in ["Inventory(", "Status(", "ReadAllBytes(", "OpenDatabase(", "GetAwaiter(",
                         "Task.Run(", "Monitor.Enter(", "lock ("]:
                self.assertNotIn(call, code)


if __name__ == "__main__":
    unittest.main()
