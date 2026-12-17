"""Synthetic unit checks and offline end-to-end tests through the command line."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from evidence import classify, read_case

ROOT = Path(__file__).resolve().parent
EXAMPLES = ROOT / "examples"


def run_cli(*args):
    return subprocess.run([sys.executable, "-B", str(ROOT / "triage.py"), *args],
                          cwd=ROOT, capture_output=True, text=True, timeout=30)


class Rules(unittest.TestCase):
    def setUp(self):
        self.case = read_case(EXAMPLES / "pass.json")
        self.start, self.end = self.case["events"]

    def uncertain(self):
        self.assertEqual(classify(self.case)[0], "INCONCLUSIVE")

    def test_setup_never_becomes_failure(self):
        self.case.update(stage="SETUP_STOPPED", verdict="FAIL")
        self.uncertain()

    def test_other_attempt_cannot_finish_this_one(self):
        self.case["events"] = read_case(EXAMPLES / "interrupted.json")["events"]
        self.uncertain()

    def test_unrelated_records_cannot_veto_a_pass(self):
        self.case["events"].extend([
            {"event": "RECOVERY_WORK_STATE", "attempt_id": self.case["attempt_id"]},
            dict(self.end, event="COMMIT_RETURN_OVERRIDDEN", attempt_id=self.end["record_id"]),
        ])
        self.assertEqual(classify(self.case)[0], "PASS")

    def test_no_confirmed_caller_result(self):
        self.case["native_extended"] = None
        self.uncertain()

    def test_return_overridden(self):
        self.case["events"].append(dict(self.end, event="COMMIT_RETURN_OVERRIDDEN",
                                        record_id=self.case["request_id"]))
        self.assertEqual(classify(self.case)[1], "return_overridden")

    def test_observed_error_without_grade(self):
        self.case = read_case(EXAMPLES / "fail.json")
        self.case["verdict"] = "INCONCLUSIVE"
        self.uncertain()

    def test_uncertain_or_cancelled_return_is_not_confirmed_failure(self):
        self.case = read_case(EXAMPLES / "fail.json")
        for reason in ("UNKNOWN", "CALLER_CANCELED", "PUBLICATION_UNCERTAIN"):
            self.case["events"][-1]["details"]["terminal_reason"] = reason
            self.uncertain()

    def test_precheck_contradiction(self):
        self.case.update(stage="LAUNCH_BLOCKED", native_extended=None, verdict="NOT_RUN")
        self.uncertain()

    def test_mismatched_native_result(self):
        self.case["native_extended"] = 10
        self.uncertain()

    def test_mismatched_observations(self):
        for key, value in (("sequence", "2"), ("schema_version", 999),
                           ("evidence_origin", "RECOVERED"), ("component", "LEDGER_SERVICE"),
                           ("writer_id", self.end["record_id"]), ("request_id", None),
                           ("connection_id", self.start["record_id"])):
            with self.subTest(key=key):
                case = copy.deepcopy(self.case)
                case["events"][1][key] = value
                self.assertEqual(classify(case)[0], "INCONCLUSIVE")

    def test_order_uses_writer_sequence(self):
        self.case["events"].reverse()
        self.assertEqual(classify(self.case)[0], "PASS")

    def test_duplicates(self):
        duplicate = copy.deepcopy(self.end)
        self.case["events"].append(duplicate)
        self.assertEqual(classify(self.case)[0], "PASS")
        duplicate["sequence"] = "9"
        self.assertEqual(classify(self.case)[1], "conflicting_record")
        duplicate["record_id"] = self.end["request_id"]
        self.assertEqual(classify(self.case)[1], "ambiguous_boundary")

    def test_missing_or_partial_coverage(self):
        for key, value in (("durable_count", "1"), ("acknowledged_count", None),
                           ("publication_state", "PARTIAL"), ("required_count", "0")):
            with self.subTest(key=key):
                case = copy.deepcopy(self.case)
                case["events"][1]["details"][key] = value
                self.assertEqual(classify(case)[0], "INCONCLUSIVE")


class EntryPoint(unittest.TestCase):
    def test_all_examples(self):
        expected = {
            "pass": ("PASS", "retain_result"),
            "fail": ("FAIL", "review_product_failure"),
            "interrupted": ("INCONCLUSIVE", "reconcile_saved_evidence"),
            "approval": ("LAUNCH_BLOCKED", "review_approval"),
            "launch": ("LAUNCH_BLOCKED", "review_launch_conditions"),
            "setup": ("SETUP_BLOCKED", "review_setup_and_capture"),
            "unreached": ("INCONCLUSIVE", "locate_last_completed_stage"),
        }
        for name, pair in expected.items():
            with self.subTest(name=name):
                path = EXAMPLES / f"{name}.json"
                case = read_case(path)
                run = run_cli("--case", path)
                self.assertEqual(run.returncode, 0, run.stderr)
                data = json.loads(run.stdout)
                self.assertEqual((data["outcome"], data["action"]), pair)
                self.assertEqual(data["harness_verdict"], case["verdict"])
                self.assertNotIn("attempt_id", run.stdout)

    def test_report_does_not_clobber(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "status.json"
            args = ("--case", EXAMPLES / "pass.json", "--out", target)
            self.assertEqual(run_cli(*args).returncode, 0)
            self.assertEqual(json.loads(target.read_text())["outcome"], "PASS")
            before = target.read_bytes()
            self.assertEqual(run_cli(*args).returncode, 2)
            self.assertEqual(target.read_bytes(), before)

    def test_invalid_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text('{"format":1,"format":1}')
            self.assertEqual(run_cli("--case", path).returncode, 2)
            case = read_case(EXAMPLES / "pass.json")
            case["events"].append({"event": "COMMIT_RETURN_OVERRIDDEN"})
            path.write_text(json.dumps(case))
            with self.assertRaises(ValueError):
                read_case(path)
            for text in ("{", "null", '{"format":NaN}', " " * (2 * 1024 * 1024 + 1)):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    read_case(path)

    def test_graph_snapshot(self):
        diagram = run_cli("--diagram")
        self.assertEqual(diagram.returncode, 0, diagram.stderr)
        self.assertEqual(diagram.stdout, (ROOT / "workflow.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
