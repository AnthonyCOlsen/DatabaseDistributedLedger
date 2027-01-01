"""Exercise only the exact qualification parser definitions, without starting controllers."""
import ast
from pathlib import Path
import re
import unittest


def parser(role):
    source = Path(__file__).parent / role / "controller.py"
    tree = ast.parse(source.read_text(encoding="utf-8-sig"))
    # Do not import the controller or evaluate any fixture setup.
    tree.body = [node for node in tree.body if (
        isinstance(node, ast.FunctionDef) and node.name == "native_open"
        or isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "OPEN_CODES"
    )]
    assert len(tree.body) == 2
    scope = {"re": re, "writer_stage": "FIRST_RESPONSE"}
    exec(compile(tree, str(source), "exec"), scope)
    return scope


class OpenRefusal(unittest.TestCase):
    def test_native_open(self):
        trailer = b"; EVENT_LOG_PERSISTENCE_FAILED publication_state=UNKNOWN next_action=WAIT_REPAIR"
        wrapper = b"UDDL: initial open refused (AUTHENTICATION_FAILED)"
        for role in ("hosted", "placement", "retained"):
            scope = parser(role)

            def check(message, expected, suffix=False, rc=14):
                with self.subTest(role=role, message=message, rc=rc):
                    line = b"native %d/%d " % (rc, rc) + message + b"\r\n"
                    self.assertEqual(scope["native_open"](line), f"RC_{rc}_{rc} {expected}")
                    self.assertIs(scope["writer_log_suffix"], suffix)

            check(wrapper, "AUTHENTICATION_FAILED")
            check(wrapper + trailer, "AUTHENTICATION_FAILED", True)
            check(wrapper, "UNKNOWN", rc=10)
            check(wrapper[:-1], "UNKNOWN")
            check(wrapper + b" ", "UNKNOWN")
            check(wrapper + trailer + trailer, "UNKNOWN")
            check(wrapper + trailer.replace(b"UNKNOWN", b"COMPLETE"), "UNKNOWN")
            for bad in (b"UNLISTED_7", b"A" * 79, b"bad-code", b"", b"SQL_LOGIC_ERROR",
                        b"NATIVE_TARGET_UNAVAILABLE", b"AUTHENTICATION_FAILED\x00"):
                check(b"UDDL: initial open refused (" + bad + b")" + trailer, "UNKNOWN", True)
            check(b"UDDL: native target unavailable", "NATIVE_TARGET_UNAVAILABLE")
            check(b"UDDL: IDENTITY_MISMATCH", "IDENTITY_MISMATCH")
            check(b"UDDL: PROJECTOR_UNAVAILABLE. Close the failed handle and "
                  b"open a fresh connection when the projection is ready.", "PROJECTOR_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
