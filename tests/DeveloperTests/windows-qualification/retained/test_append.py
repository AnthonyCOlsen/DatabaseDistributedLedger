"""Offline companion protocol checks. No processes, endpoints or installed resources."""
import asyncio
from contextlib import asynccontextmanager, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import time
import unittest
from unittest.mock import patch
from uuid import UUID

HERE = Path(__file__).resolve().parent
HOSTED = HERE.parent / "hosted"
sys.path[:0] = [str(HERE), str(HOSTED)]
import controller as c
import append_session as m
import runner as original

LIVE = HERE.parents[3] / "tools/ai/uddl-mcp/tests/windows-live.py"
API = runpy.run_path(str(LIVE))
DENIED = API["client"]["CheckFailure"]
ROWS = [[API["cell"]("INTEGER", str(n + delta)), API["cell"]("TEXT", name),
         API["cell"]("BLOB", blob)] for delta in (0, 100) for n, name, blob in (
    (1, "red", "AAH/"), (2, "green", "AgAD"), (3, "blue", "BAUA"))]


def answer(count):
    if count is None:
        return dict(isError=True, content=[dict(type="text", text="REFUSED")])
    columns = [dict(name=k, declaredType=v) for k, v in
               [("i", "INTEGER"), ("t", "TEXT"), ("v", "BLOB")]]
    return dict(content=[dict(type="text", text=json.dumps(dict(
        columns=columns, rows=ROWS[:count], truncated=False)))])


def response(n, result):
    return json.dumps(dict(jsonrpc="2.0", id=n, result=result)).encode() + b"\n"


class Peer:
    def __init__(self, case, events):
        self.case, self.events = case, events
        self.stdin = self
        self.stdout, self.stderr = asyncio.StreamReader(), asyncio.StreamReader()
        self.returncode = None
        self.kills = 0
        self.closed = False
        self.ids = []

    def write(self, wire):
        request = json.loads(wire)
        if "id" not in request:
            assert request["method"] == "notifications/initialized"
            return
        n = request["id"]
        self.ids.append(n)
        self.events.append("rpc" + str(n))
        if n == 1:
            result = {"capabilities": {"tools": {}}}
        elif n == 2:
            result = {"tools": [{"name": "uddl_query"}]}
        else:
            arg = request["params"]["arguments"]
            assert request["params"]["name"] == "uddl_query"
            if n == 5:
                assert arg["sql"] == "UPDATE samples SET i=i WHERE 0"
            else:
                where = " WHERE i>=?" if n == 6 else ""
                assert arg["sql"] == "SELECT i,t,v FROM samples" + where + " ORDER BY i"
            assert arg["parameters"] == ([dict(type="INTEGER", value="1")] if n == 6 else [])
            counts = {3: 3, 4: 6, 5: None, 6: 6}
            changes = {"early": (3, 6), "stale": (4, 3), "update": (5, 6), "parameter": (6, 3)}
            if self.case in changes:
                k, count = changes[self.case]
                counts[k] = count
            result = answer(counts[n])
            if self.case == "typed" and n == 4:
                result["content"][0]["text"] = result["content"][0]["text"].replace("BLOB", "TEXT")
        if n == 4 and self.case == "lost":
            return
        self.stdout.feed_data(response(99 if self.case == "wrong_id" and n == 4 else n, result))

    async def drain(self):
        await asyncio.sleep(0)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.case == "stderr":
            self.stderr.feed_data(b"x")
        if self.case == "trailing":
            self.stdout.feed_data(b"x")
        self.stdout.feed_eof()
        self.stderr.feed_eof()

    async def wait(self):
        if self.returncode is None:
            self.returncode = 1 if self.case == "failed" else 0
        return self.returncode

    def kill(self):
        self.kills += 1
        if self.case == "cleanup":
            raise OSError()
        self.returncode = 9


class Fixture:
    def __init__(self, case):
        self.case = case
        self.events = []
        self.peer = Peer(case, self.events)
        self.live = LIVE
        self.package = self.mcp = self.client = HERE
        self.root = HERE / "ABC"
        self.target = dict(instance_root=str(self.root), database_path=str(self.root.with_suffix(".DLDB")),
                           genesis_sha512=hashlib.sha512(b"genesis").hexdigest())
        self.history = {0: b"genesis"}
        self.generation = "old"
        self.appended = False
        self.batches = []

    async def require_owned_host_ready(self):
        self.events.append("host")

    async def require_client(self, role, proc, generation):
        self.events.append("attributed-" + role)
        if role == "reader" and self.case == "actor":
            raise RuntimeError("attribution")

    async def recheck_package(self):
        self.events.append("pins")
        if self.case == "pin":
            raise RuntimeError("package")

    async def verified_history(self):
        if self.case == "changed" and "refresh" in self.events:
            return {**self.history, 7: b"drift"}
        return dict(self.history)

    async def read(self, fn, *args):
        if fn is c.row_effects:
            self.events.append("effects")
            return set(args[1]) - set(args[0])
        assert fn is c.inventory
        return "drift" if self.appended and self.case == "replaced" else self.generation

    @asynccontextmanager
    async def client_scope(self, lease, role):
        yield role, time.perf_counter() + 300

    async def message(self, proc, command=None, **options):
        if command is None:
            return "opened" if proc == "writer" else "pinned"
        self.events.append(command)
        if command == "seed":
            self.history[1] = b"schema"
        if command == "insert":
            self.history.update({i: b"a" for i in range(2, 5)})
        if command == "append":
            assert self.events.count("append") == 1
            if self.case == "uncertain":
                raise TimeoutError()
            if self.case == "lost_commit":
                return "uncertain 1 0123456789abcdef8123456789abcdef"
            self.appended = True
            self.history.update({i: b"b" for i in range(5, 8)})
        if command in ("appended", "refresh", "retire", "reopen") and self.case == command:
            return "unexpected"
        return dict(seed="schema", insert="inserted", append="committed", appended="snapshots",
                    refresh="refreshed", retire="retired", reopen="reopened", close="closed",
                    finish="finished")[command]

    async def ready(self, lease, count, rid=None, **kwargs):
        self.events.append("checkpoint-" + str(count))
        gen = self.generation
        if self.appended and self.case == "generation":
            gen = "unexpected"
        cp = 4 if self.appended and self.case == "stale_cp" else count
        return dict(id=str(UUID(int=cp + 1)), generation=gen, history_revision=count)

    async def manage(self, lease, kind, *args):
        if kind == "config":
            return dict(durable=True, projection=dict(projection_delay_seconds=0))
        assert args[:2] == ("replay", "--replay-id")
        self.events.append("replay")
        if self.case != "replay_generation":
            self.generation = "new"
        return dict(request_durable=self.case != "ack", replay_id=args[-1])

    async def verify_reopened(self, cp, history, rid):
        self.events.append("post-replay")

    async def start(self, *args, **kwargs):
        self.events.append("server")
        assert Path(args[1]) == self.mcp / "server/Uddl.Mcp.dll"
        assert kwargs["env"]["UDDL_DATABASE"] == self.target["database_path"]
        return self.peer

    async def exercise(self):
        with patch.multiple(c, client=self.client_scope, manage=self.manage, ready=self.ready,
                            message=self.message), patch.object(asyncio, "create_subprocess_exec",
                            self.start), patch.dict(os.environ, DOTNET_ROOT=str(HERE)), \
                redirect_stdout(io.StringIO()) as output:
            await asyncio.wait_for(c.exercise(self, self.batches), 3)
        return output.getvalue().splitlines()


class Checks(unittest.IsolatedAsyncioTestCase):
    async def test_full_order(self):
        f = Fixture("normal")
        self.assertEqual(await f.exercise(), ["refused 5 REFUSED"])
        self.assertEqual(f.events, ["host", "checkpoint-0", "attributed-writer", "seed", "checkpoint-1",
            "insert", "effects", "checkpoint-4", "attributed-reader", "pins", "server",
            "rpc1", "rpc2", "rpc3", "append", "effects", "checkpoint-7", "rpc4", "rpc5",
            "rpc6", "pins", "appended", "refresh", "checkpoint-7", "replay", "retire",
            "checkpoint-7", "reopen", "post-replay", "close", "finish"])
        self.assertEqual(f.batches, [{2, 3, 4}, {5, 6, 7}])
        self.assertEqual((f.peer.returncode, f.peer.kills), (0, 0))

    async def test_blocked_append(self):
        for case in ("actor", "pin", "early"):
            with self.subTest(case=case):
                f = Fixture(case)
                with self.assertRaises(RuntimeError):
                    await f.exercise()
                self.assertNotIn("append", f.events)
                self.assertNotIn("replay", f.events)

    async def test_original_lookup_only(self):
        original = "01234567-89ab-cdef-8123-456789abcdef"
        for returned in (original, str(UUID(int=1))):
            f = Fixture("lost_commit")
            reply = dict(ok=True, operation="service.request-lookup", request=returned,
                         service_retrieved=True, known_publication_complete=True,
                         code="RETAINED_PUBLICATION_NATIVE_UNKNOWN", native_result_known=False)
            expected = "publication complete" if returned == original else "original request unresolved"
            with patch.object(c, "cli_reply", return_value=(0, reply)) as lookup:
                with self.assertRaisesRegex(RuntimeError, expected):
                    await f.exercise()
                lookup.assert_awaited_once_with(f, "request-lookup", "service", "request-lookup",
                                                "--database", f.target["database_path"],
                                                "--request", original)
            self.assertEqual(f.events.count("append"), 1)
            self.assertNotIn("replay", f.events)

    async def test_one_attempt(self):
        for case in ("uncertain", "generation", "stale_cp", "replaced", "stale", "typed", "wrong_id",
                     "update", "parameter", "failed", "stderr", "trailing", "appended", "refresh", "changed"):
            with self.subTest(case=case):
                f = Fixture(case)
                with self.assertRaises((RuntimeError, TimeoutError, DENIED)):
                    await f.exercise()
                self.assertEqual(f.events.count("append"), 1)
                self.assertNotIn("replay", f.events)
                self.assertIsNotNone(f.peer.returncode)
                self.assertLessEqual(f.peer.kills, 1)
                if case in ("uncertain", "generation", "stale_cp", "replaced"):
                    self.assertNotIn("rpc4", f.events)

    async def test_retirement(self):
        for case in ("ack", "retire", "replay_generation", "reopen"):
            with self.subTest(case=case):
                f = Fixture(case)
                with self.assertRaises(RuntimeError):
                    await f.exercise()
                self.assertEqual(f.events.count("replay"), 1)
                self.assertNotIn("post-replay", f.events)

    async def test_cancel_and_cleanup(self):
        for case in ("cancel", "cleanup"):
            with self.subTest(case=case):
                peer = Peer(case, [])
                async def start():
                    return peer
                async def fail():
                    raise asyncio.CancelledError()
                with self.assertRaises(asyncio.CancelledError) as failure:
                    await m.session(start, API, fail)
                self.assertEqual(peer.kills, 1)
                self.assertEqual(peer.ids, [1, 2, 3])
                if case == "cleanup":
                    self.assertIn("unconfirmed", failure.exception.__notes__[0])
                else:
                    self.assertEqual(peer.returncode, 9)

    async def test_duplicate_callback_after_uncertainty(self):
        f = Fixture("uncertain")

        async def twice(lease, append):
            with self.assertRaises(TimeoutError):
                await append()
            return await append()

        with patch.object(c, "across_append", twice):
            with self.assertRaisesRegex(RuntimeError, "duplicate append"):
                await f.exercise()
        self.assertEqual(f.events.count("append"), 1)
        self.assertNotIn("replay", f.events)

    async def test_cancel_during_launch(self):
        peer = Peer("launch", [])
        started, finish = asyncio.Event(), asyncio.Event()

        async def start():
            started.set()
            await finish.wait()
            return peer

        async def forbidden():
            self.fail("append after cancellation")

        task = asyncio.create_task(m.session(start, API, forbidden))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        finish.set()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
        self.assertEqual((peer.kills, peer.returncode, peer.ids), (1, 9, []))

    async def test_lost_reply(self):
        peer = Peer("lost", [])
        calls = []

        async def start():
            return peer

        async def append():
            calls.append("signed")
            # Simulate a truncated fourth response after a durable commit.
            peer.stdout.feed_data(b'{"jsonrpc":"2.0"')
            peer.stdout.feed_eof()

        with self.assertRaisesRegex(RuntimeError, "incomplete MCP response"):
            await m.session(start, API, append)
        self.assertEqual((peer.ids, peer.kills, calls), ([1, 2, 3, 4], 1, ["signed"]))

    async def test_failure_labels(self):
        native = (HERE / "snapshot.c").read_text().splitlines()
        for ordinal, label, text in [(121, "ARGUMENTS", "argc == 4"),
                                     (124, "DLL_LOAD", "loaded != NULL"),
                                     (126, "DLL_PATH", "_wcsicmp"),
                                     (128, "PATH_ENCODING", "WideCharToMultiByte"),
                                     (129, "PATH_ENCODING", "sizeof path")]:
            self.assertIn(text, native[ordinal - 1])
            channel = asyncio.StreamReader()
            channel.feed_data(f"client.c:{ordinal}: synthetic\n".encode())
            channel.feed_eof()
            with patch.object(c, "writer_stage", "CLOCK_READ"), redirect_stdout(io.StringIO()):
                await c.diagnostics(channel, "writer")
                self.assertEqual(c.writer_stage, label)

    def test_native_order(self):
        s = (HERE / "snapshot.c").read_text()
        old = (HERE.parent / "snapshot.c").read_text()

        def trace(src):
            return src[src.index('puts("pinned")'):src.index('puts("snapshots")')]
        self.assertEqual(trace(s), trace(old))
        self.assertEqual(s.count("open_mode(path, 0, 0, 0)"), 3)
        position = 0
        for token in ('finish(prepare(idle), 0, 3)', 'row(held, 0)', 'sql(transaction, "BEGIN")',
                      'finish(prepare(transaction), 0, 3)', 'puts("pinned")', 'puts("snapshots")',
                      'expect("refresh\\n")', 'finish(prepare(idle), 0, 6)', 'finish(held, 1, 3)',
                      'finish(prepare(cursor), 0, 6)', 'finish(prepare(transaction), 0, 3)',
                      'sql(transaction, "COMMIT")', 'finish(prepare(transaction), 0, 6)',
                      'sqlite3_close(idle)', 'sqlite3_close(cursor)', 'sqlite3_close(transaction)',
                      'puts("refreshed")', 'expect("retire\\n")', 'puts("reopened")'):
            position = s.index(token, position) + len(token)
        start = s.index("        inserts(writer);")
        end = s.index("        CHECK(sqlite3_get_autocommit(writer));", start) + len("        CHECK(sqlite3_get_autocommit(writer));")
        self.assertEqual(s[start:end].count('"COMMIT"'), 1)
        self.assertIn("SQLITE_UDDL_REQUEST_SNAPSHOT", s[start:end])
        # Only append result reporting differs in the shared tail.
        common = s[:start] + "        populate(writer);" + s[end:]
        self.assertEqual(common[common.index('    expect("retire\\n")'):], old[old.index('    expect("retire\\n")'):])
        self.assertEqual(s.count('finish(prepare(idle), 0, 6)'), 1)

    def test_post_replay_refusal(self):
        success = b"PASS Windows MCP 6 typed rows, denied update, unchanged rows and clean shutdown\n"
        self.assertTrue(original.mcp_lines(b"refused 4 REFUSED\n" + success))
        self.assertFalse(original.mcp_lines(b"refused 5 REFUSED\n" + success))


if __name__ == "__main__":
    unittest.main(verbosity=2)
