"""Standard-library MCP stdio client. Use 'offline' or 'fixture' plus the adapter DLL."""
import json
import os
import subprocess
import sys
import time


class CheckFailure(RuntimeError):
    pass


def require(value, label):
    if not value:
        raise CheckFailure(label)


def cell(kind, value):
    return dict(type=kind, value=value)


def response_text(answer, reject, ordinal):
    label = "response " + str(ordinal)
    require(isinstance(answer, dict) and type(answer.get("isError", False)) is bool, label)
    content = answer.get("content")
    require(isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict)
            and content[0].get("type") == "text" and isinstance(content[0].get("text"), str), label)
    text = content[0]["text"]
    if answer.get("isError"):
        require(answer.get("structuredContent") is None, label + " ERROR_PAYLOAD")
        require(text in ("INVALID_REQUEST", "REFUSED", "LIMIT", "UNAVAILABLE",
                         "QUERY_FAILED", "INTERRUPTED", "BUSY"), label + " UNKNOWN_ERROR")
        require(reject, label + " " + text)
        print("refused", ordinal, text)
    else:
        require(not reject, label + " UNEXPECTED_SUCCESS")
    return text


def main(mode, dll):
    require(mode in ("offline", "fixture"), "mode")
    env = os.environ.copy()
    if mode == "offline":
        for key in ("UDDL_LIBRARY", "UDDL_DATABASE", "UDDL_LIBRARY_SHA256"):
            env.pop(key, None)
    p = subprocess.Popen([os.path.join(env["DOTNET_ROOT"], "dotnet") if mode == "fixture" else "dotnet", dll], env=env, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ordinal = 0
    calls = []

    def send(message):
        p.stdin.write(json.dumps(dict(jsonrpc="2.0", **message)).encode() + b"\n")
        p.stdin.flush()

    def rpc(method, params):
        nonlocal ordinal
        ordinal += 1
        send(dict(id=ordinal, method=method, params=params))
        reply = json.loads(p.stdout.readline(1048576))
        require(reply.get("id") == ordinal and reply.get("jsonrpc") == "2.0" and
                "result" in reply, "invalid response " + str(ordinal))
        return reply["result"]

    def query(sql, values=None, reject=False, extra=None):
        args = dict(sql=sql, parameters=[] if values is None else values)
        args.update(extra or {})
        # Client round trip through JSON-RPC envelope validation, before printing.
        started = time.monotonic_ns() if mode == "offline" else None
        answer = rpc("tools/call", dict(name="uddl_query", arguments=args))
        elapsed = time.monotonic_ns() - started if started is not None else None
        text = response_text(answer, reject, ordinal)
        if elapsed is not None:
            outcome = text if answer.get("isError") else "SUCCESS"
            calls.append(dict(request_id=ordinal, elapsed_ns=elapsed, outcome=outcome))
        return text if reject else json.loads(text)

    try:
        info = rpc("initialize", dict(protocolVersion="2025-06-18", capabilities={},
                                      clientInfo=dict(name="uddl-check", version="1.0")))
        require("tools" in info["capabilities"], "missing tools")
        send(dict(method="notifications/initialized"))
        tools = rpc("tools/list", {})["tools"]
        require([t["name"] for t in tools] == ["uddl_query"], "tool inventory")
        print("initialized", info["protocolVersion"], "one tool")
        for sql in ("", "SELECT 1\0", "SELECT " + " " * 8192, " " * 8192 + "SELECT 1"):
            require(query(sql, reject=True) == "INVALID_REQUEST", "input refusal")
        query("SELECT 1", reject=True, extra={"path": "ignored"})
        query("SELECT ?", [cell("INTEGER", "9223372036854775808")], True)
        if mode == "offline":
            for sql in ("SELECT 1", "/*prefix*/ SELECT 1", "VALUES (1)", "WITH q AS (SELECT 1) SELECT * FROM q",
                        "UPDATE samples SET i=i WHERE 0", "PRAGMA user_version", "BEGIN",
                        "ATTACH ':memory:' AS extra", "CREATE TABLE denied(x)", "bad syntax"):
                require(query(sql, reject=True) == "UNAVAILABLE", "unconfigured")
        else:
            actual = query("SELECT i,t,v FROM samples WHERE i>=? ORDER BY i",
                           [cell("INTEGER", "1")])
            require(actual["columns"] == [dict(name=n, declaredType=t)
                    for n, t in zip("itv", ("INTEGER", "TEXT", "BLOB"))], "schema")
            require(not actual["truncated"] and actual["rows"] == [
                [cell("INTEGER", str(i)), cell("TEXT", t), cell("BLOB", b)]
                for i, (t, b) in enumerate(zip(("red", "green", "blue"),
                                               ("AAH/", "AgAD", "BAUA")), 1)], "typed rows")
            print("direct native parity: 3 rows")
            values = [None, cell("INTEGER", "-9223372036854775808"),
                      cell("INTEGER", "9223372036854775807"), cell("REAL", 1.25),
                      cell("TEXT", ""), cell("BLOB", ""), cell("TEXT", "café")]
            result = query("SELECT ? AS x, ? AS x, ?, ?, ?, ?, ? FROM samples WHERE i=1", values)
            require(result["rows"] == [values] and
                    [c["name"] for c in result["columns"][:2]] == ["x", "x"], "typed positional values")
            require(query("/*prefix*/ SELECT i FROM samples WHERE i=1")["rows"] ==
                    [[cell("INTEGER", "1")]], "engine parses leading comment")
            require(query("SELECT FROM samples", reject=True) == "QUERY_FAILED", "syntax error")
            for sql in ("UPDATE samples SET i=i WHERE 0", "PRAGMA user_version", "BEGIN",
                        "ATTACH ':memory:' AS extra", "CREATE TABLE denied(x)"):
                require(query(sql, reject=True) in ("REFUSED", "QUERY_FAILED"), "read-only boundary")
            for sql in ("SELECT 1; SELECT 2", "SELECT random()", "SELECT ?",
                        "SELECT * FROM sqlite_schema"):
                require(query(sql, reject=True) == "REFUSED", "native refusal")
            require(query("SELECT * FROM json_each('[]')", reject=True) == "REFUSED",
                    "virtual table suppressed during prepare")
            many = query("SELECT a.i FROM samples a,samples b,samples c,samples d,samples e WHERE b.i>=1 AND c.i>=1 AND d.i>=1 AND e.i>=1 ORDER BY a.i")
            require(many["truncated"] is True and many["rows"] == [
                [cell("INTEGER", str(1 + j // 81))] for j in range(100)], "row bound")
            require(query("SELECT ? FROM samples a,samples b,samples c WHERE a.i>=1 AND b.i>=1 AND c.i>=1",
                          [cell("TEXT", "x"*6000)], True) == "LIMIT", "byte bound")
            print("typed parameters, duplicate aliases, native refusals and truncation passed")
        p.stdin.close()
        require(p.wait(timeout=15) == 0 and not p.stderr.read() and not p.stdout.read(),
                "unexpected stream or shutdown")
        if mode == "offline":
            # Only validated tool replies. No agent measurements or retry attribution.
            print(json.dumps(dict(scope="offline_stdio_client", tool_calls=len(calls),
                                  calls=calls, tokens=None, retries=None)))
        print("PASS", mode, ordinal, "requests")
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=10)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except CheckFailure as failure:
        sys.exit(str(failure)[:80])
    except Exception:
        sys.exit("MCP_CLIENT_FAILURE")
