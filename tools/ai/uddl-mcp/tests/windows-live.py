"""Run only from the installed synthetic controller at the verified reopened barrier."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from threading import Timer

client = runpy.run_path(str(Path(__file__).with_name("stdio.py")))
cell, require, response_text = (client[k] for k in ("cell", "require", "response_text"))


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest().upper()


def verify(root, digest, library):
    manifest = root / "mcp-package.json"
    data = manifest.read_bytes()
    require(hashlib.sha256(data).hexdigest().upper() == digest.upper(), "manifest identity")
    receipt = json.loads(data)
    server = root / "server"
    actual = {}
    for path in server.rglob("*"):
        require(not path.is_symlink() and not path.is_junction(), "package link")
        if path.is_file():
            actual[str(path.relative_to(server))] = sha(path)
    files = receipt["files"]
    require(receipt["format"] == "uddl-mcp-win-x64-v1" and len(actual) == len(files)
            and actual == {entry["path"]: entry["sha256"] for entry in files}
            and actual["uddl-read.exe"] == receipt["helper"] and "Uddl.Mcp.dll" in actual
            and receipt["reader"].upper() == sha(library) == os.environ["UDDL_LIBRARY_SHA256"].upper(),
            "package identity")
    return server / "Uddl.Mcp.dll"


def exercise(p):
    def send(message):
        p.stdin.write(json.dumps(dict(jsonrpc="2.0", **message)).encode() + b"\n")
        p.stdin.flush()

    def rpc(n, method, params):
        send(dict(id=n, method=method, params=params))
        reply = json.loads(p.stdout.readline(1048576))
        require(reply["id"] == n and reply["jsonrpc"] == "2.0" and "error" not in reply, "response")
        return reply["result"]

    def query(n, sql, values, reject=False):
        args = dict(sql=sql, parameters=values)
        result = rpc(n, "tools/call", dict(name="uddl_query", arguments=args))
        return response_text(result, reject, n)

    info = rpc(1, "initialize", dict(protocolVersion="2025-06-18", capabilities={},
                                    clientInfo=dict(name="uddl-win-check", version="1.0")))
    require("tools" in info["capabilities"], "tools")
    send(dict(method="notifications/initialized"))
    require([t["name"] for t in rpc(2, "tools/list", {})["tools"]] == ["uddl_query"], "inventory")
    expected = [[cell("INTEGER", str(base + i)), cell("TEXT", t), cell("BLOB", b)]
                for base in (0, 100) for i, (t, b) in enumerate(
                    (("red", "AAH/"), ("green", "AgAD"), ("blue", "BAUA")), 1)]
    columns = [dict(name=n, declaredType=t) for n, t in zip("itv", ("INTEGER", "TEXT", "BLOB"))]
    for n in (3, 5):
        if n == 5:
            require(query(4, "UPDATE samples SET i=i WHERE 0", [], True) == "REFUSED", "write refusal")
            text = query(n, "SELECT i,t,v FROM samples WHERE i>=? ORDER BY i", [cell("INTEGER", "1")])
        else:
            text = query(n, "SELECT i,t,v FROM samples ORDER BY i", [])
        result = json.loads(text)
        require(result["columns"] == columns and result["truncated"] is False and
                result["rows"] == expected, "snapshot parity")
    p.stdin.close()
    require(p.wait(timeout=15) == 0 and not p.stderr.read() and not p.stdout.read(), "shutdown")


def main(root, digest):
    root = Path(root)
    library = Path(os.environ["UDDL_LIBRARY"])
    host = Path(os.environ["DOTNET_ROOT"]) / "dotnet.exe"
    require(os.name == "nt" and host.is_absolute() and root.is_absolute() and library.is_absolute()
            and Path(os.environ["UDDL_DATABASE"]).is_absolute(), "installed fixture paths")
    dll = verify(root, digest, library)
    with subprocess.Popen([host, dll], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as p:
        watchdog = Timer(90, p.kill)
        watchdog.start()
        try:
            exercise(p)
        finally:
            watchdog.cancel()
            if p.poll() is None:
                p.kill()
                p.wait(timeout=10)
    verify(root, digest, library)
    print("PASS Windows MCP 6 typed rows, denied update, unchanged rows and clean shutdown")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except client["CheckFailure"] as error:
        sys.exit(str(error)[:80])
    except Exception:
        sys.exit("MCP_WINDOWS_CHECK_FAILED")
