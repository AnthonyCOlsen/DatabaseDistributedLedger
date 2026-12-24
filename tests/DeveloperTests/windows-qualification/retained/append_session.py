"""Test-only first-request visibility across one supervised signed append."""
import asyncio
import json
import os
from pathlib import Path
import runpy

from evidence import check


async def protocol(proc, api, append):
    """One process, sequential RPCs. The async callback owns the only append."""
    cell = api["cell"]
    response_text = api["response_text"]

    async def send(message):
        proc.stdin.write(json.dumps(dict(jsonrpc="2.0", **message)).encode() + b"\n")
        await proc.stdin.drain()

    async def rpc(n, method, params):
        await send(dict(id=n, method=method, params=params))
        raw = await proc.stdout.readline()
        check(raw.endswith(b"\n") and len(raw) <= 1048576, "incomplete MCP response")
        reply = json.loads(raw)
        check(reply["jsonrpc"] == "2.0" and type(reply["id"]) is int and
              reply["id"] == n and "error" not in reply, "MCP response")
        return reply["result"]

    async def query(n, sql, values, reject=False):
        result = await rpc(n, "tools/call", dict(name="uddl_query",
                           arguments=dict(sql=sql, parameters=values)))
        return response_text(result, reject, n)

    info = await rpc(1, "initialize", dict(protocolVersion="2025-06-18", capabilities={},
                     clientInfo=dict(name="uddl-win-check", version="1.0")))
    check("tools" in info["capabilities"], "MCP tools")
    await send(dict(method="notifications/initialized"))
    inventory = await rpc(2, "tools/list", {})
    check([t["name"] for t in inventory["tools"]] == ["uddl_query"], "MCP inventory")

    expected = [[cell("INTEGER", str(base + i)), cell("TEXT", t), cell("BLOB", b)]
                for base in (0, 100) for i, (t, b) in enumerate(
                    (("red", "AAH/"), ("green", "AgAD"), ("blue", "BAUA")), 1)]
    columns = [dict(name=n, declaredType=t) for n, t in zip("itv", ("INTEGER", "TEXT", "BLOB"))]

    async def rows(n, count, parameterized=False):
        where = " WHERE i>=?" if parameterized else ""
        values = [cell("INTEGER", "1")] if parameterized else []
        text = await query(n, "SELECT i,t,v FROM samples" + where + " ORDER BY i", values)
        result = json.loads(text)
        check(result["columns"] == columns and result["truncated"] is False
              and result["rows"] == expected[:count], "MCP typed rows")

    await rows(3, 3)
    check(proc.returncode is None, "early MCP exit")
    checkpoint = await append()
    check(proc.returncode is None, "MCP lost across append")
    await rows(4, 6)
    check(await query(5, "UPDATE samples SET i=i WHERE 0", [], True) == "REFUSED", "MCP refusal")
    await rows(6, 6, parameterized=True)
    return checkpoint


async def empty(stream):
    # Drain without retaining or printing untrusted output.
    clean = True
    while await stream.read(8192):
        clean = False
    return clean


async def settle(proc):
    # Sole owner. On failure cancel pending IO first, then require exit of
    # this exact server. Never retry a query or send another append.
    if proc.stdin:
        proc.stdin.close()
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    async with asyncio.timeout(10):
        await asyncio.gather(proc.wait(), empty(proc.stdout), empty(proc.stderr))
    check(proc.returncode is not None, "MCP exit unconfirmed")


async def session(start, api, append):
    spawn = asyncio.create_task(start())
    proc = None
    try:
        async with asyncio.timeout(90):
            proc = await asyncio.shield(spawn)
            result = await protocol(proc, api, append)
            proc.stdin.close()
            async with asyncio.timeout(15):
                rc, out, err = await asyncio.gather(proc.wait(), empty(proc.stdout), empty(proc.stderr))
            check(rc == 0 and out and err, "MCP shutdown or extra output")
            return result
    except BaseException as primary:
        try:
            if proc is None and not (spawn.done() and (spawn.cancelled() or spawn.exception())):
                async with asyncio.timeout(10):
                    proc = await asyncio.shield(spawn)
            if proc is not None:
                await settle(proc)
        except BaseException as cleanup:
            primary.add_note("MCP cleanup unconfirmed: " + type(cleanup).__name__)
        raise


async def across_append(lease, append):
    await lease.recheck_package()
    api = runpy.run_path(str(lease.live))
    host = Path(os.environ["DOTNET_ROOT"]) / "dotnet.exe"
    library = lease.package / "sqlite3.dll"
    db = lease.root.with_suffix(".DLDB")
    check(os.name == "nt" and host.is_absolute() and library.is_absolute() and db.is_absolute()
          and lease.mcp.is_absolute(), "MCP fixture paths")
    dll = lease.mcp / "server" / "Uddl.Mcp.dll"
    env = dict(os.environ, UDDL_LIBRARY=str(library), UDDL_DATABASE=str(db))

    async def start():
        return await asyncio.create_subprocess_exec(
            str(host), str(dll), cwd=lease.package, env=env, limit=1048576,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)

    result = await session(start, api, append)
    await lease.recheck_package()
    return result
