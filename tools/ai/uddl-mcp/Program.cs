using System.Text.Json;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

try
{
    var target = Target.FromEnvironment();
    var tool = new Tool
    {
        Name = "uddl_query",
        Description = "Run one read-only SELECT on the configured UDDL database. Bind ? slots in order. INTEGER uses signed decimal strings, BLOB uses base64, REAL uses JSON numbers. Returns ordered columns and positional typed cells.",
        InputSchema = JsonSerializer.Deserialize<JsonElement>("""
        {
          "type":"object","additionalProperties":false,"required":["sql","parameters"],
          "properties":{
            "sql":{"type":"string","maxLength":8192},
            "parameters":{"type":"array","maxItems":32,"items":{"oneOf":[
              {"type":"null"},
              {"type":"object","additionalProperties":false,"required":["type","value"],
               "properties":{"type":{"enum":["INTEGER","TEXT","BLOB"]},"value":{"type":"string","maxLength":8192}}},
              {"type":"object","additionalProperties":false,"required":["type","value"],
               "properties":{"type":{"const":"REAL"},"value":{"type":"number"}}}
            ]}}
          }
        }
        """)
    };
    using var single = new SemaphoreSlim(1);
    var options = new McpServerOptions
    {
        ServerInfo = new() { Name = "uddl-local", Version = "0.1.0" },
        Handlers = new()
        {
            ListToolsHandler = (_, _) => ValueTask.FromResult(new ListToolsResult { Tools = [tool] }),
            CallToolHandler = async (ctx, cancel) =>
            {
                if (!single.Wait(0)) return Reply("BUSY", true);
                try
                {
                    var p = ctx.Params;
                    if (p?.Name != tool.Name || p.Arguments is not { Count: 2 } args ||
                        !args.TryGetValue("sql", out var sql) || !args.TryGetValue("parameters", out var values))
                        return Reply("INVALID_REQUEST", true);
                    var query = Query.Parse(sql, values);
                    return Reply(await query.Execute(target, cancel), false);
                }
                catch (Rejected error) { return Reply(error.Code, true); }
                catch (OperationCanceledException) { return Reply("INTERRUPTED", true); }
                catch { return Reply("QUERY_FAILED", true); }
                finally { single.Release(); }
            }
        }
    };
    await using var transport = new StreamServerTransport(
        new LimitedInput(Console.OpenStandardInput()), Console.OpenStandardOutput(), "uddl-local");
    await using var server = McpServer.Create(transport, options);
    await server.RunAsync();
    return 0;
}
catch
{
    Console.Error.WriteLine("UDDL adapter unavailable");
    return 1;
}

static CallToolResult Reply(string text, bool error) => new()
{
    Content = [new TextContentBlock { Text = text }], IsError = error
};

// Stdio MCP uses one JSON message per line. End the transport on an oversized frame.
sealed class LimitedInput(Stream input) : Stream
{
    private int size;
    private int Check(ReadOnlySpan<byte> data)
    {
        foreach (byte b in data)
            if (b == 10) size = 0;
            else if (++size > 65536) throw new InvalidDataException();
        return data.Length;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
    {
        int n = await input.ReadAsync(buffer, token);
        return Check(buffer.Span[..n]);
    }
    public override int Read(byte[] buffer, int offset, int count) =>
        Check(buffer.AsSpan(offset, input.Read(buffer, offset, count)));
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
