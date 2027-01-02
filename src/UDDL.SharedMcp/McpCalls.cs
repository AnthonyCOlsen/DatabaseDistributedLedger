using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using UserDimensions.Ledger.Telemetry;

namespace UserDimensions.Ledger;

// One instance per MCP activation. The HTTP host receives only the tool callback
// and schema, never registration objects, paths, authorization or a database handle.
internal sealed class McpCalls(McpObservationLease lease, McpCalls.Execute execute,
    ITelemetrySink? sink, ITelemetryReader? reader)
{
    internal delegate Task<byte[]?> Execute(McpObservationKey key, ReadOnlyMemory<byte> input,
        Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken stop);

    internal static McpCalls? Attach(MutationHost host, ITelemetrySink? sink, ITelemetryReader? reader)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return null;
        if (host.TryAttachMcp() is not { } owned) return null;
        return new(owned, Run, sink, reader);

        Task<byte[]?> Run(McpObservationKey key, ReadOnlyMemory<byte> input,
            Func<ReadOnlyMemory<byte>, bool> validate, CancellationToken stop)
        {
#if UDDL_WIN_REGISTERED_WAL && !UDDL_MCP_BOUND_BRIDGE
            if (OperatingSystem.IsWindows())
                return McpWindowsLauncher.Run(host, owned, key, input, validate, stop);
#elif UDDL_WAL_TARGET_READER && !UDDL_MCP_BOUND_BRIDGE
            if (OperatingSystem.IsLinux() && McpLinuxLauncher.Packaged)
                return McpLinuxLauncher.Run(host, owned, key, input, validate, stop);
#endif
            return Task.FromResult<byte[]?>(null);
        }
    }

    internal static JsonElement QuerySchema => global::Query.Schema;
    internal static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) }
    };

    private readonly object gate = new();
    private readonly Dictionary<RegistrationSelection, string> selectors = [];
    private readonly CancellationTokenSource stopping = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int pending;
    private bool closed, uncertain;

    // Retain only the current bounded catalog.
    private string Discover()
    {
        lock (gate)
        {
            var snapshot = lease.Capture() ?? throw new Rejected("UNAVAILABLE");
            foreach (var old in selectors.Keys.Where(k => !snapshot.Registrations.Contains(k)).ToArray())
                selectors.Remove(old);
            var choices = new List<object>();
            foreach (var selection in snapshot.Registrations)
            {
                if (!selectors.TryGetValue(selection, out var token))
                    selectors.Add(selection, token = Guid.NewGuid().ToString("N"));
                choices.Add(new { registration = token, label = snapshot.Labels[selection] });
            }
            return JsonSerializer.Serialize(new { databases = choices });
        }
    }

    private McpObservationKey Resolve(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 } token)
            throw new Rejected("INVALID_REQUEST");
        lock (gate)
        {
            McpObservationKey? match = null;
            foreach (var pair in selectors)
            {
                if (pair.Value != token) continue;
                if (match != null) throw new Rejected("UNAVAILABLE");
                match = new(lease.Activation, pair.Key);
            }
            return match is { } key && lease.IsMember(key) ? key : throw new Rejected("UNAVAILABLE");
        }
    }

    internal async ValueTask<(string Text, bool Error)> CallAsync(string name,
        IDictionary<string, JsonElement>? args, CancellationToken cancel)
    {
        bool query = name == "uddl_query";
        var id = query ? Guid.NewGuid() : default;
        long started = Stopwatch.GetTimestamp();
        RegistrationSelection? resolved = null;
        Outcome outcome = Outcome.Failed;
        bool admitted;
        lock (gate)
        {
            admitted = !closed;
            if (admitted) pending++;
        }
        try
        {
            if (!admitted) throw new Rejected("UNAVAILABLE");
            using var link = CancellationTokenSource.CreateLinkedTokenSource(cancel, stopping.Token);
            var token = link.Token;
            token.ThrowIfCancellationRequested();
            if (name == "uddl_databases" && args is null or { Count: 0 }) return (Discover(), false);
            if (name == "uddl_telemetry") return (await Report(args, token).ConfigureAwait(false), false);
            if (!query || args == null || !args.TryGetValue("registration", out var selector))
                throw new Rejected("INVALID_REQUEST");
            var key = Resolve(selector);
            resolved = key.Registration;
            if (args.Count != 3 || !args.TryGetValue("sql", out var sql) ||
                !args.TryGetValue("parameters", out var parameters)) throw new Rejected("INVALID_REQUEST");
            byte[] input;
            try { input = global::Query.Parse(sql, parameters).Input; }
            catch (Exception e) when (e is FormatException or InvalidOperationException or ArgumentException)
            { throw new Rejected("INVALID_REQUEST"); }

            string? answer = null;
            bool limited = false;
            bool Validate(ReadOnlyMemory<byte> bytes)
            {
                try
                {
                    using var output = new MemoryStream(bytes.ToArray(), writable: false);
                    answer = global::Query.Decode(output);
                    return true;
                }
                catch (Rejected e) { limited = e.Code == "LIMIT"; return false; }
                catch (Exception e) when (e is IOException or InvalidDataException or ArgumentException or JsonException)
                { return false; }
            }
            // The launcher checks the physical target, owns capacity, deadline and
            // retirement, and returns bytes only after its final delivery fence.
            byte[]? proven;
            try { proven = await execute(key, input, Validate, token).ConfigureAwait(false); }
            catch (LedgerException e) when (e.Code == "BUSY") { throw new Rejected("BUSY"); }
            // The service can refuse a fresh pinned read during replay. The launcher
            // propagates this code after settlement. Cleanup failures are separate.
            catch (LedgerException e) when (e.Code == "REPLAY_IN_PROGRESS") { throw new Rejected("UNAVAILABLE"); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch { lock (gate) uncertain = true; throw; }
            token.ThrowIfCancellationRequested();
            if (limited) throw new Rejected("LIMIT");
            if (proven == null || answer == null || !lease.IsMember(key)) throw new Rejected("UNAVAILABLE");
            outcome = Outcome.Success;
            return (answer, false);
        }
        catch (Rejected e)
        {
            outcome = e.Code switch
            {
                "INVALID_REQUEST" => Outcome.InvalidRequest, "BUSY" => Outcome.Busy,
                "LIMIT" => Outcome.Limit, "UNAVAILABLE" => Outcome.Unavailable, _ => Outcome.Failed
            };
            return (e.Code, true);
        }
        catch (OperationCanceledException) { outcome = Outcome.Interrupted; return ("INTERRUPTED", true); }
        catch { return ("QUERY_FAILED", true); }
        finally
        {
            if (query && sink != null)
            {
                try
                {
                    sink.TryOffer(new QueryObservation(id, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        Stopwatch.GetElapsedTime(started).TotalMilliseconds, resolved, outcome));
                }
                catch { /* A reporting fault cannot change the query outcome. */ }
            }
            if (admitted) lock (gate) if (--pending == 0 && closed) drained.TrySetResult();
        }
    }

    private async ValueTask<string> Report(IDictionary<string, JsonElement>? args, CancellationToken token)
    {
        int minutes = 60;
        RegistrationSelection? selection = null;
        Guid? agent = null;
        if (args != null) foreach (var (name, value) in args)
        {
            switch (name)
            {
                case "window_minutes" when value.ValueKind == JsonValueKind.Number &&
                    value.TryGetInt32(out minutes) && minutes is >= 1 and <= 60: break;
                case "registration": selection = Resolve(value).Registration; break;
                case "agent" when value.ValueKind == JsonValueKind.String &&
                    Guid.TryParse(value.GetString(), out var guid): agent = guid; break;
                default: throw new Rejected("INVALID_REQUEST");
            }
        }
        TelemetrySummary summary;
        if (reader != null)
            summary = await reader.ReadAsync(new(minutes, selection, agent), token).ConfigureAwait(false);
        else
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var disabled = new SourceCoverage(Availability.Disabled, Partial: true);
            summary = new(now - minutes * 60000L, now, now, disabled, disabled, null, null, null, new(), null, new());
        }
        return JsonSerializer.Serialize(summary, Json);
    }

    // The caller supplies its approved shutdown budget. Timeout never implies release.
    internal async Task<bool> StopAsync(CancellationToken deadline)
    {
        lock (gate)
        {
            closed = true;
            if (pending == 0) drained.TrySetResult();
        }
        try
        {
            await stopping.CancelAsync().WaitAsync(deadline).ConfigureAwait(false);
            await drained.Task.WaitAsync(deadline).ConfigureAwait(false);
            // A failed retirement must keep this activation attached. The host
            // cannot admit a replacement on an unresolved helper lifetime.
            lock (gate) if (uncertain) return false;
            lease.Dispose();
            return true;
        }
        catch { return false; }
    }
}
