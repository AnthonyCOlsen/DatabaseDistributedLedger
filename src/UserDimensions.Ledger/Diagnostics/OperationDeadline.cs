using System.Diagnostics;

namespace UserDimensions.Ledger;

// Keep the independently firing sources alongside the token used for I/O.
// A linked token alone cannot tell which of its sources canceled the call.
internal sealed class OperationDeadline : IDisposable
{
    private static readonly AsyncLocal<OperationDeadline?> enclosing = new();
    private readonly CancellationTokenSource? timer;
    private readonly CancellationTokenSource combined;
    private readonly long start;
    private readonly long? milliseconds;
    private readonly string scope;
    private readonly OperationDeadline? parent;
    private readonly bool independentInput;
    internal CancellationToken Input { get; }
    internal CancellationToken Token { get; }
    internal Guid Id { get; } = Guid.NewGuid();
    internal long Elapsed => (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
    internal long Start => start;
    internal long EnclosingDeadline => parent?.EffectiveDeadline ?? long.MaxValue;
    private long EffectiveDeadline => milliseconds is {} budget
        ? Math.Min(EnclosingDeadline, start + (long)(Stopwatch.Frequency * (budget / 1000.0)))
        : EnclosingDeadline;

    internal OperationDeadline(CancellationToken input, long? milliseconds, string scope = "OPERATION",
        bool independentInput = false)
    {
        Input = input;
        this.milliseconds = milliseconds;
        this.scope = scope;
        this.independentInput = independentInput;
        parent = enclosing.Value is {} outer && outer.Token == input ? outer : null;
        start = Stopwatch.GetTimestamp();
        if (milliseconds is {} budget)
        {
            timer = new CancellationTokenSource(TimeSpan.FromMilliseconds(budget));
            combined = CancellationTokenSource.CreateLinkedTokenSource(input, timer.Token);
        }
        else combined = CancellationTokenSource.CreateLinkedTokenSource(input);
        Token = combined.Token;
    }

    internal IDisposable Enter()
    {
        var previous = enclosing.Value;
        enclosing.Value = this;
        return new Restore(previous);
    }
    private sealed class Restore(OperationDeadline? previous) : IDisposable
    {
        public void Dispose() => enclosing.Value = previous;
    }

    // Called at the observed interruption, before disposal or error conversion.
    internal EventLogSchema.Limit Cause()
    {
        bool expired = timer?.IsCancellationRequested == true;
        bool interrupted = Input.IsCancellationRequested;
        if (!Token.IsCancellationRequested || expired == interrupted) return new("UNKNOWN");
        if (expired)
            return new(scope, null, Id, EventLogSchema.Number(milliseconds!.Value),
                EventLogSchema.Number(Elapsed), "MILLISECONDS");
        return parent?.Cause() ?? (independentInput ? new("CANCELLATION") : new("UNKNOWN"));
    }

    internal static EventLogSchema.Limit Interrupted(OperationCanceledException error,
        CancellationToken waiting, OperationDeadline? active)
    {
        // An unrelated cancellation (including one with no identified token)
        // is not evidence that our own timer terminated this operation.
        if (active is not null)
            return error.CancellationToken == active.Token ? active.Cause() : new("UNKNOWN");
        if (error.CancellationToken != waiting || !waiting.IsCancellationRequested) return new("UNKNOWN");
        return enclosing.Value is {} outer && outer.Token == waiting ? outer.Cause() : new("UNKNOWN");
    }

    internal static string Reason(EventLogSchema.Limit limit) => limit.Scope switch
    {
        "OPERATION" => "OPERATION_LIMIT",
        "OVERALL_COMMIT" => "OVERALL_COMMIT_LIMIT",
        "CANCELLATION" => "CALLER_CANCELED",
        "RESOURCE" => "RESOURCE_LIMIT",
        _ => "UNKNOWN"
    };

    public void Dispose()
    {
        combined.Dispose();
        timer?.Dispose();
    }
}
