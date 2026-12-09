using System.Text.Json;

namespace UserDimensions.Ledger;

// Transport-specific code authenticates the OS peer before entering this loop.
// Session proof, submission uncertainty and bounded replies are common on both OSes.
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class MutationStreamServer
{
    internal static async Task Serve(MutationHost host, Stream pipe, CancellationToken stop)
    {
        MutationHost.Session? session = null;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                readDeadline.CancelAfter(TimeSpan.FromSeconds(30));
                var bytes = await MutationPipeProtocol.Read(pipe, readDeadline.Token).ConfigureAwait(false);
                MutationPipeProtocol.Call? call = null;
                bool mayHaveBeenSubmitted = false;
                byte[] reply;
                try
                {
                    call = MutationPipeProtocol.Decode(bytes);
                    session ??= host.Connect(call.Target);
                    object data;
                    if (call.Challenge)
                        data = session.Challenge(call.Target, call.Operation, call.Request, call.Intent, call.Position, call.Consent, call.HistoryInput, call.Configuration);
                    else
                    {
                        // Cancellation of I/O does not cancel the owned call.
                        // Conservative transport knowledge is distinct from
                        // the eventual service publication outcome.
                        mayHaveBeenSubmitted = call.Operation is MutationCallOperation.Prepare or MutationCallOperation.PreparePublication or MutationCallOperation.Resume or MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent or MutationCallOperation.HistoricalPublication or MutationCallOperation.ImportHistory or MutationCallOperation.Configure or MutationCallOperation.RecoverGenesis;
                        data = call.Operation switch {
                            MutationCallOperation.CreateConsent or MutationCallOperation.RecoverConsent =>
                                await session.CountersignConsent(call.Target, call.Proof!, call.Request, call.Consent!,
                                    call.Operation == MutationCallOperation.RecoverConsent).ConfigureAwait(false),
                            MutationCallOperation.RecoverGenesis => await session.RecoverGenesis(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.Route => await session.Locate(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.ReadConfiguration or MutationCallOperation.Configure =>
                                await session.Configuration(call.Target, call.Proof!, call.Request, call.Configuration).ConfigureAwait(false),
                            MutationCallOperation.ReadHistory => await session.ReadHistory(call.Target, call.Proof!,
                                call.Request, call.HistoryInput!).ConfigureAwait(false),
                            MutationCallOperation.ImportHistory => await session.ImportHistory(call.Target, call.Proof!,
                                call.Request, call.HistoryInput!).ConfigureAwait(false),
                            MutationCallOperation.ClassifyHistory => await session.ClassifyHistory(call.Target, call.Proof!,
                                call.Request, call.HistoryInput!).ConfigureAwait(false),
                            MutationCallOperation.Status => await session.Status(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.Identity => await session.Identity(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.Prepare => await session.Prepare(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                            MutationCallOperation.HistoricalPublication =>
                                await session.HistoricalPublication(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                            MutationCallOperation.PreparePublication => await session.PreparePublication(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                    MutationCallOperation.Cancel => await session.Cancel(call.Target, call.Proof!, call.Intent!).ConfigureAwait(false),
                            MutationCallOperation.Lookup => await session.Lookup(call.Target, call.Proof!, call.Request, call.Intent).ConfigureAwait(false),
                            MutationCallOperation.Resume => call.Intent is null
                                ? await session.ResumeRetained(call.Target, call.Proof!, call.Request).ConfigureAwait(false)
                                : await session.Resume(call.Target, call.Proof!, call.Intent).ConfigureAwait(false),
                            MutationCallOperation.ReadEvent => await session.ReadPublishedEvent(call.Target, call.Proof!, call.Request, call.Position).ConfigureAwait(false),
                            MutationCallOperation.Reopen => await Reopen().ConfigureAwait(false),
                            MutationCallOperation.Discover => await session.Discover(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            MutationCallOperation.ReadBarrier => await session.ReadBarrier(call.Target, call.Proof!, call.Request).ConfigureAwait(false),
                            _ => throw new LedgerException("INVALID_ARGUMENT", 2, "Unsupported operation.")
                        };
                    }
                    reply = JsonSerializer.SerializeToUtf8Bytes(new {
                        version = 1, request_id = call.Request, operation = (int)call.Operation,
                        binding = MutationPipeProtocol.ReplyBinding(call), ok = true, data, error = (object?)null
                    });
                    async Task<object> Reopen()
                    {
                        var replacement = await session.Reopen(call.Target, call.Proof!, call.Request).ConfigureAwait(false);
                        session.Dispose();
                        session = replacement;
                        return new { Reopened = true, Target = replacement.Target };
                    }
                }
                catch (Exception e) when (e is LedgerException or IOException or UnauthorizedAccessException or
                    ArgumentException or JsonException or FormatException or InvalidOperationException)
                {
                    // No exception text/paths/payloads or private key material
                    // are echoed across this boundary.
                    reply = JsonSerializer.SerializeToUtf8Bytes(new {
                        version = 1, request_id = call?.Request, operation = (int?)call?.Operation,
                        binding = MutationPipeProtocol.ReplyBinding(call), ok = false, data = (object?)null,
                        error = new { code = e is LedgerException le ? le.Code : "REQUEST_FAILED",
                            possible_submission = mayHaveBeenSubmitted, next = MutationPipeProtocol.DiagnosticNext(call?.Operation) }
                    });
                }
                using var writeDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                writeDeadline.CancelAfter(TimeSpan.FromSeconds(30));
                await MutationPipeProtocol.Write(pipe, reply, writeDeadline.Token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or LedgerException) { }
        finally { session?.Dispose(); }
    }
}
