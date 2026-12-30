using System.Reflection;

namespace UserDimensions.Ledger;

internal sealed partial class MutationHost
{
    internal sealed partial class McpReadExpectation
    {
        internal sealed partial class BoundOpen
        {
            internal sealed partial class ServiceGate
            {
                // The helper digest must be supplied independently by the launcher.
                // Neither the bootstrap nor a helper reply chooses these pins.
                internal static ServiceGate? CreatePackaged(MutationHost host, McpObservationLease lease,
                    McpObservationKey key, string trustedHelper, McpModulePins measured, CancellationToken stop)
                {
                    var attributes = typeof(ServiceGate).Assembly
                        .GetCustomAttributes<System.Reflection.AssemblyMetadataAttribute>().ToArray();
                    string? Pin(string name) => attributes.Where(item => item.Key == name)
                        .Select(item => item.Value).ToArray() is [string value] ? value : null;
                    if (Pin("UddlMcpReaderSha256") is not { } reader ||
                        Pin("UddlMcpBridgeSha256") is not { } bridge) return null;
                    var expected = new McpModulePins(trustedHelper, reader, bridge);
                    if (expected != measured || Create(host, lease, key, expected, stop) is not { } gate)
                        return null;
                    gate.packaged = true;
                    return gate;
                }

                // Never call Resolve, AcquireContext or AuthorizeFirstSetup.
                // Caller retains the query, verified module files and helper until completion.
                private Context RequireWorker(MutationAuthenticatedCall call, Context? captured = null)
                {
                    // Caller holds gate then host.gate, never across logging or service work.
                    var host = open.owner.host;
                    if (phase != Phase.Dispatching || !ReferenceEquals(call, pending) || !Selected())
                        throw new LedgerException("SERVICE_BINDING_MISMATCH", 4, "Embedded selection expired.");
                    var current = host.contexts[open.OriginalTarget.DatabasePath];
                    if (!current.Ready.IsCompletedSuccessfully || current.Retired ||
                        captured != null && !ReferenceEquals(captured, current))
                        throw new LedgerException("CONTEXT_RETIRED", 4, "Selected owner unavailable.");
                    return current;
                }

                internal Task<MutationRoutedRegistration?> DispatchIdentityAsync(
                    MutationDatabaseProof? canonical, McpModulePins loaded) =>
                    QueueAsync(MutationCallOperation.Identity, canonical, loaded,
                        (service, call) => new MutationRoutedRegistration(open.OriginalTarget,
                            service.DescribeBinding(call, call.Binding.Request), service.ProjectionFileMissing),
                        reply =>
                        {
                            phase = Phase.IdentityResult;
                            return IdentityResult(reply, loaded) ? reply : null;
                        });

                private async Task<TResult?> QueueAsync<TReply, TResult>(MutationCallOperation required,
                    MutationDatabaseProof? canonical, McpModulePins loaded,
                    Func<MutationService, MutationAuthenticatedCall, TReply> execute,
                    Func<TReply, TResult?> confirm) where TResult : class
                {
                    MutationAuthenticatedCall call;
                    lock (gate)
                    {
                        if (operation != required || !Consume(canonical, loaded))
                            return Reject<TResult>();
                        phase = Phase.Dispatching;
                        call = pending!;
                    }

                    var host = open.owner.host;
                    EventDiagnosticContext? log = null;
                    CallBudget? budget = null;
                    try
                    {
                        log = call.Diagnostic = host.EventLog?.For(call.Binding);
                        log?.RequireHealthy();
#if UDDL_WAL_PILOT
                        if (log?.Writer.PilotPending is { } pilot)
                            log.Pilot = pilot.Authorize(call, null, null);
#elif UDDL_WAL_TARGET_READER
                        if (log != null && log.Writer.Replacement(log.Correlation) is { } pilot)
                            log.Pilot = pilot.Authorize(call, null, null);
#endif
                        if (log?.Correlation.RequestId != null)
                            log.Emit("SERVICE_REQUEST_STATE", EventDiagnostics.StateDetails("AUTHENTICATED_RECEIVED"));
                        log?.RequireHealthy();
                        Context worker;
                        lock (gate)
                        lock (host.gate)
                        {
                            worker = RequireWorker(call);
                            if (worker.IsOwnerThread) throw new InvalidOperationException("Reentrant dispatch.");
                            if (log == null) throw new LedgerException("EVENT_LOG_PERSISTENCE_FAILED", 6,
                                "Embedded dispatch requires service diagnostics.");
                            budget = host.Reserve(worker, 1024);
                        }
                        log.Check();
                        var queued = worker.Enqueue(service =>
                        {
                            lock (gate)
                            lock (host.gate) RequireWorker(call, worker);
                            return execute(service, call);
                        }, budget.Dispose, diagnostic: log);
                        budget = null;
                        var reply = await queued.ConfigureAwait(false);
                        log.RequireHealthy();
                        lock (gate)
                        lock (host.gate)
                        {
                            RequireWorker(call, worker);
                            return confirm(reply);
                        }
                    }
                    catch (Exception error)
                    {
                        Dispose();
                        if (log != null)
                        {
                            try
                            {
                                log.Emit("REQUEST_REJECTED", new {
                                    reason = EventDiagnostics.RejectionReason(error), error = EventDiagnostics.Error(error),
                                    limit = (error as LedgerException)?.DiagnosticLimit ??
                                        new EventLogSchema.Limit(error is LedgerException { Code: "RESOURCE_LIMIT" } ? "RESOURCE" : "NONE")
                                });
                            }
                            catch (EventLogFailure failure) { log.Failed(failure); }
                        }
                        throw EventDiagnostics.WithLoggingFailure(error, log);
                    }
                    finally { budget?.Dispose(); } // CallBudget release is idempotent.
                }
            }
        }
    }
}