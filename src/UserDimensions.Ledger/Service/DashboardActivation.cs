namespace UserDimensions.Ledger;

// A new write-only capability per factory invocation. Report the actual
// port of the sole verified HTTP 127.0.0.1 binding before StartAsync returns.
// Report unexpected loss promptly, including during startup.
public interface IDashboardActivation
{
    void ReportServing(int actualPort);
    void ReportFailure(DashboardHostFailure failure);
}

public enum DashboardHostFailure { BindFailed, StartFailed, ListenerLost }

internal enum DashboardState { Disabled, Starting, Running, Stopping, Stopped, Failed }
internal enum DashboardFailure { BindFailed, StartFailed, ListenerLost, CleanupIncomplete, ConfigurationInvalid, StorageUnavailable }
internal readonly record struct DashboardStatus(DashboardState State, string? EffectiveUrl = null,
    DashboardFailure? Failure = null);
