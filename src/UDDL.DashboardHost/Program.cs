using UDDL.DashboardHost;
using UserDimensions.Ledger;

// Only service hosting belongs here. Management and provisioning stay with ledgerctl.
// The service owns settings and supplies a validated port per activation.
if (args is not ["service", "run" or "dispatch", "--registry", _])
{
    Console.Error.WriteLine("Expected service run|dispatch --registry ABS.");
    return 2;
}

using var stop = new CancellationTokenSource();
ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; stop.Cancel(); };
Console.CancelKeyPress += cancel;
try
{
    return LedgerServiceManagement.RunDashboardHost(args, Console.Out, Console.Error, stop.Token,
        static (activation, ready, port) => DashboardWeb.Factory(port)(activation, ready),
        new OptionalListeners(static () => new McpListener(), static () => new TraceListener()));
}
finally { Console.CancelKeyPress -= cancel; }
