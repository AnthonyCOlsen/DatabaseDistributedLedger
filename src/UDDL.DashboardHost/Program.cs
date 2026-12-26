using UserDimensions.Ledger;

// Only service hosting belongs here. Management and provisioning stay with ledgerctl.
// Dashboard delivery remains disabled until the service lifecycle integration is ready.
if (args is not ["service", "run" or "dispatch", "--registry", _])
{
    Console.Error.WriteLine("Expected service run|dispatch --registry ABS.");
    return 2;
}

using var stop = new CancellationTokenSource();
ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; stop.Cancel(); };
Console.CancelKeyPress += cancel;
try { return LedgerServiceManagement.Run(args, Console.Out, Console.Error, stop.Token); }
finally { Console.CancelKeyPress -= cancel; }
