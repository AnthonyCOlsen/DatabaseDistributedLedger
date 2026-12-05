using UserDimensions.Ledger;
if (args.Length > 0 && args[0] == "service")
{
    using var stop = new CancellationTokenSource();
    ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; stop.Cancel(); };
    Console.CancelKeyPress += cancel;
    try { return LedgerServiceManagement.Run(args, Console.Out, Console.Error, stop.Token); }
    finally { Console.CancelKeyPress -= cancel; }
}
return Management.Run(args,Console.Out,Console.Error);
