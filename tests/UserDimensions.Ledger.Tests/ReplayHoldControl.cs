using UserDimensions.Ledger;

internal static class ReplayHoldControl
{
    internal static int Production()
    {
        var types = typeof(LedgerInstance).Assembly.GetTypes();
        return types.Any(t => t.Name is "ReplayTestLaunch" or "ReplayTestConfig" or "ReplayTestHold") ? 1 : 0;
    }

#if UDDL_REPLAY_TEST
    // Isolated owner boundary driver. Its stdin/stdout never enter the inherited
    // protocol. No Ledger, service, native client or SQL is created here.
    internal static int Run()
    {
        try
        {
            using var hold = ReplayTestLaunch.Open();
            if (hold is null) { Console.WriteLine("DISABLED"); return 0; }
            Console.WriteLine("READY");
            var owner = new ProjectionApplicationContext();
            var target = new MutationDatabaseTarget("/one/db", "/one/state", Guid.NewGuid(),
                new string('a', 64), new string('b', 64), new string('c', 128));
            var other = target with { DatabasePath = "/two/db" };
            var reconstruction = new ProjectionReconstruction(target);
            var otherReconstruction = new ProjectionReconstruction(other);
            Task wait = Task.CompletedTask;
            while (Console.ReadLine() is { } line)
            {
                var fields = line.Split(' ');
                var id = fields.Length == 2 ? Guid.Parse(fields[1]) : Guid.Empty;
                switch (fields[0])
                {
                    case "ADMIT":
                        if (hold.IsArmedFor(id)) hold.Admitted(id, target);
                        Console.WriteLine("OK");
                        break;
                    case "ARMED?":
                        Console.WriteLine(hold.IsArmedFor(id) ? "ARMED" : "NO"); break;
                    case "GATE":
                        try { using var admission = reconstruction.Enter(); Console.WriteLine("OPEN"); }
                        catch (LedgerException e) { Console.WriteLine(e.Code); }
                        break;
                    case "PHASE":
                        Console.WriteLine(reconstruction.ObserveAttempt()?.Phase ?? "NONE"); break;
                    case "HOLD":
                    case "BEFORE_STAT":
                    case "OTHER":
                        var coordinator = fields[0] == "OTHER" ? otherReconstruction : reconstruction;
                        var attempt = coordinator.Acquire(owner, id);
                        attempt.StatPrepared = fields[0] != "BEFORE_STAT";
                        wait = coordinator.HoldPreparedAttempt(hold, attempt, owner, CancellationToken.None);
                        Console.WriteLine(wait.IsCompleted ? "FREE" : "WAITING");
                        break;
                    case "FAIL": hold.Failed(id, target); Console.WriteLine("OK"); break;
                    case "LOST": owner.Disconnect(); Console.WriteLine("OK"); break;
                    case "WAIT": wait.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult(); Console.WriteLine("FREE"); break;
                    default: return 2;
                }
            }
            return 0;
        }
        catch (Exception error) when (error is InvalidDataException or IOException or System.Text.Json.JsonException or UnauthorizedAccessException)
        { Console.Error.WriteLine(error.GetType().Name); return 2; }
    }
#endif
}
