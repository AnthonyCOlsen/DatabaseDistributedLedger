using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;


// #error UNBOUND_FIXTURE_CHANNEL
static partial class Proof
{
    static readonly string App = AppContext.BaseDirectory;
    const BindingFlags Instance = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance;
    static void Need(bool ok) { if (!ok) throw new InvalidDataException(); }
    static object Field(object x, string name) => x.GetType().GetField(name, Instance)!.GetValue(x)!;
    static object Method(object x, string name, params object[] args) =>
        x.GetType().GetMethod(name, Instance)!.Invoke(x, args)!;
    static SafeHandle Handle(Stream s) => s switch
    {
        PipeStream p => p.SafePipeHandle,
        FileStream f => f.SafeFileHandle,
        _ => throw new InvalidOperationException()
    };
    static void Empty(Stream s) => Need(s.ReadByte() == -1);

    // Agent links the reviewed private child-side transport into B.proof.
    // Never send an authority key to the fixture. Borrow until duplicate ACK.
    private static partial bool Offer(int role, SafeHandle original, long tick, CancellationToken stop);
    private static partial bool StreamFact(int role, int stream, long tick);
    // Separate thread. The signal covers the original fixture channel and
    // cached lookup only. No claim about bootstrap write or flush ordering.
    static void Early(object launcher, TaskCompletionSource ready,
        TaskCompletionSource<Process> result, CancellationToken stop,long until)
    {
        try {
            var input = Field(launcher,"redirects");
            var redirected = input.GetType().GetField("Input", Instance)!;
            var childField = launcher.GetType().GetField("child", Instance)!;
            ConnectB(stop).GetAwaiter().GetResult();
            stop.ThrowIfCancellationRequested();
            ready.SetResult();
            while (redirected.GetValue(input) == null) {
                stop.ThrowIfCancellationRequested();
                Thread.Yield();
            }
            stop.ThrowIfCancellationRequested();
            var original = (Process)childField.GetValue(launcher)!;
            // Offer.cs owns DangerousAddRef until the duplicate and live capture ACK.
            Creator02.Publish(2,original.SafeHandle,Stopwatch.GetTimestamp(),stop,until);
            Need(Stopwatch.GetTimestamp()<until);
            Need(Offer(2,original.SafeHandle,Stopwatch.GetTimestamp(),stop));
            result.SetResult(original);
        } catch (Exception ex) {
            ready.TrySetException(ex);
            result.TrySetException(ex);
        }
    }
    static async Task Launcher(CancellationToken stop,long until)
    {
        string file = Path.Combine(App, "UserDimensions.Ledger.dll");
        var asm = Assembly.LoadFrom(file);
        Need(asm.Location == file);
        object New(string type, params object[] args) => Activator.CreateInstance(
            asm.GetType("UserDimensions.Ledger." + type, true)!, Instance, null, args, null)!;
        var launcher = New("McpWindowsLauncher");
        // Both this value and the actual argument must fail the exact .DLDB suffix check.
        string invalid = Path.Combine(App, "synthetic.no-open");
        Need(!File.Exists(invalid) && !Directory.Exists(invalid) && !invalid.EndsWith(".DLDB", StringComparison.OrdinalIgnoreCase));
        var target = New("MutationDatabaseTarget", invalid, App, Guid.NewGuid(),
            new string('a',64), new string('b',64), new string('c',128));
        var key = New("McpObservationKey", Guid.NewGuid(),
            New("RegistrationSelection", Guid.NewGuid(), Guid.NewGuid(), 1L));
        Console.WriteLine("LAUNCH_BEGIN");
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var early = new TaskCompletionSource<Process>(TaskCreationOptions.RunContinuationsAsynchronously);
        var token = linked.Token;
        var watcher = new Thread(() => Early(launcher,ready,early,token,until)) { IsBackground=true };
        Task start;
        Process original;
        watcher.Start();
        try {
            await ready.Task.WaitAsync(stop);
            stop.ThrowIfCancellationRequested();
            start = (Task)Method(launcher,"Start",target,key,token);
            original = await early.Task.WaitAsync(stop);
            await start.WaitAsync(stop);
        } finally {
            // No new time allocation. An unjoined watcher invalidates the fixture.
            try { if (!early.Task.IsCompletedSuccessfully || stop.IsCancellationRequested) linked.Cancel(); }
            finally {
                while (!watcher.Join(0)) {
                    stop.ThrowIfCancellationRequested();
                    Thread.Yield();
                }
            }
        }
        Need(start.GetType().GetProperty("Result")!.GetValue(start) != null);
        var child = (Process)Field(launcher,"child");
        Need(ReferenceEquals(child, original));
        Console.WriteLine($"LAUNCH_OWNED pid={child.Id}");
        var process = child.SafeHandle;
        var projection = (Stream)Field(launcher,"projection");
        var identity = (Stream)Field(launcher,"identity");
        Stream input = child.StandardInput.BaseStream, output = child.StandardOutput.BaseStream, error = child.StandardError.BaseStream;
        var channels = new[]{identity,projection}.SelectMany(s => s.GetType().GetFields(Instance)
            .Select(f=> f.GetValue(s)).OfType<PipeStream>()).ToArray();
        var files = (List<FileStream>)Field(launcher,"held");
        var handles = channels.Select(Handle).Concat(new[]{Handle(input), Handle(output), Handle(error)})
            .Concat(files.Select(Handle)).Append(process).ToArray();
        Need(channels.Length == 4 && files.Count == 8 && handles.Length == 16 &&
            handles.All(h=>!h.IsClosed && !h.IsInvalid) && handles.Select(h=>h.DangerousGetHandle()).Distinct().Count()==16);
        Console.WriteLine("LAUNCH_FOUR_ENDS_AND_PINS");
        await child.WaitForExitAsync(stop);
        Need(child.HasExited && child.ExitCode == 4 && child.StartInfo.ArgumentList.Count == 2 &&
             child.StartInfo.ArgumentList[1] == invalid && !File.Exists(invalid));
        Empty(output); Need(StreamFact(2,1,Stopwatch.GetTimestamp())); Empty(error); Need(StreamFact(2,2,Stopwatch.GetTimestamp())); Empty(identity); Empty(projection);
        Console.WriteLine("LAUNCH_EXIT_4_EOF");
        Need(StreamFact(2,4,Stopwatch.GetTimestamp()));
        projection.Dispose(); // Service owns this endpoint after Start.
        var retire = (Task)Method(launcher,"Retire");
        await retire.WaitAsync(stop);
        Need(retire.GetType().GetProperty("Result")!.GetValue(retire)!.ToString()=="Aborted");
        Need(handles.All(h=>h.IsClosed));
        Need(StreamFact(2,3,Stopwatch.GetTimestamp()));
        Console.WriteLine("LAUNCH_CLOSED_16");
    }

    static async Task<string> Capture(StreamReader stream, CancellationToken stop, int role, int which)
    {
        var data = new char[2048];
        int n = await stream.ReadBlockAsync(data.AsMemory(),stop);
        Need(n < data.Length && StreamFact(role,which,Stopwatch.GetTimestamp()));
        return new string(data,0,n);
    }

    static async Task Role(int mode, CancellationToken stop,long until)
    {
        string dir = Path.GetFullPath(Path.Combine(App,"..","role")) + "\\";
        Need(dir.EndsWith('\\') && !dir.EndsWith(@"\\"));
        var info = new ProcessStartInfo(Path.Combine(dir,"probe.exe"))
        {
            UseShellExecute=false, CreateNoWindow=true, WorkingDirectory=dir,
            RedirectStandardOutput=true, RedirectStandardError=true,
            ArgumentList={"reviewed-initializer-only",mode.ToString(),dir}
        };
        using var p = Process.Start(info)!;
        int role = mode switch {0=>3,3=>4,4=>5,_=>throw new InvalidOperationException()};
        Creator02.Publish(role,p.SafeHandle,Stopwatch.GetTimestamp(),stop,until);
        Need(Stopwatch.GetTimestamp()<until);
        Need(Offer(role,p.SafeHandle,Stopwatch.GetTimestamp(),stop));
        Console.WriteLine($"ROLE_OWNED mode={mode} pid={p.Id}");
        using var stdout=p.StandardOutput;
        using var stderr=p.StandardError;
        var handles = new[]{Handle(stdout.BaseStream),Handle(stderr.BaseStream),p.SafeHandle};
        var output=Capture(stdout,stop,role,1);
        var error=Capture(stderr,stop,role,2);
        await p.WaitForExitAsync(stop);
        Need(p.HasExited && p.ExitCode==0 && (await error).Length==0);
        var lines=(await output).Replace("\r\n","\n").Split('\n');
        Need(lines.Length==4 && lines[2]=="PASS INITIALIZER ONLY" && lines[3]=="");
        for(int pass=0; pass<2; ++pass)
        {
            string prefix=$"mode={mode} pass={pass} entered=1 loads={(mode==0?3:2)} reports=1 result={(mode==0?0:14)} invokeRc=0 roleRc=0 diagRc=0 ";
            Need(lines[pass].StartsWith(prefix,StringComparison.Ordinal));
            var fields=lines[pass][prefix.Length..].Split(' ');
            string[] names=["entry","probe","reported","returned","retained"];
            Need(fields.Length==5);
            ulong Pointer(int i)
            {
                Need(fields[i].StartsWith(names[i]+"=",StringComparison.Ordinal));
                return Convert.ToUInt64(fields[i][(names[i].Length+1)..],16);
            }
            ulong entry=Pointer(0), probe=Pointer(1);
            Need(entry!=0 && probe!=0 && probe!=entry && Pointer(2)==(mode==3 ? 0 : entry) &&
                Pointer(3)==(mode==4 ? probe : mode==3 ? 0 : entry) && Pointer(4)==(mode==0 ? entry : 0));
        }
        Need(lines[0].Replace(" pass=0 "," pass=1 ")==lines[1]);
        Need(StreamFact(role,4,Stopwatch.GetTimestamp()));
        stdout.Dispose(); stderr.Dispose(); p.Dispose();
        Need(handles.All(h=>h.IsClosed));
        Need(StreamFact(role,3,Stopwatch.GetTimestamp()));
        Console.WriteLine($"ROLE_VERIFIED mode={mode} cached=1 closed=3");
    }

    static async Task<int> Main(string[] args)
    {
        try
        {
            Need(args is ["reviewed-mcp25-only"] && RuntimeInformation.ProcessArchitecture==Architecture.X64 &&
                Environment.Version.ToString()=="10.0.16" && OperatingSystem.IsWindows());
            foreach(int mode in new[]{-1,0,3,4})
            {
                long started=Stopwatch.GetTimestamp();
                using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(15));
                long until=checked(started+15L*Stopwatch.Frequency);
                var work = Task.Run(() => mode<0 ? Launcher(budget.Token,until) : Role(mode,budget.Token,until));
                await work.WaitAsync(budget.Token);
                Need(!budget.IsCancellationRequested && Stopwatch.GetTimestamp()<until);
            }
            Console.WriteLine("PROOF_COMPLETE");
            return 0;
        }
        catch { Console.WriteLine("PROOF_HOLD"); return 71; }
    }
}

