#if UDDL_WIN_REGISTERED_WAL
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.Versioning;
using UserDimensions.Ledger;

[SupportedOSPlatform("windows")]
internal static class McpImage
{
    // The child waits for stdin EOF so the first check needs no sleep or readiness handshake.
    internal static int Run()
    {
        string image = Environment.ProcessPath ?? throw new InvalidOperationException();
        var start = new ProcessStartInfo(image)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true
        };
        if (Path.GetFileName(image).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        start.ArgumentList.Add("--mcp-image-child");

        using var child = Process.Start(start) ?? throw new IOException("Child did not start.");
        try
        {
            McpWindowsLauncher.VerifyStartedImage(child, image);
            Refused(() => McpWindowsLauncher.VerifyStartedImage(child, image + ".other"),
                "Unverified helper image.");
        }
        finally
        {
            child.StandardInput.Close();
            if (!child.WaitForExit(10_000))
            {
                child.Kill();
                if (!child.WaitForExit(2_000)) throw new IOException("Child exit unresolved.");
                throw new TimeoutException("Child did not retire normally.");
            }
        }
        if (child.ExitCode != 0) throw new IOException("Child did not exit cleanly.");
        Refused(() => McpWindowsLauncher.VerifyStartedImage(child, image), "Helper exited before bootstrap.");

        using var invalid = new SafeProcessHandle(IntPtr.Zero, ownsHandle: false);
        try
        {
            McpWindowsLauncher.ImagePath(invalid);
            throw new InvalidOperationException("Invalid process handle accepted.");
        }
        catch (Win32Exception error) when (error.NativeErrorCode != 0) { }
        Console.WriteLine("PASS immediate image match, mismatch, early exit and failed image query");
        return 0;
    }

    private static void Refused(Action action, string reason)
    {
        try { action(); }
        catch (IOException error) when (error.Message == reason) { return; }
        throw new InvalidOperationException($"Expected refusal: {reason}");
    }
}
#endif
