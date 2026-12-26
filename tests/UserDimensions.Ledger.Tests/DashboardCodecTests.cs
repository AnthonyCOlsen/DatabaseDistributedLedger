using System.Buffers.Binary;
using System.Text;
using UserDimensions.Ledger;
using static UserDimensions.Ledger.DashboardControlCodec;

internal static partial class Tests
{
    internal static int DashboardCodec()
    {
        int checks = 0;
        void Require(bool condition, string label)
        {
            if (!condition) throw new InvalidOperationException(label);
            checks++;
        }
        static byte[] Wrap(string json)
        {
            byte[] bytes = [0, 0, 0, 0, .. Encoding.UTF8.GetBytes(json)];
            BinaryPrimitives.WriteInt32LittleEndian(bytes, bytes.Length - 4);
            return bytes;
        }
        static string Body(byte[] bytes) => Encoding.UTF8.GetString(bytes.AsSpan(4));

        var id = Guid.Parse("12345678-abcd-4321-aaaa-0123456789ab");
        var status = new Request(id, Verb.Status);
        var live = new Success(new(DashboardState.Running, "http://127.0.0.1:8787/"));
        var stopped = new Success(new(DashboardState.Stopped));
        var failed = new Success(new(DashboardState.Failed, Failure: DashboardFailure.ListenerLost));
        void Round(Request request, Reply reply)
        {
            var bytes = EncodeReply(request, reply);
            Require(DecodeReply(request, bytes) == reply, "reply round trip");
        }
        foreach (var verb in Enum.GetValues<Verb>())
        {
            var request = new Request(id, verb);
            Require(DecodeRequest(EncodeRequest(request)) == request, "request round trip");
            Round(request, verb == Verb.Stop ? stopped : live);
            foreach (var error in Enum.GetValues<Error>())
                Round(request, new Refusal(error, DashboardState.Starting));
        }
        foreach (var state in new[] { DashboardState.Disabled, DashboardState.Starting,
            DashboardState.Stopped, DashboardState.Stopping }) Round(status, new Success(new(state)));
        foreach (var failure in Enum.GetValues<DashboardFailure>())
            Round(status, new Success(new(DashboardState.Failed, Failure: failure)));
        Round(new(id, Verb.Stop), new Success(new(DashboardState.Disabled)));

        var query = EncodeRequest(status);
        var answer = EncodeReply(status, live);
        Require(Body(query) == "{\"v\":1,\"id\":\"12345678-abcd-4321-aaaa-0123456789ab\",\"verb\":\"status\"}",
            "request wire spelling");
        foreach (bool reply in new[] { false, true })
        {
            int limit = reply ? ReplyLimit : RequestLimit;
            var original = reply ? answer : query;
            bool Valid(byte[] bytes) => reply ? DecodeReply(status, bytes) != null : DecodeRequest(bytes) != null;
            for (int i = 0; i < original.Length; i++) Require(!Valid(original[..i]), "truncation");
            Require(!Valid([.. original, 0]) && !Valid([.. original, .. original]), "trailing frame");
            var body = Body(original);
            Require(Valid(Wrap(body.Insert(1, new string(' ', limit - original.Length + 4)))), "limit");
            Require(!Valid(Wrap(body.Insert(1, new string(' ', limit - original.Length + 5)))), "oversize");
            byte[] header = new byte[4];
            foreach (int n in new[] { 0, -1, limit + 1, int.MaxValue })
            {
                BinaryPrimitives.WriteInt32LittleEndian(header, n);
                Require(BodyLength(header, reply) == 0, "header bounds");
            }
            var broken = original.ToArray();
            broken[6] = 255;
            Require(!Valid(broken), "UTF8");
            foreach (string bad in new[] { body + "{}", body + " ", "\ufeff" + body, body[..^1],
                body.Insert(1, "\"v\":1,"), body.Insert(1, "\"database\":\"x\","),
                body.Insert(1, "\"x\":[[[[[[1]]]]]],"), body.Replace(":1,", ":1.0,"),
                body.Replace(":1,", ":2,"), body.Replace("status", "STATUS"), body.Replace("status", "open"),
                body.Replace(id.ToString(), Guid.Empty.ToString()), body.Replace("abcd", "ABCD") })
                Require(!Valid(Wrap(bad)), "schema");
        }

        Require(DecodeReply(new(Guid.Parse("12345678-abcd-4321-aaaa-0123456789ac"), Verb.Status), answer) is null &&
            DecodeReply(new(id, Verb.Start), answer) is null, "wrong correlation");
        Require(DecodeReply(status, []) is null, "lost reply");
        Require(DecodeRequest(Wrap("{\"verb\":\"status\",\"v\":1,\"id\":\"" + id + "\"}")) == status,
            "property order");
        var ok = Body(answer);
        var refusal = Body(EncodeReply(status, new Refusal(Error.Busy, DashboardState.Stopping)));
        var unavailable = Body(EncodeReply(status, failed));
        foreach (var bad in new[] { ok.Replace("127.0.0.1", "localhost"), ok.Replace("8787", "65536"),
            ok.Replace("8787", "0"), ok.Replace("8787", "08787"), ok.Replace("8787/", "8787/x"),
            ok.Replace("running", "unknown"), ok.Replace("running", "stopped"), ok.Replace("true", "1"),
            ok.Replace("\"failure\":null", "\"failure\":null,\"failure\":null"),
            ok.Replace("\"error\":null", "\"error\":{}"), ok.Replace("\"error\":null", "\"error\":\"\\uD800\""),
            refusal.Replace("busy.", "again."), refusal.Replace("\"retryable\":false", "\"retryable\":true"),
            refusal.Replace("stopping", "unknown"), unavailable.Replace("\"listener_lost\"", "null"),
            unavailable.Replace("failed", "running") })
            Require(DecodeReply(status, Wrap(bad)) == null, "unexpected outcome");
        foreach (var verb in new[] { Verb.Start, Verb.Restart, Verb.Stop })
        {
            var substituted = Body(EncodeReply(status, verb == Verb.Stop ? live : stopped))
                .Replace("status", verb.ToString().ToLowerInvariant());
            Require(DecodeReply(new(id, verb), Wrap(substituted)) == null, "false achievement");
        }
        Console.WriteLine($"PASS Dashboard codec {checks} synthetic checks");
        return 0;
    }
}
