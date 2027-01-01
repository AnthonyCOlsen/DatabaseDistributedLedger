using System.Globalization;
using System.Text;
using System.Text.Json;

sealed class Rejected(string code) : Exception
{
    public string Code { get; } = code;
}

sealed partial record Query(byte[] Input)
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

    private static void Require(bool condition)
    {
        if (!condition) throw new Rejected("INVALID_REQUEST");
    }

    private static void Put(BinaryWriter writer, byte[] bytes)
    {
        Require(bytes.Length <= 8192);
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }

    public static Query Parse(JsonElement sql, JsonElement parameters)
    {
        Require(sql.ValueKind == JsonValueKind.String && parameters.ValueKind == JsonValueKind.Array &&
                parameters.GetArrayLength() <= 32);
        // Preserve the exact SQL. Only the pinned engine parses the statement.
        var text = sql.GetString()!;
        Require(text.Length != 0 && !text.Contains('\0'));
        using var data = new MemoryStream();
        using var w = new BinaryWriter(data);
        Put(w, Utf8.GetBytes(text));
        w.Write(parameters.GetArrayLength());
        foreach (var cell in parameters.EnumerateArray())
        {
            if (cell.ValueKind == JsonValueKind.Null) { w.Write(5); continue; }
            Require(cell.ValueKind == JsonValueKind.Object && cell.EnumerateObject().Count() == 2 &&
                    cell.TryGetProperty("type", out _) && cell.TryGetProperty("value", out _));
            var value = cell.GetProperty("value");
            switch (cell.GetProperty("type").GetString())
            {
                case "INTEGER":
                    Require(long.TryParse(value.GetString(), NumberStyles.AllowLeadingSign, Invariant, out long i)
                            && i.ToString(Invariant) == value.GetString());
                    w.Write(1); w.Write(i); break;
                case "REAL":
                    Require(value.TryGetDouble(out var real) && double.IsFinite(real));
                    w.Write(2); w.Write(real); break;
                case "TEXT":
                    string str = value.GetString() ?? throw new Rejected("INVALID_REQUEST");
                    Require(!str.Contains('\0'));
                    w.Write(3); Put(w, Utf8.GetBytes(str)); break;
                case "BLOB":
                    string b64 = value.GetString() ?? throw new Rejected("INVALID_REQUEST");
                    Require(b64.Length <= 8192);
                    var blob = Convert.FromBase64String(b64);
                    Require(Convert.ToBase64String(blob) == b64);
                    w.Write(4); Put(w, blob); break;
                default: throw new Rejected("INVALID_REQUEST");
            }
            Require(data.Length <= 32768);
        }
        Require(data.Length <= 32768);
        return new(data.ToArray());
    }

    internal static JsonElement Schema => JsonSerializer.Deserialize<JsonElement>("""
        {
          "type":"object","additionalProperties":false,"required":["sql","parameters"],
          "properties":{
            "sql":{"type":"string","maxLength":8192},
            "parameters":{"type":"array","maxItems":32,"items":{"oneOf":[
              {"type":"null"},
              {"type":"object","additionalProperties":false,"required":["type","value"],
               "properties":{"type":{"enum":["INTEGER","TEXT","BLOB"]},"value":{"type":"string","maxLength":8192}}},
              {"type":"object","additionalProperties":false,"required":["type","value"],
               "properties":{"type":{"const":"REAL"},"value":{"type":"number"}}}
            ]}}
          }
        }
        """);

    internal static string Decode(MemoryStream output)
    {
        if (output.Length > 131072) throw new Rejected("LIMIT");
        output.Position = 0;
        using var r = new BinaryReader(output);
        byte[] ReadBytes(int n)
        {
            if (n < 0 || n > 65536 || n > output.Length - output.Position) throw new InvalidDataException();
            return r.ReadBytes(n);
        }
        string? ReadText(bool optional = false)
        {
            int n = r.ReadInt32();
            return optional && n == -1 ? null : Utf8.GetString(ReadBytes(n));
        }
        object? Cell() => r.ReadInt32() switch
        {
            1 => new { type = "INTEGER", value = r.ReadInt64().ToString(Invariant) },
            2 => new { type = "REAL", value = r.ReadDouble() },
            3 => new { type = "TEXT", value = ReadText() },
            4 => new { type = "BLOB", value = Convert.ToBase64String(ReadBytes(r.ReadInt32())) },
            5 => null,
            _ => throw new InvalidDataException()
        };

        int count = r.ReadInt32();
        if (count is < 1 or > 32) throw new InvalidDataException();
        var columns = Enumerable.Range(0, count).Select(_ => new { name = ReadText(), declaredType = ReadText(true) }).ToArray();
        var rows = new List<object?[]>();
        int tag;
        while ((tag = r.ReadInt32()) == 1)
        {
            if (rows.Count == 100) throw new InvalidDataException();
            rows.Add(Enumerable.Range(0, count).Select(_ => Cell()).ToArray());
        }
        if (tag is not (0 or 2) || output.Position != output.Length) throw new InvalidDataException();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { columns, rows, truncated = tag == 2 });
        if (bytes.Length > 262144) throw new Rejected("LIMIT");
        return Utf8.GetString(bytes);
    }
}
