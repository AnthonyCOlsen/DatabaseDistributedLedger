using System.Text.Json;
using System.Text.Json.Serialization;

namespace UserDimensions.Ledger;

// Optional, bounded private IPC metadata. It is authenticated with the call,
// never consumed as target authority and never part of signed ledger blocks.
internal sealed record EventCallCorrelation(Guid Connection,Guid Attempt,Guid? Statement)
{
    private static readonly AsyncLocal<EventCallCorrelation?> current=new();
    internal static EventCallCorrelation? Current=>current.Value;
    internal static IDisposable Enter(EventCallCorrelation? value)
    {var prior=current.Value;current.Value=value;return new Scope(prior);}
    private sealed class Scope(EventCallCorrelation? prior):IDisposable
    {public void Dispose()=>current.Value=prior;}
    internal static EventCallCorrelation? Read(JsonElement value)
    {
        if(value.ValueKind==JsonValueKind.Null)return null;
        StrictJson.Fields(value,"Connection","Attempt","Statement");
        var connection=StrictJson.Uuid(StrictJson.Text(value,"Connection"));
        var attempt=StrictJson.Uuid(StrictJson.Text(value,"Attempt"));
        Guid? statement=value.GetProperty("Statement").ValueKind==JsonValueKind.Null?null:
            StrictJson.Uuid(StrictJson.Text(value,"Statement"));
        Errors.Require(connection!=Guid.Empty && attempt!=Guid.Empty && statement!=Guid.Empty,
            "INVALID_ARGUMENT",2,"Invalid private diagnostic correlation.");
        return new(connection,attempt,statement);
    }
    internal void Write(BinaryWriter writer)
    {
        writer.Write("UDDL-DIAGNOSTIC-CORRELATION-v1"u8);
        writer.Write(Binary.GuidBytes(Connection));writer.Write(Binary.GuidBytes(Attempt));
        writer.Write(Statement is not null);
        if(Statement is {} id)writer.Write(Binary.GuidBytes(id));
    }
}
