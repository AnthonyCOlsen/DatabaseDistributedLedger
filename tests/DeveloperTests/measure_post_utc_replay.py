"""Generate an offline measurement overlay. The shipping ledger sources are untouched."""
import pathlib
import sys
from xml.etree import ElementTree as ET

root = pathlib.Path(__file__).resolve().parents[2]
out = pathlib.Path(sys.argv[1]).resolve()
out.mkdir(exist_ok=False)
name = "Service/MutationPublication.cs"
original = root / "src/UserDimensions.Ledger" / name
s = original.read_text(encoding="utf-8")
start = s.index("    internal BlockDisposition PublishMutationEvent(")
header, body = s[:start], s[start:]

def replace(old, new):
    global body
    if body.count(old) != 1:
        raise ValueError("unexpected signing source: " + old)
    body = body.replace(old, new)

tip = "AuthorizationReplay.Evaluate("
for old in ["known, binding", "inventory.Select(x => x.Block), binding",
            "inventory.Select(x => x.Block).Where(Before), binding", "known.Where(Before), binding"]:
    replace(tip + old + ")", "SigningReplayProbe.Count(" + old + ")")
replace("long utc = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();",
        "long utc = SigningReplayProbe.FixedUtc ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();")
replace("        var atPosition =", "        var measuredStart = System.Diagnostics.Stopwatch.GetTimestamp();\n        var atPosition =")
replace("var current = HasOwnerOnlyHistory", "var current = !SigningReplayProbe.Reference && HasOwnerOnlyHistory")
replace("var sharedAtPosition = (mutationKnownHistory", "var sharedAtPosition = !SigningReplayProbe.Reference && (mutationKnownHistory")
replace("        Errors.Require(atPosition.", "        SigningReplayProbe.PostTicks = System.Diagnostics.Stopwatch.GetTimestamp() - measuredStart;\n        Errors.Require(atPosition.")
probe = """
// Private single-threaded test overlay. No entry point outside this instrumented build.
internal static class SigningReplayProbe
{
    internal static bool Reference;
    internal static long? FixedUtc;
    internal static int Calls;
    internal static long PostTicks;
    internal static AuthorizationSnapshot Count(IEnumerable<SignedBlock> blocks, LedgerBinding binding)
    {
        Calls++;
        return AuthorizationReplay.Evaluate(blocks, binding);
    }
}
"""
generated = out / "MeasuredMutationPublication.cs"
generated.write_text(header + body + probe, encoding="utf-8")
project = ET.Element("Project")
props = ET.SubElement(project, "PropertyGroup")
ET.SubElement(props, "DefineConstants").text = "$(DefineConstants);UDDL_POST_UTC_PROBE"
items = ET.SubElement(project, "ItemGroup", Condition="'$(MSBuildProjectName)' == 'UserDimensions.Ledger'")
ET.SubElement(items, "Compile", Remove=name)
ET.SubElement(items, "Compile", Include=str(generated))
ET.ElementTree(project).write(out / "probe.targets", encoding="utf-8")
