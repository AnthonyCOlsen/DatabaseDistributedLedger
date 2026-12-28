using System.Collections.Immutable;
using System.Globalization;
using System.Text;

namespace UserDimensions.Ledger;

// Called only for an enabled feed on membership publication. Work from the
// existing registration spelling, without checking the filesystem or claiming
// that a database exists. Only the chosen labels leave this method.
internal static class DashboardLabels
{
    private const int Limit = 128;

    private static ImmutableDictionary<RegistrationSelection, string>.Builder Resolve(
        IEnumerable<KeyValuePair<MutationDatabaseRegistration, RegistrationSelection>> bindings)
    {
        var labels = ImmutableDictionary.CreateBuilder<RegistrationSelection, string>();
        var pending = bindings.Select(pair => new Candidate(pair.Value, pair.Key.Target.DatabasePath)).ToList();
        // Only unresolved ties advance. Each round adds a whole component and
        // stops at the display bound, even for a deeply nested registration.
        while (pending.Count != 0)
        {
            var tied = new List<Candidate>();
            foreach (var group in pending.Where(c => c.Advance()).GroupBy(c => c.Label, Paths.Comparer))
            {
                if (group.Count() == 1) labels.Add(group.First().Selection, group.Key);
                else tied.AddRange(group);
            }
            pending = tied;
        }
        return labels;
    }

    internal static ImmutableDictionary<RegistrationSelection, string> Build(
        Dictionary<MutationDatabaseRegistration, RegistrationSelection> bindings)
    {
        // A tie can force an unsafe or oversized suffix into fallback. Restart
        // from the stems of the survivors so nobody retains a needless parent
        // or root. Removing peers can only shorten a previously valid suffix.
        var first = Resolve(bindings);
        var labels = first.Count == bindings.Count || first.Count == 0
            ? first
            : Resolve(bindings.Where(pair => first.ContainsKey(pair.Value)));

        // A legitimate filename can itself be "Registration 1". Keep it
        // and choose a distinct fallback without revealing another folder.
        var used = new HashSet<string>(labels.Values, Paths.Comparer);
        foreach (var selection in bindings.Values)
        {
            if (labels.ContainsKey(selection)) continue;
            var basis = "Registration " + selection.Ordinal.ToString(CultureInfo.InvariantCulture);
            var label = basis;
            for (int n = 2; !used.Add(label); n++)
                label = basis + " (" + n.ToString(CultureInfo.InvariantCulture) + ")";
            labels.Add(selection, label);
        }
        return labels.ToImmutable();
    }

    // The publisher supplies absolute, canonical registrations. No call to
    // Paths.Absolute here: that would probe storage. Roots are indivisible.
    private sealed class Candidate(RegistrationSelection selection, string path)
    {
        internal RegistrationSelection Selection { get; } = selection;
        internal string Label { get; private set; } = "";
        private int start = -1;

        internal bool Advance()
        {
            const string extension = ".DLDB";
            if (start == 0 || string.IsNullOrEmpty(path)) return false;
            if (start < 0)
            {
                if (!path.EndsWith(extension, StringComparison.Ordinal) || !Path.IsPathFullyQualified(path))
                    return false;
                int leaf = Path.GetFileName(path.AsSpan()).Length;
                if (leaf <= extension.Length) return false;
                start = path.Length - leaf;
            }
            else if (start - 1 <= Path.GetPathRoot(path.AsSpan()).Length)
            {
                // Do not expose device namespace syntax as a drive or UNC root.
                if (OperatingSystem.IsWindows() && (path.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                    path.StartsWith(@"\\.\", StringComparison.Ordinal))) return false;
                start = 0;
            }
            else
            {
                int parent = Path.GetFileName(path.AsSpan(0, start - 1)).Length;
                if (parent == 0) return false;
                start -= parent + 1;
            }

            int length = path.Length - extension.Length - start;
            if (length is <= 0 or > Limit) return false;
            string value = path.Substring(start, length);
            if (OperatingSystem.IsWindows()) value = value.Replace('\\', '/');
            // Native option text collapses whitespace. Reject misleading or
            // malformed text instead of trimming, folding or truncating it.
            if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]) ||
                value.Contains("  ", StringComparison.Ordinal)) return false;
            foreach (var rune in value.EnumerateRunes())
                if (rune == Rune.ReplacementChar || Rune.GetUnicodeCategory(rune) is
                    UnicodeCategory.Control or UnicodeCategory.Format or
                    UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator) return false;
            Label = value;
            return true;
        }
    }
}
