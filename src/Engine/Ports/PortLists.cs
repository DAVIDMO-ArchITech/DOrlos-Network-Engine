using Microsoft.Data.Sqlite;

namespace DOrlos.Network;

/// <summary>One of our port lists: a scan preset or the server list. Edited in src/Engine/Data/port-lists.json.</summary>
public sealed record PortList(string Name, string Kind, string Title, string Hint, string Ports)
{
    /// <summary>Every port in the list, in order, ranges expanded.</summary>
    public int[] Numbers() => PortLists.ParseRanges(Ports).SelectMany(r => Enumerable.Range(r.Start, r.End - r.Start + 1)).Distinct().ToArray();
}

/// <summary>Our port lists (Quick, Standard, Deep, Every port, Servers), from the reference database.</summary>
public static class PortLists
{
    private static readonly Lazy<IReadOnlyList<PortList>> _all = new(() =>
    {
        using var db = ReferenceDb.Open();
        return Load(db);
    });

    /// <summary>All lists, in display order.</summary>
    public static IReadOnlyList<PortList> All => _all.Value;

    /// <summary>The scan presets shown in the apps.</summary>
    public static IEnumerable<PortList> Presets => All.Where(l => l.Kind == "preset");

    /// <summary>The ports worth knocking on to work out what a device is (plain web, secure web, greeting, open-or-not).</summary>
    public static IEnumerable<PortList> Probes => All.Where(l => l.Kind == "probe");

    public static PortList Get(string name) =>
        All.FirstOrDefault(l => l.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
        ?? throw new KeyNotFoundException($"There is no port list called \"{name}\".");

    public static PortList Quick => Get("quick");
    public static PortList Standard => Get("standard");
    public static PortList Deep => Get("deep");
    public static PortList Every => Get("every");
    /// <summary>The ports we always scan on servers.</summary>
    public static PortList Server => Get("server");

    public static IReadOnlyList<PortList> Load(SqliteConnection db)
    {
        using var c = db.CreateCommand();
        c.CommandText = "SELECT name, kind, title, hint, spec FROM port_list ORDER BY ord";
        using var r = c.ExecuteReader();
        var list = new List<PortList>();
        while (r.Read()) list.Add(new PortList(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4)));
        return list;
    }

    /// <summary>Parses "20-25,53,80" into (start, end) ranges. Throws FormatException on anything else.</summary>
    public static IEnumerable<(int Start, int End)> ParseRanges(string spec)
    {
        foreach (var part in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var dash = part.IndexOf('-');
            if (!int.TryParse(dash > 0 ? part[..dash] : part, out int a) ||
                !int.TryParse(dash > 0 ? part[(dash + 1)..] : part, out int b) || a is < 0 or > 65535 || b < a || b > 65535)
                throw new FormatException($"\"{part}\" is not a port or a port range.");
            yield return (a, b);
        }
    }
}
