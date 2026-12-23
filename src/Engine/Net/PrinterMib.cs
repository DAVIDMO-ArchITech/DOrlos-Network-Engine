namespace DOrlos.Network;

/// <summary>One toner, ink, drum or waste container, with how full it is when the printer says.</summary>
public sealed record PrinterSupply(string Name, int? Percent, string? Note)
{
    public override string ToString() => Percent is int p ? $"{Name}: {p}%" : Note is { } n ? $"{Name}: {n}" : Name;
}

/// <summary>What a printer or copier says about itself through the standard Printer MIB.</summary>
public sealed record PrinterInfo(string? Model, string? Serial, long? PageCount, string? Status, IReadOnlyList<PrinterSupply> Supplies)
{
    public string SuppliesText => string.Join(", ", Supplies);
}

/// <summary>
/// Reads printers and copiers of every brand the same way, through the IETF standards every networked printer
/// implements: HOST-RESOURCES-MIB (RFC 2790) for the model and status, Printer-MIB (RFC 3805) for the serial number,
/// page count and supply levels. Read-only.
/// </summary>
public static class PrinterMib
{
    private const string HrDeviceDescr1 = "1.3.6.1.2.1.25.3.2.1.3.1";
    private const string HrPrinterStatus1 = "1.3.6.1.2.1.25.3.5.1.1.1";
    private const string PrtSerial1 = "1.3.6.1.2.1.43.5.1.1.17.1";
    private const string PrtLifeCount11 = "1.3.6.1.2.1.43.10.2.1.4.1.1";
    private const string SupplyDesc = "1.3.6.1.2.1.43.11.1.1.6.1";
    private const string SupplyMax = "1.3.6.1.2.1.43.11.1.1.8.1";
    private const string SupplyLevel = "1.3.6.1.2.1.43.11.1.1.9.1";

    /// <summary>Reads the printer at <paramref name="ip"/>, or returns null when it doesn't implement the Printer MIB.</summary>
    public static async Task<PrinterInfo?> ReadAsync(uint ip, SnmpCredential cred, int timeoutMs, CancellationToken ct, int port = 161)
    {
        using var c = new SnmpClient(ip, cred, timeoutMs, port);
        var basics = await c.GetAsync([HrDeviceDescr1, PrtSerial1, PrtLifeCount11, HrPrinterStatus1], ct);
        if (basics is null || basics.Count < 4) return null;
        string? Text(int i) => basics[i].IsMissing ? null : basics[i].AsText() is { Length: > 0 } t ? t : null;
        long? Num(int i) => basics[i].IsMissing ? null : basics[i].AsLong();
        if (basics.Take(3).All(v => v.IsMissing)) return null;

        var desc = await c.WalkAsync(SupplyDesc, ct, 64) ?? [];
        var max = Index(await c.WalkAsync(SupplyMax, ct, 64), SupplyMax);
        var level = Index(await c.WalkAsync(SupplyLevel, ct, 64), SupplyLevel);
        var supplies = new List<PrinterSupply>();
        foreach (var d in desc)
        {
            var key = d.Oid[(SupplyDesc.Length + 1)..];
            var name = d.AsText();
            if (string.IsNullOrWhiteSpace(name)) continue;
            supplies.Add(Supply(name, max.GetValueOrDefault(key, -2), level.GetValueOrDefault(key, -2)));
        }
        return new PrinterInfo(Text(0), Text(1), Num(2), StatusText(Num(3)), supplies);
    }

    private static Dictionary<string, long> Index(List<SnmpValue>? values, string root) =>
        (values ?? []).Where(v => !v.IsMissing && v.Oid.Length > root.Length + 1).ToDictionary(v => v.Oid[(root.Length + 1)..], v => v.AsLong());

    /// <summary>RFC 3805: level -3 = "some left", -2 = unknown, -1 = other; max -1/-2 = no limit/unknown.</summary>
    internal static PrinterSupply Supply(string name, long max, long level) =>
        max > 0 && level >= 0 ? new(name, (int)Math.Clamp(level * 100 / max, 0, 100), null)
        : level == -3 ? new(name, null, "some left")
        : new(name, null, null);

    /// <summary>hrPrinterStatus (RFC 2790).</summary>
    internal static string? StatusText(long? s) => s switch
    {
        1 => "other", 2 => "unknown", 3 => "idle", 4 => "printing", 5 => "warming up", _ => null,
    };
}
