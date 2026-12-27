namespace DOrlos.Network;

/// <summary>
/// Lists every fact known about a device, each with where it came from, when, and how sure (1 to 100). The facts are
/// what apps show under "Why we think so", what .mnscan v2 files carry, and what lets two scans of one device be matched.
/// </summary>
public static class EvidenceBuilder
{
    /// <summary>The facts in <paramref name="c"/>, plus the classifier's votes and OS guess from <paramref name="verdict"/>.</summary>
    public static List<Evidence> Build(DeviceClues c, DeviceVerdict? verdict) =>
        Build(c, verdict?.Votes ?? [], verdict?.Os);

    /// <summary>The facts in <paramref name="c"/>, with the type votes and OS guess an app already holds.</summary>
    public static List<Evidence> Build(DeviceClues c, IReadOnlyList<TypeVote> votes, string? os)
    {
        var e = new List<Evidence>();
        var t = c.Seen == default ? DateTime.Now : c.Seen;
        void Add(string fact, string? value, string source, int confidence)
        {
            if (!string.IsNullOrWhiteSpace(value) && !e.Any(x => x.Fact == fact && x.Source == source && x.Value == value))
                e.Add(new Evidence(fact, value.Trim(), source, Math.Clamp(confidence, 1, 100), t));
        }

        foreach (var v in votes) Add(Facts.Type, DeviceTypes.Name(v.Type), v.Reason, v.Weight);
        if (c.Mac != null) Add(Facts.Mac, c.Mac, c.MacSource ?? "scan", c.MacSource == "ARP" || c.MacSource == "This PC" ? 100 : 80);
        Add(Facts.Name, c.NetBiosName, "NetBIOS", 95);
        Add(Facts.Name, c.DnsName, c.DnsSource ?? "Reverse DNS", c.DnsSource == null ? 85 : 70);
        Add(Facts.Name, c.MdnsName, "Bonjour (mDNS)", 90);
        Add(Facts.Name, c.Snmp?.Name, "SNMP", 90);
        Add(Facts.Name, c.Upnp?.FriendlyName, "UPnP", 85);
        if (c.SnmpIdentity is { } id)
        {
            int conf = id.Match switch { SnmpMatch.Model => 100, SnmpMatch.Family => 85, _ => 60 };
            Add(Facts.Maker, id.Brand, "SNMP ID (device database)", conf);
            if (id.Match >= SnmpMatch.Family) Add(Facts.Model, id.DisplayName, "SNMP ID (device database)", conf);
        }
        Add(Facts.Model, c.Snmp?.Description, "SNMP description", 60);
        if (c.Upnp is { } u) { Add(Facts.Model, u.Model, "UPnP", 85); Add(Facts.Maker, u.Manufacturer, "UPnP", 85); }
        foreach (var d in c.Discovery)
        {
            Add(Facts.Name, d.Name, d.Source, 85);
            Add(Facts.Model, d.MakerModel, d.Source, 90);
            Add(Facts.Maker, d.Maker, d.Source, 85);
            Add(Facts.Serial, d.Serial, d.Source, 90);
            Add(Facts.Firmware, d.Firmware, d.Source, 85);
        }
        if (c.Printer is { } pr)
        {
            Add(Facts.Model, pr.Model, "Printer MIB (SNMP)", 95);
            Add(Facts.Serial, pr.Serial, "Printer MIB (SNMP)", 95);
        }
        Add(Facts.Maker, c.Vendor, "MAC address maker (IEEE)", c.RandomizedMac ? 10 : 70);
        Add(Facts.Os, os, "guess from ports, TTL and names", 40);
        if (c.Location is { } loc) Add(Facts.Location, loc.ToString(), $"MAC table of {loc.SwitchName}", loc.DevicesOnPort <= 1 ? 95 : 75);
        foreach (var a in c.Ipv6) Add(Facts.Ipv6, a, "Windows neighbor table", 90);
        foreach (var f in c.FoundBy) Add(Facts.FoundBy, f, f, 100);
        return e;
    }
}
