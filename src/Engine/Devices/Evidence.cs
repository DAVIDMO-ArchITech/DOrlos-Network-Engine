namespace DOrlos.Network;

/// <summary>
/// One fact about a device and where it came from: "Model = Onn WHD24M-1030, from AirPlay, 90% sure". Facts from
/// several sources can agree or disagree; keeping each one (instead of only the winner) lets apps explain their
/// answers, merge scans and match the same device across scans.
/// </summary>
public sealed record Evidence(string Fact, string Value, string Source, int Confidence, DateTime Seen);

/// <summary>One vote toward a device type, with its weight and reason (what the classifier saw).</summary>
public sealed record TypeVote(DeviceType Type, int Weight, string Reason);

/// <summary>The names of facts, shared so every app files them the same way.</summary>
public static class Facts
{
    public const string Type = "Device type", Name = "Name", Model = "Model", Maker = "Maker", Mac = "MAC address", Serial = "Serial number",
        Firmware = "Firmware", Location = "Switch port", Ipv6 = "IPv6 address", Os = "Operating system", FoundBy = "Found by";
}
